package state

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

func (s *Store) Root() core.Hash {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rootLocked()
}

func (s *Store) rootLocked() core.Hash {
	if s.index.enabled {
		return s.incrementalRootLocked(s.index)
	}
	return s.historicalRootLocked()
}

func (s *Store) historicalRootLocked() core.Hash {
	keys := make([]string, 0, len(s.values))
	for k := range s.values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var suite []byte
	for _, v := range s.validatorSets[s.epoch.CurrentEpoch].Validators {
		if signing.UsesSHA3(v.ConsensusKey) {
			suite = v.ConsensusKey
			break
		}
	}
	h := signing.DigestFor(suite)
	if s.staking != nil {
		h.Write([]byte("UMIQO_STAKING_STATE_V1\x00"))
		h.Write(s.staking.policyHash[:])
		h.Write(s.staking.root[:])
		if s.staking.fees != nil {
			h.Write([]byte("UMIQO_STAKING_FEES\x00"))
			h.Write(s.staking.fees.hash[:])
		}
		if s.staking.live != nil {
			h.Write([]byte("UMIQO_STAKING_EXECUTION_V1\x00"))
			h.Write(s.staking.liveRoot[:])
			var activation [8]byte
			binary.BigEndian.PutUint64(activation[:], s.staking.liveActivation)
			h.Write(activation[:])
		}
	}
	var buf [8]byte
	for _, k := range keys {
		_, _ = h.Write([]byte(k))
		binary.BigEndian.PutUint64(buf[:], uint64(s.values[k]))
		_, _ = h.Write(buf[:])
	}
	nonces := make([]string, 0, len(s.nonces))
	for account := range s.nonces {
		nonces = append(nonces, account)
	}
	sort.Strings(nonces)
	for _, account := range nonces {
		_, _ = h.Write([]byte(hex.EncodeToString([]byte(account))))
		binary.BigEndian.PutUint64(buf[:], s.nonces[account])
		_, _ = h.Write(buf[:])
	}
	var legacy [64]byte
	writeLegacy := func(key [32]byte) { hex.Encode(legacy[:], key[:]); h.Write(legacy[:]) }
	s.commitments.Range(writeLegacy)
	s.nullifiers.Range(writeLegacy)
	executions := make([]string, 0, len(s.executions))
	for id := range s.executions {
		executions = append(executions, id.String())
	}
	sort.Strings(executions)
	for _, id := range executions {
		_, _ = h.Write([]byte(id))
	}
	if s.totalSupply != 0 || len(s.balances) != 0 {
		_, _ = h.Write([]byte("native-kin-v1"))
		binary.BigEndian.PutUint64(buf[:], s.totalSupply)
		_, _ = h.Write(buf[:])
		owners := make([]string, 0, len(s.balances))
		for owner := range s.balances {
			owners = append(owners, owner)
		}
		sort.Strings(owners)
		for _, owner := range owners {
			balance := s.balances[owner]
			_, _ = h.Write([]byte(balance.Owner))
			_, _ = h.Write([]byte(balance.AssetID))
			binary.BigEndian.PutUint64(buf[:], balance.Amount)
			_, _ = h.Write(buf[:])
			binary.BigEndian.PutUint64(buf[:], balance.Version)
			_, _ = h.Write(buf[:])
		}
	}
	if s.shieldedPool != 0 || s.shieldedTree.Count() != 0 || s.shieldedNullifiers.Len() != 0 {
		_, _ = h.Write([]byte("umiqo-shielded-state-v1"))
		binary.BigEndian.PutUint64(buf[:], s.shieldedPool)
		_, _ = h.Write(buf[:])
		binary.BigEndian.PutUint64(buf[:], s.shieldedTree.Count())
		_, _ = h.Write(buf[:])
		s.shieldedTree.RangeLeaves(func(_ int, note shielded.Field) {
			_, _ = h.Write(note[:])
		})
		binary.BigEndian.PutUint64(buf[:], uint64(s.shieldedNullifiers.Len()))
		_, _ = h.Write(buf[:])
		var encoded [64]byte
		s.shieldedNullifiers.Range(func(nullifier [32]byte) {
			hex.Encode(encoded[:], nullifier[:])
			_, _ = h.Write(encoded[:])
		})
	}
	if s.shieldedCiphertexts.Len() != 0 {
		_, _ = h.Write([]byte("umiqo-shielded-outputs-v1"))
		binary.BigEndian.PutUint64(buf[:], uint64(s.shieldedCiphertexts.Len()))
		_, _ = h.Write(buf[:])
		s.shieldedCiphertexts.Range(func(_ int, ciphertext []byte) {
			binary.BigEndian.PutUint64(buf[:], uint64(len(ciphertext)))
			_, _ = h.Write(buf[:])
			_, _ = h.Write(ciphertext)
		})
	}
	if len(s.privacyAnchors) > 0 {
		h.Write([]byte("umiqo-privacy-block-anchors-v1"))
		binary.BigEndian.PutUint64(buf[:], uint64(len(s.privacyAnchors)))
		h.Write(buf[:])
		for _, a := range s.privacyAnchors {
			binary.BigEndian.PutUint64(buf[:], a.Height)
			h.Write(buf[:])
			binary.BigEndian.PutUint64(buf[:], a.Count)
			h.Write(buf[:])
		}
	}
	if len(s.validatorSets) != 0 {
		_, _ = h.Write([]byte("umiqo-epoch-state-v1"))
		raw, _ := json.Marshal(s.epoch)
		_, _ = h.Write(raw)
		epochs := make([]uint64, 0, len(s.validatorSets))
		for epoch := range s.validatorSets {
			epochs = append(epochs, epoch)
		}
		sort.Slice(epochs, func(i, j int) bool { return epochs[i] < epochs[j] })
		for _, epoch := range epochs {
			raw, _ = json.Marshal(s.validatorSets[epoch])
			_, _ = h.Write(raw)
		}
		pending := make([]uint64, 0, len(s.pendingTransitions))
		for epoch := range s.pendingTransitions {
			pending = append(pending, epoch)
		}
		sort.Slice(pending, func(i, j int) bool { return pending[i] < pending[j] })
		for _, epoch := range pending {
			raw, _ = json.Marshal(s.pendingTransitions[epoch])
			_, _ = h.Write(raw)
		}
	}
	if len(s.apps) > 0 {
		h.Write([]byte("UMIQO_LOGIX_REGISTRY_V1\x00"))
		ids := make([]string, 0, len(s.apps))
		for id := range s.apps {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		binary.BigEndian.PutUint64(buf[:], uint64(len(ids)))
		h.Write(buf[:])
		for _, id := range ids {
			r := s.apps[id]
			h.Write([]byte(id))
			h.Write([]byte(r.Owner))
			h.Write(r.Digest[:])
		}
	}
	if len(s.accountBindings) > 0 {
		ledgerRoot := h.Sum(nil)
		h.Reset()
		h.Write([]byte("UMIQO_ACCOUNT_BINDINGS_V1\x00"))
		h.Write(ledgerRoot)
		var count [8]byte
		binary.BigEndian.PutUint64(count[:], uint64(len(s.accountBindings)))
		h.Write(count[:])
		ids := make([]string, 0, len(s.accountBindings))
		for id := range s.accountBindings {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			h.Write([]byte(id))
			h.Write([]byte(s.accountBindings[id]))
		}
	}
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}
