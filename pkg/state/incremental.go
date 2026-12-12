package state

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/state/persistent"
)

const (
	keyValue         byte = 1
	keyNonce         byte = 2
	keyLegacySpend   byte = 3
	keyMessage       byte = 4
	keyExecution     byte = 5
	keyBalance       byte = 6
	keyBinding       byte = 7
	keyValidators    byte = 8
	keyTransition    byte = 9
	keyApp           byte = 10
	keyNote          byte = 11
	keyCiphertext    byte = 12
	keyShieldedSpend byte = 13
	keyAnchor        byte = 14
)

type stateIndex struct {
	enabled bool
	tree    persistent.Merkle
}

func pathFor(tag byte, key []byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("UMIQO_STATE_KEY_V2\x00"))
	h.Write([]byte{tag})
	h.Write(key)
	var path [32]byte
	h.Sum(path[:0])
	return path
}

func number(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
func (i *stateIndex) put(tag byte, k, v []byte) {
	if i.enabled {
		i.tree.Put(pathFor(tag, k), v)
	}
}

func (i *stateIndex) integer(tag byte, key string, n uint64) {
	if i.enabled {
		i.put(tag, []byte(key), number(n))
	}
}

func putRecord[T NativeBalanceObject | ValidatorSetRecord | PendingValidatorTransition](i *stateIndex, tag byte, key []byte, v T) {
	if !i.enabled {
		return
	}
	b, _ := json.Marshal(v)
	i.put(tag, key, b)
}

func (i *stateIndex) app(id, owner string, digest [32]byte) {
	if i.enabled {
		i.put(keyApp, []byte(id), append(digest[:], owner...))
	}
}

func (i *stateIndex) anchor(a PrivacyAnchor) {
	if i.enabled {
		i.put(keyAnchor, number(a.Height), number(a.Count))
	}
}

func (i *stateIndex) dropAnchor(height uint64) {
	if i.enabled {
		i.tree.Delete(pathFor(keyAnchor, number(height)))
	}
}

func (s *Store) EnableIncrementalRoot() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.index.enabled {
		s.index = s.rebuildIndexLocked()
	}
}

func (s *Store) IncrementalRootEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.index.enabled
}

func (s *Store) rebuildIndexLocked() stateIndex {
	i := stateIndex{enabled: true}
	for k, v := range s.values {
		i.integer(keyValue, k, uint64(v))
	}
	for k, v := range s.nonces {
		i.integer(keyNonce, k, v)
	}
	s.nullifiers.Range(func(n [32]byte) { i.put(keyLegacySpend, n[:], nil) })
	s.commitments.Range(func(n [32]byte) { i.put(keyMessage, n[:], nil) })
	for k := range s.executions {
		i.put(keyExecution, k[:], nil)
	}
	for k, v := range s.balances {
		putRecord(&i, keyBalance, []byte(k), v)
	}
	for k, v := range s.accountBindings {
		i.put(keyBinding, []byte(k), []byte(v))
	}
	for n, v := range s.validatorSets {
		putRecord(&i, keyValidators, number(n), v)
	}
	for n, v := range s.pendingTransitions {
		putRecord(&i, keyTransition, number(n), v)
	}
	for id, r := range s.apps {
		i.app(id, r.Owner, r.Digest)
	}
	s.shieldedTree.RangeLeaves(func(n int, note shielded.Field) { i.put(keyNote, number(uint64(n)), note[:]) })
	s.shieldedCiphertexts.Range(func(n int, ct []byte) { i.put(keyCiphertext, number(uint64(n)), ct) })
	s.shieldedNullifiers.Range(func(n [32]byte) { i.put(keyShieldedSpend, n[:], nil) })
	for _, a := range s.privacyAnchors {
		i.anchor(a)
	}
	return i
}

func (s *Store) putBalance(key string, b NativeBalanceObject) {
	s.balances[key] = b
	if s.index.enabled {
		putRecord(&s.index, keyBalance, []byte(key), b)
	}
}

func (s *Store) putNonce(key string, n uint64) {
	s.nonces[key] = n
	s.index.integer(keyNonce, key, n)
}

func (s *Store) appendShieldedRecord(note shielded.Field, ct []byte) {
	pos := s.shieldedCiphertexts.Len()
	s.shieldedCiphertexts.Append(append([]byte(nil), ct...))
	if s.index.enabled {
		k := number(uint64(pos))
		s.index.put(keyNote, k, note[:])
		s.index.put(keyCiphertext, k, ct)
	}
}

func (s *Store) incrementalRootLocked(index stateIndex) core.Hash {
	h := sha3.New256()
	h.Write([]byte("UMIQO_STATE_ROOT_V2\x00"))
	root := index.tree.Root()
	h.Write(root[:])
	var buf [8]byte
	u := func(v uint64) { binary.BigEndian.PutUint64(buf[:], v); h.Write(buf[:]) }
	u(s.totalSupply)
	u(s.shieldedPool)
	u(s.shieldedTree.Count())
	u(uint64(s.shieldedCiphertexts.Len()))
	u(uint64(s.shieldedNullifiers.Len()))
	u(uint64(len(s.privacyAnchors)))
	u(s.epoch.CurrentEpoch)
	u(s.epoch.EpochStartHeight)
	u(s.epoch.EpochEndHeight)
	h.Write(s.epoch.ActiveValidatorSetHash[:])
	u(s.epoch.ActiveTotalWeight)
	u(s.epoch.ActiveQuorum)
	if st := s.staking; st != nil {
		h.Write([]byte{1})
		h.Write(st.policyHash[:])
		h.Write(st.root[:])
		if st.fees != nil {
			h.Write([]byte{1})
			h.Write(st.fees.hash[:])
		} else {
			h.Write([]byte{0})
		}
		if st.live != nil {
			h.Write([]byte{1})
			h.Write(st.liveRoot[:])
			u(st.liveActivation)
		} else {
			h.Write([]byte{0})
		}
	} else {
		h.Write([]byte{0})
	}
	var out core.Hash
	h.Sum(out[:0])
	return out
}
