package state

import (
	"encoding/hex"
	"errors"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/logix/apps"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/state/persistent"
)

type Snapshot struct {
	RootVersion                 uint8                        `json:"root_version,omitempty"`
	Staking                     *StakingSnapshot             `json:"staking_factory,omitempty"`
	Apps                        map[string]apps.Record       `json:"logix_apps,omitempty"`
	PrivacyAnchors              []PrivacyAnchor              `json:"privacy_anchors,omitempty"`
	SchemaVersion               string                       `json:"schema_version"`
	Values                      map[string]int64             `json:"values"`
	Nonces                      map[string]uint64            `json:"nonces"`
	Nullifiers                  []string                     `json:"nullifiers"`
	Commitments                 []string                     `json:"commitments"`
	ShieldedNotes               []string                     `json:"shielded_notes,omitempty"`
	ShieldedCiphertexts         [][]byte                     `json:"shielded_ciphertexts,omitempty"`
	ShieldedNullifiers          []string                     `json:"shielded_nullifiers,omitempty"`
	ShieldedPool                uint64                       `json:"shielded_pool,omitempty"`
	AccountBindings             map[string]string            `json:"account_bindings,omitempty"`
	Executions                  []string                     `json:"executions"`
	NativeBalances              []NativeBalanceObject        `json:"native_balances,omitempty"`
	TotalSupply                 uint64                       `json:"total_supply,omitempty"`
	EpochState                  EpochState                   `json:"epoch_state,omitempty"`
	ValidatorSets               []ValidatorSetRecord         `json:"validator_sets,omitempty"`
	PendingValidatorTransitions []PendingValidatorTransition `json:"pending_validator_transitions,omitempty"`
}

func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshotLocked(true)
}

func (s *Store) snapshotLocked(private bool) Snapshot {
	out := Snapshot{
		Apps:          s.apps,
		SchemaVersion: "snapshot/v2+account-id/v1",
		Values:        map[string]int64{},
		Nonces:        map[string]uint64{},
		TotalSupply:   s.totalSupply,
		ShieldedPool:  s.shieldedPool,
	}
	if s.index.enabled {
		out.RootVersion = 2
	}
	if s.shieldedTree.Count() != 0 || s.shieldedNullifiers.Len() != 0 || s.shieldedPool != 0 {
		out.SchemaVersion = "snapshot/v3+privacy-devnet-kernel/v1"
	}
	if s.shieldedCiphertexts.Len() != 0 {
		out.SchemaVersion = "snapshot/v4+privacy-outputs/v1"
		if private {
			s.shieldedCiphertexts.Range(func(_ int, data []byte) {
				out.ShieldedCiphertexts = append(out.ShieldedCiphertexts, append([]byte(nil), data...))
			})
		}
	}
	if len(s.privacyAnchors) > 0 {
		out.SchemaVersion = "snapshot/v5+privacy-block-anchors/v1"
		out.PrivacyAnchors = append([]PrivacyAnchor(nil), s.privacyAnchors...)
	}
	if s.staking != nil {
		out.Staking = s.stakingSnapshotLocked()
		out.Staking.BaseSchema = out.SchemaVersion
		out.SchemaVersion = stakingSnapshotSchema
	}
	out.EpochState = s.epoch
	for _, v := range s.validatorSets {
		out.ValidatorSets = append(out.ValidatorSets, cloneSet(v))
	}
	sort.Slice(out.ValidatorSets, func(i, j int) bool { return out.ValidatorSets[i].Epoch < out.ValidatorSets[j].Epoch })
	for _, v := range s.pendingTransitions {
		v.Transition = core.CloneValidatorTransition(v.Transition)
		out.PendingValidatorTransitions = append(out.PendingValidatorTransitions, v)
	}
	sort.Slice(out.PendingValidatorTransitions, func(i, j int) bool {
		return out.PendingValidatorTransitions[i].Transition.TargetEpoch < out.PendingValidatorTransitions[j].Transition.TargetEpoch
	})
	for k, v := range s.values {
		out.Values[k] = v
	}
	for k, v := range s.nonces {
		out.Nonces[hex.EncodeToString([]byte(k))] = v
	}
	s.nullifiers.Range(func(n [32]byte) { out.Nullifiers = append(out.Nullifiers, core.Hash(n).String()) })
	s.commitments.Range(func(c [32]byte) { out.Commitments = append(out.Commitments, core.Hash(c).String()) })
	if private {
		s.shieldedTree.RangeLeaves(func(_ int, c shielded.Field) {
			out.ShieldedNotes = append(out.ShieldedNotes, core.Hash(c).String())
		})
		s.shieldedNullifiers.Range(func(n [32]byte) { out.ShieldedNullifiers = append(out.ShieldedNullifiers, core.Hash(n).String()) })
	}
	if len(s.accountBindings) > 0 {
		out.AccountBindings = make(map[string]string, len(s.accountBindings))
		for owner, identity := range s.accountBindings {
			out.AccountBindings[owner] = identity
		}
	}
	for id := range s.executions {
		out.Executions = append(out.Executions, id.String())
	}
	for _, balance := range s.balances {
		out.NativeBalances = append(out.NativeBalances, balance)
	}
	sort.Slice(out.NativeBalances, func(i, j int) bool { return out.NativeBalances[i].Owner < out.NativeBalances[j].Owner })
	sort.Strings(out.Executions)
	return out
}

func FromSnapshot(in Snapshot) (*Store, error) {
	return restoreSnapshot(in, len(in.ShieldedNotes), len(in.ShieldedCiphertexts), len(in.ShieldedNullifiers),
		func(i int) (shielded.Field, error) {
			h, err := core.ParseHash(in.ShieldedNotes[i])
			return shielded.Field(h), err
		},
		func(i int) ([]byte, error) { return in.ShieldedCiphertexts[i], nil },
		func(i int) ([32]byte, error) { return core.ParseHash(in.ShieldedNullifiers[i]) })
}

func restoreSnapshot(
	in Snapshot,
	noteCount, ciphertextCount, nullifierCount int,
	readNote func(int) (shielded.Field, error),
	readCiphertext func(int) ([]byte, error),
	readNullifier func(int) ([32]byte, error),
) (*Store, error) {
	if (in.Staking != nil) != (in.SchemaVersion == stakingSnapshotSchema) {
		return nil, errors.New("staking factory requires snapshot v6")
	}
	if in.Staking != nil {
		in.SchemaVersion = in.Staking.BaseSchema
	}
	if in.SchemaVersion != "snapshot/v2+account-id/v1" &&
		in.SchemaVersion != "snapshot/v3+privacy-devnet-kernel/v1" &&
		in.SchemaVersion != "snapshot/v4+privacy-outputs/v1" &&
		in.SchemaVersion != "snapshot/v5+privacy-block-anchors/v1" {
		return nil, errors.New("unsupported snapshot schema")
	}
	if in.SchemaVersion == "snapshot/v2+account-id/v1" && (in.ShieldedPool != 0 || noteCount != 0 || nullifierCount != 0) {
		return nil, errors.New("shielded state requires a versioned privacy snapshot")
	}
	if ciphertextCount != 0 && in.SchemaVersion != "snapshot/v4+privacy-outputs/v1" && in.SchemaVersion != "snapshot/v5+privacy-block-anchors/v1" {
		return nil, errors.New("encrypted outputs require snapshot v4")
	}
	if (in.SchemaVersion == "snapshot/v4+privacy-outputs/v1" || in.SchemaVersion == "snapshot/v5+privacy-block-anchors/v1") && ciphertextCount != noteCount {
		return nil, errors.New("incomplete encrypted outputs snapshot")
	}
	if (len(in.PrivacyAnchors) > 0) != (in.SchemaVersion == "snapshot/v5+privacy-block-anchors/v1") {
		return nil, errors.New("privacy anchors require snapshot v5")
	}
	if err := validateAnchorShape(in.PrivacyAnchors, uint64(noteCount)); err != nil {
		return nil, err
	}
	s := New()
	if len(in.Apps) > 0 {
		s.apps = make(map[string]apps.Record, len(in.Apps))
		for id, record := range in.Apps {
			owner, err := hex.DecodeString(record.Owner)
			if err != nil {
				return nil, err
			}
			restored, err := apps.NewRecord(owner, record.Source)
			if err != nil || apps.ID(restored.Address) != id {
				return nil, errors.New("invalid Logix checkpoint record")
			}
			s.apps[id] = restored
		}
	}
	s.privacyAnchors = append([]PrivacyAnchor(nil), in.PrivacyAnchors...)

	var slab []byte
	for i := 0; i < ciphertextCount; i++ {
		data, err := readCiphertext(i)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 || len(data) > shielded.MaxCiphertextBytes {
			return nil, errors.New("invalid shielded ciphertext snapshot")
		}
		if cap(slab)-len(slab) < len(data) {
			slab = make([]byte, 0, min(ciphertextCount-i, 32*1024/len(data))*len(data))
		}
		start := len(slab)
		slab = append(slab, data...)
		s.shieldedCiphertexts.Append(slab[start:len(slab):len(slab)])
	}
	for k, v := range in.Values {
		s.values[k] = v
	}
	for encoded, v := range in.Nonces {
		raw, err := hex.DecodeString(encoded)
		if err != nil {
			return nil, err
		}
		s.putNonce(string(raw), v)
	}
	for _, encoded := range in.Nullifiers {
		h, err := core.ParseHash(encoded)
		if err != nil {
			return nil, err
		}
		s.nullifiers.Add(h)
	}
	for _, encoded := range in.Commitments {
		h, err := core.ParseHash(encoded)
		if err != nil {
			return nil, err
		}
		s.commitments.Add(h)
	}
	tree, err := shielded.BuildTreeFrom(noteCount, readNote)
	if err != nil {
		return nil, err
	}
	s.shieldedTree = &sharedPrivacyTree{Tree: tree}
	counts := make([]uint64, len(s.privacyAnchors))
	for i, a := range s.privacyAnchors {
		counts[i] = a.Count
	}
	roots, err := s.shieldedTree.PrefixRoots(counts)
	if err != nil {
		return nil, err
	}
	for i := range s.privacyAnchors {
		s.privacyAnchors[i].root = roots[i]
	}
	keys := make([][32]byte, nullifierCount)
	for i := range keys {
		h, err := readNullifier(i)
		if err != nil || h == ([32]byte{}) {
			return nil, errors.New("invalid shielded nullifier snapshot")
		}
		keys[i] = h
	}
	s.shieldedNullifiers, err = persistent.BuildSet(keys)
	if err != nil {
		return nil, err
	}

	s.shieldedPool = in.ShieldedPool
	if s.shieldedPool != 0 && s.shieldedTree.Count() == 0 {
		return nil, errors.New("shielded pool has no notes")
	}
	for owner, identity := range in.AccountBindings {
		signer, e := hex.DecodeString(identity)
		if e != nil || !signing.IsMigratedAccount(signer) || hex.EncodeToString(signer) != identity {
			return nil, errors.New("invalid enrolled hybrid identity")
		}
		account, e := core.UserAccountID(signer)
		if e != nil || owner != hex.EncodeToString(account.Binary()) {
			return nil, errors.New("enrolled account address mismatch")
		}
		s.accountBindings[owner] = identity
	}
	for _, encoded := range in.Executions {
		h, err := core.ParseHash(encoded)
		if err != nil {
			return nil, err
		}
		s.executions[h] = struct{}{}
	}
	for _, balance := range in.NativeBalances {
		if balance.AssetID != core.NativeAssetUMIQ || balance.Owner == "" {
			return nil, errors.New("invalid native balance snapshot")
		}
		s.putBalance(balance.Owner, balance)
	}
	s.totalSupply = in.TotalSupply
	if err := s.restoreStaking(in.Staking); err != nil {
		return nil, err
	}
	s.epoch = in.EpochState
	for _, v := range in.ValidatorSets {
		if err := validateSet(v); err != nil {
			return nil, err
		}
		s.validatorSets[v.Epoch] = cloneSet(v)
	}
	for _, v := range in.PendingValidatorTransitions {
		v.Transition = core.CloneValidatorTransition(v.Transition)
		s.pendingTransitions[v.Transition.TargetEpoch] = v
	}
	if err := s.CheckSupplyInvariant(); err != nil {
		return nil, err
	}
	if err := s.validateShieldedSnapshot(); err != nil {
		return nil, err
	}
	switch in.RootVersion {
	case 0:
	case 2:
		s.EnableIncrementalRoot()
	default:
		return nil, errors.New("unsupported state root version")
	}
	return s, nil
}
