package state

import (
	"bytes"
	"errors"
	"math/bits"
	"sort"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type EpochState struct {
	CurrentEpoch           uint64    `json:"current_epoch"`
	EpochStartHeight       uint64    `json:"epoch_start_height"`
	EpochEndHeight         uint64    `json:"epoch_end_height"`
	ActiveValidatorSetHash core.Hash `json:"active_validator_set_hash"`
	ActiveTotalWeight      uint64    `json:"active_total_weight"`
	ActiveQuorum           uint64    `json:"active_quorum"`
}

type ValidatorSetRecord struct {
	HybridGovernance *core.GovernancePolicy   `json:"hybrid_governance,omitempty"`
	Epoch            uint64                   `json:"epoch"`
	ValidatorSetHash core.Hash                `json:"validator_set_hash"`
	Validators       []core.ProtocolValidator `json:"validators"`
	TotalWeight      uint64                   `json:"total_weight"`
	Quorum           uint64                   `json:"quorum"`
	ActivationHeight uint64                   `json:"activation_height"`
}

type PendingValidatorTransition struct {
	Transition       core.ValidatorSetTransition `json:"transition"`
	ResultingSetHash core.Hash                   `json:"resulting_set_hash"`
	FinalizedHeight  uint64                      `json:"finalized_height"`
	Activated        bool                        `json:"activated"`
}

func validatorSetHash(validators []core.ProtocolValidator) core.Hash {
	records := make([]consensus.ValidatorRecord, 0, len(validators))
	for _, v := range validators {
		records = append(records, consensus.ValidatorRecord{ID: v.ConsensusKey, Stake: v.VotingWeight, ServiceScore: 10_000, Active: true})
	}
	return consensus.ValidatorSetHash(records)
}

func cloneSet(v ValidatorSetRecord) ValidatorSetRecord {
	v.HybridGovernance = v.HybridGovernance.Copy()
	v.Validators = append([]core.ProtocolValidator(nil), v.Validators...)
	for i := range v.Validators {
		v.Validators[i].ConsensusKey = append([]byte(nil), v.Validators[i].ConsensusKey...)
	}
	return v
}

func validateSet(v ValidatorSetRecord) error {
	var authorities [][]byte
	if v.HybridGovernance != nil {
		if err := v.HybridGovernance.ValidateHybrid(); err != nil {
			return err
		}
		authorities = append(authorities, v.HybridGovernance.Keys...)
		for _, member := range v.Validators {
			if !signing.IsHybrid(member.ConsensusKey) {
				return errors.New("classical validator in hybrid epoch")
			}
		}
	}
	if len(v.Validators) == 0 {
		return errors.New("validator set is empty")
	}
	var total uint64
	ids := map[string]bool{}
	for _, x := range v.Validators {
		if x.ValidatorID == "" || x.VotingWeight == 0 || ids[x.ValidatorID] {
			return errors.New("invalid or duplicate validator")
		}
		ids[x.ValidatorID] = true
		authorities = append(authorities, x.ConsensusKey)
		var c uint64
		total, c = bits.Add64(total, x.VotingWeight, 0)
		if c != 0 {
			return errors.New("validator weight overflow")
		}
	}
	if !signing.DistinctAuthorities(authorities) {
		return errors.New("validator and governance key components must be independent")
	}
	if v.TotalWeight != total || v.Quorum != total-total/3 || v.ValidatorSetHash != validatorSetHash(v.Validators) {
		return errors.New("invalid derived validator set metadata")
	}
	return nil
}

func (s *Store) InitializeEpoch(epochLength uint64, validators []core.ProtocolValidator) error {
	return s.InitializeSignatureEpoch(epochLength, validators, nil)
}

func (s *Store) InitializeSignatureEpoch(epochLength uint64, validators []core.ProtocolValidator, policy *core.GovernancePolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if epochLength == 0 || len(s.validatorSets) != 0 {
		return errors.New("epoch state already initialized or invalid")
	}
	sort.Slice(validators, func(i, j int) bool { return validators[i].ValidatorID < validators[j].ValidatorID })
	var total uint64
	for _, v := range validators {
		var c uint64
		total, c = bits.Add64(total, v.VotingWeight, 0)
		if c != 0 {
			return errors.New("validator weight overflow")
		}
	}
	r := ValidatorSetRecord{
		HybridGovernance: policy.Copy(),
		Epoch:            0,
		Validators:       validators,
		TotalWeight:      total,
		Quorum:           total - total/3,
		ActivationHeight: 1,
	}
	r.ValidatorSetHash = validatorSetHash(validators)
	if err := validateSet(r); err != nil {
		return err
	}
	s.validatorSets[0] = r
	if s.index.enabled {
		putRecord(&s.index, keyValidators, number(0), s.validatorSets[0])
	}
	s.epoch = EpochState{
		EpochStartHeight:       1,
		EpochEndHeight:         epochLength,
		ActiveValidatorSetHash: r.ValidatorSetHash,
		ActiveTotalWeight:      r.TotalWeight,
		ActiveQuorum:           r.Quorum,
	}
	return nil
}

func (s *Store) Epoch() EpochState { s.mu.RLock(); defer s.mu.RUnlock(); return s.epoch }
func (s *Store) HybridRequired() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.validatorSets[s.epoch.CurrentEpoch].HybridGovernance != nil
}

func (s *Store) IsActiveSigner(id []byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range s.validatorSets[s.epoch.CurrentEpoch].Validators {
		if bytes.Equal(v.ConsensusKey, id) {
			return true
		}
	}
	return false
}

type SignatureMode uint8

const (
	ClassicalSignatures SignatureMode = iota
	MixedSignatures
	HybridSignatures
)

func (s *Store) SignatureMode() SignatureMode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.signatureModeLocked()
}

func (s *Store) signatureModeLocked() SignatureMode {
	record := s.validatorSets[s.epoch.CurrentEpoch]
	if record.HybridGovernance != nil {
		return HybridSignatures
	}
	for _, v := range record.Validators {
		if signing.IsHybrid(v.ConsensusKey) {
			return MixedSignatures
		}
	}
	return ClassicalSignatures
}

func (s *Store) ValidatorSet(epoch uint64) (ValidatorSetRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.validatorSets[epoch]
	return cloneSet(v), ok
}

func (s *Store) PendingTransition(epoch uint64) (PendingValidatorTransition, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.pendingTransitions[epoch]
	v.Transition = core.CloneValidatorTransition(v.Transition)
	return v, ok
}
