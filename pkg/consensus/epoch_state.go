package consensus

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type ValidatorSetRecord struct {
	Epoch            uint64            `json:"epoch"`
	ValidatorSetHash core.Hash         `json:"validator_set_hash"`
	Validators       []ValidatorRecord `json:"validators"`
	TotalWeight      uint64            `json:"total_weight"`
	Quorum           uint64            `json:"quorum"`
	ActivationHeight uint64            `json:"activation_height"`
}

type EpochState struct {
	CurrentEpoch            uint64    `json:"current_epoch"`
	EpochStartHeight        uint64    `json:"epoch_start_height"`
	EpochEndHeight          uint64    `json:"epoch_end_height"`
	ActiveValidatorSetHash  core.Hash `json:"active_validator_set_hash"`
	ActiveTotalWeight       uint64    `json:"active_total_weight"`
	ActiveQuorum            uint64    `json:"active_quorum"`
	PendingValidatorSetHash core.Hash `json:"pending_validator_set_hash,omitempty"`
	PendingActivationHeight uint64    `json:"pending_activation_height,omitempty"`
}

type EpochStore struct {
	mu          sync.RWMutex
	epochLength uint64
	state       EpochState
	records     map[uint64]ValidatorSetRecord
	pending     *ValidatorSetRecord
}

func NewEpochStore(epochLength uint64, initial []ValidatorRecord) (*EpochStore, error) {
	if epochLength == 0 {
		return nil, errors.New("epoch length must be positive")
	}
	record, err := buildValidatorSetRecord(0, 1, initial)
	if err != nil {
		return nil, err
	}
	s := &EpochStore{epochLength: epochLength, records: map[uint64]ValidatorSetRecord{0: record}}
	s.state = EpochState{CurrentEpoch: 0, EpochStartHeight: 1, EpochEndHeight: epochLength, ActiveValidatorSetHash: record.ValidatorSetHash, ActiveTotalWeight: record.TotalWeight, ActiveQuorum: record.Quorum}
	return s, nil
}

func buildValidatorSetRecord(epoch, activation uint64, validators []ValidatorRecord) (ValidatorSetRecord, error) {
	if len(validators) == 0 {
		return ValidatorSetRecord{}, errors.New("validator set is empty")
	}
	canonical := append([]ValidatorRecord(nil), validators...)
	sort.Slice(canonical, func(i, j int) bool { return string(canonical[i].ID) < string(canonical[j].ID) })
	seen := map[string]struct{}{}
	var total uint64
	for i := range canonical {
		v := &canonical[i]
		if !signing.ValidAuthority(v.ID) {
			return ValidatorSetRecord{}, errors.New("invalid validator consensus key")
		}
		if _, ok := seen[string(v.ID)]; ok {
			return ValidatorSetRecord{}, errors.New("duplicate validator ID or consensus key")
		}
		seen[string(v.ID)] = struct{}{}
		if !v.Active || v.Stake == 0 {
			return ValidatorSetRecord{}, errors.New("canonical validator must be active with positive weight")
		}
		if v.Stake > math.MaxUint64-total {
			return ValidatorSetRecord{}, errors.New("validator total weight overflow")
		}
		total += v.Stake
		v.ID = append([]byte(nil), v.ID...)
	}
	return ValidatorSetRecord{Epoch: epoch, ValidatorSetHash: ValidatorSetHash(canonical), Validators: canonical, TotalWeight: total, Quorum: QuorumThreshold(total), ActivationHeight: activation}, nil
}

func (s *EpochStore) ScheduleCanonical(activationHeight uint64, validators []ValidatorRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	expected := s.state.EpochEndHeight + 1
	if activationHeight != expected {
		return fmt.Errorf("validator set activation must be height %d", expected)
	}
	record, err := buildValidatorSetRecord(s.state.CurrentEpoch+1, activationHeight, validators)
	if err != nil {
		return err
	}
	if s.pending != nil && s.pending.ValidatorSetHash != record.ValidatorSetHash {
		return errors.New("conflicting pending validator set")
	}
	s.pending = &record
	s.state.PendingValidatorSetHash, s.state.PendingActivationHeight = record.ValidatorSetHash, activationHeight
	return nil
}

func (s *EpochStore) ApplyFinalized(height uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if height != s.state.EpochEndHeight {
		return nil
	}
	nextEpoch, activation := s.state.CurrentEpoch+1, height+1
	next := s.pending
	if next == nil {
		current := s.records[s.state.CurrentEpoch]
		record, err := buildValidatorSetRecord(nextEpoch, activation, current.Validators)
		if err != nil {
			return err
		}
		next = &record
	}
	if next.Epoch != nextEpoch || next.ActivationHeight != activation {
		return errors.New("pending validator set has invalid epoch domain")
	}
	s.records[nextEpoch] = cloneValidatorSetRecord(*next)
	s.state = EpochState{CurrentEpoch: nextEpoch, EpochStartHeight: activation, EpochEndHeight: activation + s.epochLength - 1, ActiveValidatorSetHash: next.ValidatorSetHash, ActiveTotalWeight: next.TotalWeight, ActiveQuorum: next.Quorum}
	s.pending = nil
	return nil
}

func (s *EpochStore) Record(epoch uint64) (ValidatorSetRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.records[epoch]
	return cloneValidatorSetRecord(r), ok
}
func (s *EpochStore) State() EpochState { s.mu.RLock(); defer s.mu.RUnlock(); return s.state }
func (s *EpochStore) Clone() *EpochStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := &EpochStore{epochLength: s.epochLength, state: s.state, records: make(map[uint64]ValidatorSetRecord, len(s.records))}
	for epoch, record := range s.records {
		out.records[epoch] = cloneValidatorSetRecord(record)
	}
	if s.pending != nil {
		record := cloneValidatorSetRecord(*s.pending)
		out.pending = &record
	}
	return out
}
func (s *EpochStore) CommitteeForHeight(height uint64) ([]ValidatorRecord, error) {
	if height == 0 {
		return nil, errors.New("height must be positive")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	epoch := (height - 1) / s.epochLength
	r, ok := s.records[epoch]
	if !ok {
		return nil, fmt.Errorf("validator set for epoch %d is not derived from canonical state", epoch)
	}
	return cloneValidatorSetRecord(r).Validators, nil
}
func (s *EpochStore) VerifyCertificate(c Certificate) error {
	committee, err := s.CommitteeForHeight(c.Height)
	if err != nil {
		return err
	}
	return c.Verify(committee)
}
func cloneValidatorSetRecord(r ValidatorSetRecord) ValidatorSetRecord {
	r.Validators = CanonicalValidatorSet(r.Validators)
	return r
}
