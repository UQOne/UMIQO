package state

import (
	"encoding/hex"
	"errors"
	"math"
	"math/bits"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/staking"
	"github.com/UQOne/UMIQO/pkg/state/persistent"
)

const stakingSnapshotSchema = "snapshot/v6+staking-factory/v1"

type stakingLedger struct {
	policy         staking.Policy
	policyHash     core.Hash
	root           core.Hash
	fees           *structureFees
	records        persistent.Vector[staking.Structure]
	codes          persistent.Index
	live           *staking.Ledger
	liveRoot       core.Hash
	liveActivation uint64
}

type StakingSnapshot struct {
	BaseSchema     string                  `json:"base_schema"`
	Policy         staking.Policy          `json:"policy"`
	Structures     []staking.Structure     `json:"structures"`
	Live           *staking.LedgerSnapshot `json:"execution,omitempty"`
	LiveRoot       core.Hash               `json:"execution_root,omitzero"`
	LiveActivation uint64                  `json:"execution_activation,omitempty"`
}

func (s *Store) InitializeStaking(p staking.Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.staking != nil {
		return errors.New("staking factory already initialized")
	}
	if s.totalSupply != staking.InitialSupply {
		return errors.New("staking factory v1 requires the approved initial supply and no issued rewards")
	}
	s.staking = &stakingLedger{policy: p, policyHash: p.Hash()}
	return nil
}

func (s *Store) StakingPolicy() (staking.Policy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.staking == nil {
		return staking.Policy{}, false
	}
	return s.staking.policy, true
}

func (s *Store) StakingStructure(index uint64) (staking.Structure, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.staking == nil || index == 0 || index > uint64(s.staking.records.Len()) {
		return staking.Structure{}, false
	}
	return s.staking.records.Get(int(index - 1)), true
}

func (s *Store) StakingStructureCount() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.staking == nil {
		return 0
	}
	return uint64(s.staking.records.Len())
}

func structureCodeKey(code string) (key [32]byte) {
	copy(key[:], code)
	return key
}

func (s *Store) StakingStructureByCode(code string) (staking.Structure, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.staking == nil || !staking.ValidStructureCode(code) {
		return staking.Structure{}, false
	}
	index, ok := s.staking.codes.Get(structureCodeKey(code))
	if !ok {
		return staking.Structure{}, false
	}
	return s.staking.records.Get(int(index - 1)), true
}

func (s *Store) CreateStakingStructure(chain core.Hash, owner core.AccountID, nonce, height uint64) (staking.Structure, error) {
	return s.CreateStakingStructureWithCode(chain, owner, nonce, height, "")
}

func (s *Store) CreateStakingStructureWithCode(chain core.Hash, owner core.AccountID, nonce, height uint64, code string) (staking.Structure, error) {
	return s.CreateStakingStructureWithFee(chain, owner, nonce, height, code, owner)
}
func (s *Store) CreateStakingStructureWithFee(chain core.Hash, owner core.AccountID, nonce, height uint64, code string, feeAddress core.AccountID) (staking.Structure, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero staking.Structure
	if s.staking == nil || height < s.staking.policy.ActivationHeight {
		return zero, errors.New("staking factory inactive")
	}
	if chain == (core.Hash{}) || owner.Kind != core.AccountUser || owner.Validate() != nil {
		return zero, errors.New("invalid staking creation owner or chain")
	}
	if s.totalSupply > s.staking.policy.MaxSupplyNano {
		return zero, errors.New("staking supply cap exceeded")
	}
	ownerKey := hex.EncodeToString(owner.Binary())
	nonceKey := string(owner.Binary())
	if nonce == math.MaxUint64 || s.nonces[nonceKey] != nonce {
		return zero, ErrNonce
	}
	from := s.balances[ownerKey]
	if from.Amount < staking.CreationFee {
		return zero, ErrInsufficientBalance
	}
	recipient, err := core.ParseAddress(s.staking.policy.FeeRecipient)
	if err != nil {
		return zero, err
	}
	recipientKey := hex.EncodeToString(recipient.Binary())
	to := s.balances[recipientKey]
	if ownerKey != recipientKey {
		value, carry := bits.Add64(to.Amount, staking.CreationFee, 0)
		if carry != 0 || to.Version == math.MaxUint64 || from.Version == math.MaxUint64 {
			return zero, ErrBalanceOverflow
		}
		from.Amount -= staking.CreationFee
		from.Owner, from.AssetID, from.Version = ownerKey, core.NativeAssetUMIQ, from.Version+1
		to.Amount, to.Owner, to.AssetID, to.Version = value, recipientKey, core.NativeAssetUMIQ, to.Version+1
	}
	if uint64(s.staking.records.Len()) >= staking.MaxStructures {
		return zero, errors.New("staking registry full")
	}
	record := staking.Structure{Index: uint64(s.staking.records.Len()) + 1, ID: staking.StructureID(chain, owner, nonce), Chain: chain, Owner: owner, CreatorNonce: nonce, CreatedHeight: height, Code: code}
	next := *s.staking
	if err := next.setRecipient(&record, feeAddress); err != nil {
		return zero, err
	}
	if code != "" {
		if !staking.ValidStructureCode(code) {
			return zero, errors.New("invalid staking structure code")
		}
		if !next.codes.Add(structureCodeKey(code), record.Index) {
			return zero, errors.New("staking structure code already registered")
		}
	}
	next.records = s.staking.records.Clone()
	next.records.Append(record)
	next.root = staking.AppendRoot(next.root, record)
	if ownerKey != recipientKey {
		s.putBalance(ownerKey, from)
		s.putBalance(recipientKey, to)
	}
	s.putNonce(nonceKey, nonce+1)
	s.staking = &next
	return record, nil
}

func (s *Store) stakingSnapshotLocked() *StakingSnapshot {
	if s.staking == nil {
		return nil
	}
	out := &StakingSnapshot{Policy: s.staking.policy, Structures: make([]staking.Structure, 0, s.staking.records.Len())}
	s.staking.records.Range(func(_ int, v staking.Structure) { out.Structures = append(out.Structures, v) })
	if s.staking.live != nil {
		snapshot := s.staking.live.Snapshot()
		out.Live = &snapshot
		out.LiveRoot = s.staking.liveRoot
		out.LiveActivation = s.staking.liveActivation
	}
	return out
}

func (s *Store) restoreStaking(in *StakingSnapshot) error {
	if in == nil {
		return nil
	}
	if uint64(len(in.Structures)) > staking.MaxStructures {
		return errors.New("staking registry exceeds protocol limit")
	}
	if err := in.Policy.Validate(); err != nil {
		return err
	}
	if in.Live == nil && (s.totalSupply != staking.InitialSupply || in.LiveRoot != (core.Hash{}) || in.LiveActivation != 0) {
		return errors.New("invalid factory-only supply or execution snapshot")
	}
	s.staking = &stakingLedger{policy: in.Policy, policyHash: in.Policy.Hash()}
	seen := persistent.Set{}
	var chain core.Hash
	var lastHeight uint64
	for i, record := range in.Structures {
		if record.Validate() != nil || record.Index != uint64(i)+1 || record.CreatedHeight < in.Policy.ActivationHeight || record.CreatedHeight < lastHeight || (i > 0 && record.Chain != chain) || !seen.Add([32]byte(record.ID)) {
			return errors.New("invalid staking registry snapshot")
		}
		if s.nonces[string(record.Owner.Binary())] <= record.CreatorNonce {
			return errors.New("staking creation nonce missing from snapshot")
		}
		if record.Code != "" {
			if in.Live == nil || in.LiveActivation == 0 || record.CreatedHeight < in.LiveActivation || !s.staking.codes.Add(structureCodeKey(record.Code), record.Index) {
				return errors.New("invalid or duplicate structure code in staking snapshot")
			}
		}
		if record.FeeAddress != (core.AccountID{}) {
			if in.Live == nil || in.Live.Version != 2 {
				return errors.New("staking fee address before activation")
			}
			s.staking.fees = s.staking.fees.update(record.Index, record.FeeAddress, 31)
		}
		s.staking.records.Append(record)
		s.staking.root = staking.AppendRoot(s.staking.root, record)
		chain, lastHeight = record.Chain, record.CreatedHeight
	}
	if in.Live != nil {
		if in.LiveActivation == 0 || in.LiveActivation < in.Policy.ActivationHeight {
			return errors.New("invalid staking execution activation")
		}
		if chain == (core.Hash{}) {
			chain = in.Live.Context
		}
		l, err := staking.RestoreLedger(*in.Live, in.LiveRoot, chain)
		if err != nil {
			return err
		}
		if s.totalSupply != staking.InitialSupply+l.Issued() {
			return errors.New("staking issued supply mismatch")
		}
		for _, p := range in.Live.Pools {
			record, ok := s.StakingStructure(p.Index)
			if !ok || record.ID != p.ID {
				return errors.New("staking pool outside registry")
			}
		}
		s.staking.live = &l
		s.staking.liveRoot = in.LiveRoot
		s.staking.liveActivation = in.LiveActivation
	}
	return nil
}

func (s *Store) ValidateStakingGenesis(expected *staking.Policy, chain core.Hash, checkpoint uint64) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if expected == nil {
		if s.staking != nil {
			return errors.New("checkpoint staking not authorized by genesis")
		}
		return nil
	}
	if expected.Validate() != nil || s.staking == nil || s.staking.policy != *expected {
		return errors.New("checkpoint staking policy differs from genesis")
	}
	if s.totalSupply > expected.MaxSupplyNano {
		return errors.New("checkpoint exceeds staking supply cap")
	}
	if s.staking.live != nil && (s.staking.liveActivation > checkpoint || s.staking.live.Context() != chain) {
		return errors.New("checkpoint staking execution mismatch")
	}
	if n := s.staking.records.Len(); n > 0 {
		last := s.staking.records.Get(n - 1)
		if last.Chain != chain || last.CreatedHeight > checkpoint {
			return errors.New("checkpoint staking chain or height mismatch")
		}
	}
	return nil
}
