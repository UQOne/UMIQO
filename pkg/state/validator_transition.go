package state

import (
	"errors"
	"math/bits"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func (s *Store) ApplyValidatorTransition(network string, transition core.ValidatorSetTransition, finalizedHeight uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if transition.NetworkID != network {
		return errors.New("protocol transition network mismatch")
	}
	if transition.BaseValidatorSetHash != s.epoch.ActiveValidatorSetHash {
		return errors.New("protocol transition base set mismatch")
	}
	if transition.TargetEpoch <= s.epoch.CurrentEpoch {
		return errors.New("protocol transition targets past epoch")
	}
	if finalizedHeight == s.epoch.EpochEndHeight {
		if transition.TargetEpoch != s.epoch.CurrentEpoch+2 {
			return errors.New("boundary transition must target epoch N+2")
		}
		if _, exists := s.pendingTransitions[s.epoch.CurrentEpoch+1]; exists {
			return errors.New("cannot queue N+2 transition before pending N+1 activation")
		}
	} else if transition.TargetEpoch != s.epoch.CurrentEpoch+1 {
		return errors.New("transition must target next epoch")
	}
	if existing, ok := s.pendingTransitions[transition.TargetEpoch]; ok {
		if existing.Transition.TransitionID == transition.TransitionID {
			return nil
		}
		return errors.New("conflicting transition for target epoch")
	}
	changes := append([]core.ValidatorChange(nil), transition.Changes...)
	if !sort.SliceIsSorted(changes, func(i, j int) bool { return changes[i].ValidatorID < changes[j].ValidatorID }) {
		return errors.New("validator changes are not canonically ordered")
	}
	active := s.validatorSets[s.epoch.CurrentEpoch]
	byID := map[string]core.ProtocolValidator{}
	for _, v := range active.Validators {
		byID[v.ValidatorID] = v
	}
	for _, c := range changes {
		switch c.Type {
		case core.ValidatorAdd:
			if _, ok := byID[c.ValidatorID]; ok {
				return errors.New("validator already exists")
			}
			byID[c.ValidatorID] = core.ProtocolValidator{ValidatorID: c.ValidatorID, ConsensusKey: append([]byte(nil), c.ConsensusKey...), VotingWeight: c.VotingWeight}
		case core.ValidatorRemove:
			if _, ok := byID[c.ValidatorID]; !ok {
				return errors.New("validator does not exist")
			}
			delete(byID, c.ValidatorID)
		case core.ValidatorUpdateWeight:
			v, ok := byID[c.ValidatorID]
			if !ok {
				return errors.New("validator does not exist")
			}
			v.VotingWeight = c.VotingWeight
			byID[c.ValidatorID] = v
		case core.ValidatorRotateKey:
			v, ok := byID[c.ValidatorID]
			if !ok {
				return errors.New("validator does not exist")
			}
			v.ConsensusKey = append([]byte(nil), c.ConsensusKey...)
			byID[c.ValidatorID] = v
		default:
			return errors.New("unknown validator change")
		}
	}
	vals := make([]core.ProtocolValidator, 0, len(byID))
	for _, v := range byID {
		vals = append(vals, v)
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i].ValidatorID < vals[j].ValidatorID })
	var total uint64
	for _, v := range vals {
		var c uint64
		total, c = bits.Add64(total, v.VotingWeight, 0)
		if c != 0 {
			return errors.New("validator weight overflow")
		}
	}
	hasHybrid := func(vals []core.ProtocolValidator) bool {
		for _, v := range vals {
			if signing.IsHybrid(v.ConsensusKey) {
				return true
			}
		}
		return false
	}
	usesSHA3 := func(vs []core.ProtocolValidator) bool {
		for _, v := range vs {
			if signing.UsesSHA3(v.ConsensusKey) {
				return true
			}
		}
		return false
	}
	if usesSHA3(active.Validators) || usesSHA3(vals) {
		for _, v := range vals {
			if !signing.UsesSHA3(v.ConsensusKey) {
				return errors.New("SHA3 consensus requires a complete SHA3 validator set")
			}
		}
	}
	if hasHybrid(active.Validators) && !hasHybrid(vals) {
		return errors.New("cannot close hybrid migration window by reverting validator keys")
	}
	policy := active.HybridGovernance
	if transition.HybridGovernance != nil {
		if transition.HybridGovernance.MinDelayBlocks >= s.epoch.EpochEndHeight-s.epoch.EpochStartHeight+1 {
			return errors.New("hybrid governance delay must fit epoch")
		}
		policy = transition.HybridGovernance
	}
	result := ValidatorSetRecord{
		HybridGovernance: policy.Copy(),
		Epoch:            transition.TargetEpoch,
		Validators:       vals,
		TotalWeight:      total,
		Quorum:           total - total/3,
		ActivationHeight: s.epoch.EpochEndHeight + 1,
	}
	result.ValidatorSetHash = validatorSetHash(vals)
	if err := validateSet(result); err != nil {
		return err
	}
	s.pendingTransitions[transition.TargetEpoch] = PendingValidatorTransition{
		Transition:       core.CloneValidatorTransition(transition),
		ResultingSetHash: result.ValidatorSetHash,
		FinalizedHeight:  finalizedHeight,
	}
	if s.index.enabled {
		putRecord(&s.index, keyTransition, number(transition.TargetEpoch), s.pendingTransitions[transition.TargetEpoch])
	}
	return nil
}

func (s *Store) ActivateBoundary(height uint64, eligibleTransition core.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if height != s.epoch.EpochEndHeight {
		return nil
	}
	next := s.epoch.CurrentEpoch + 1
	active := s.validatorSets[s.epoch.CurrentEpoch]
	result := ValidatorSetRecord{
		HybridGovernance: active.HybridGovernance.Copy(),
		Epoch:            next,
		Validators:       cloneSet(active).Validators,
		ActivationHeight: height + 1,
	}
	if p, ok := s.pendingTransitions[next]; ok && p.Transition.TransitionID == eligibleTransition {
		if p.Transition.HybridGovernance != nil {
			result.HybridGovernance = p.Transition.HybridGovernance.Copy()
		}
		tmp := map[string]core.ProtocolValidator{}
		for _, v := range active.Validators {
			tmp[v.ValidatorID] = v
		}
		for _, c := range p.Transition.Changes {
			switch c.Type {
			case core.ValidatorAdd:
				tmp[c.ValidatorID] = core.ProtocolValidator{ValidatorID: c.ValidatorID, ConsensusKey: c.ConsensusKey, VotingWeight: c.VotingWeight}
			case core.ValidatorRemove:
				delete(tmp, c.ValidatorID)
			case core.ValidatorUpdateWeight:
				v := tmp[c.ValidatorID]
				v.VotingWeight = c.VotingWeight
				tmp[c.ValidatorID] = v
			case core.ValidatorRotateKey:
				v := tmp[c.ValidatorID]
				v.ConsensusKey = c.ConsensusKey
				tmp[c.ValidatorID] = v
			}
		}
		result.Validators = nil
		for _, v := range tmp {
			result.Validators = append(result.Validators, v)
		}
		sort.Slice(result.Validators, func(i, j int) bool { return result.Validators[i].ValidatorID < result.Validators[j].ValidatorID })
		p.Activated = true
		s.pendingTransitions[next] = p
		if s.index.enabled {
			putRecord(&s.index, keyTransition, number(next), s.pendingTransitions[next])
		}
	}
	for _, v := range result.Validators {
		result.TotalWeight += v.VotingWeight
	}
	result.Quorum = result.TotalWeight - result.TotalWeight/3
	result.ValidatorSetHash = validatorSetHash(result.Validators)
	if err := validateSet(result); err != nil {
		return err
	}
	s.validatorSets[next] = result
	if s.index.enabled {
		putRecord(&s.index, keyValidators, number(next), s.validatorSets[next])
	}
	length := s.epoch.EpochEndHeight - s.epoch.EpochStartHeight + 1
	s.epoch = EpochState{
		CurrentEpoch:           next,
		EpochStartHeight:       height + 1,
		EpochEndHeight:         height + length,
		ActiveValidatorSetHash: result.ValidatorSetHash,
		ActiveTotalWeight:      result.TotalWeight,
		ActiveQuorum:           result.Quorum,
	}
	return nil
}
