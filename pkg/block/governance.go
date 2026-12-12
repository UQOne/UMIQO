package block

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/state"
)

func (e *Engine) ConfigureGovernance(policy core.GovernancePolicy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.governance != nil || len(e.artifacts) != 0 {
		return errors.New("governance already configured or execution started")
	}
	p := policy.Clone()
	e.governance = &p
	return nil
}

func (e *Engine) ValidateGovernanceAdmission(tx core.Transaction) error {
	if tx.Kind != core.TxProtocol {
		return nil
	}
	if err := tx.Verify(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.governance == nil {
		return nil
	}
	tr := tx.Protocol.ValidatorSet
	if tr.NetworkID != e.protocolNetwork || tr.BaseValidatorSetHash != e.state.Epoch().ActiveValidatorSetHash {
		return errors.New("governance proposal does not match active chain state")
	}
	if tx.MaxExecutionUnits != 100_000 {
		return errors.New("governance resource reservation must be 100000 EU")
	}
	return e.authorizeTransition(e.state, tx, e.store.Height()+1)
}
func (e *Engine) authorizeTransition(staged *state.Store, tx core.Transaction, height uint64) error {
	policy := e.governance
	if staged.HybridRequired() {
		record, _ := staged.ValidatorSet(staged.Epoch().CurrentEpoch)
		policy = record.HybridGovernance
	}
	if policy == nil {
		for _, change := range tx.Protocol.ValidatorSet.Changes {
			if signing.IsHybrid(change.ConsensusKey) {
				return errors.New("hybrid validator enrollment requires threshold governance")
			}
		}
		if tx.Protocol.ValidatorSet.HybridGovernance != nil {
			return errors.New("signature migration requires threshold governance")
		}
		if tx.Protocol.Authorization != nil {
			return errors.New("governance authorization requires genesis v2")
		}
		if !signing.ValidAuthority(e.protocolAuthority) || string(tx.Sender) != string(e.protocolAuthority) {
			return errors.New("invalid protocol authority")
		}
		return nil
	}
	tr := tx.Protocol.ValidatorSet
	nextPolicy := tr.HybridGovernance
	if nextPolicy == nil {
		for _, change := range tr.Changes {
			if signing.IsHybrid(change.ConsensusKey) {
				nextPolicy = policy
				break
			}
		}
	}
	if nextPolicy != nil && e.limits.MaxBytes < nextPolicy.HybridRotationBlockBytes() {
		return errors.New("block limit must fit hybrid validator rotation")
	}
	epoch := staged.Epoch()
	if _, exists := staged.PendingTransition(tr.TargetEpoch); exists {
		return errors.New("a validator transition is already queued for this epoch")
	}
	if height > epoch.EpochEndHeight || epoch.EpochEndHeight-height < policy.MinDelayBlocks || tr.TargetEpoch != epoch.CurrentEpoch+1 {
		return errors.New("validator transition violates activation delay")
	}
	return core.VerifyGovernance(*policy, e.chainContext, *tr, tx.Protocol.Authorization)
}
