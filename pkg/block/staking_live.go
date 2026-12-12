package block

import (
	"errors"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/staking"
	"github.com/UQOne/UMIQO/pkg/state"
)

type stakingRuntime struct {
	upgrade shielded.BridgeUpgrade
	hash    core.Hash
}

func (e *Engine) ConfigureStakingUpgrade(u shielded.BridgeUpgrade, key []byte) (core.Hash, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.unified.Load() {
		return core.Hash{}, errors.New("legacy staking bridge is incompatible with unified coin commitments")
	}
	if e.privacy == nil || e.privacy.upgrade == nil || e.staking != nil || len(e.artifacts) != 0 {
		return core.Hash{}, errors.New("staking requires pinned privacy and pristine configuration")
	}
	if err := u.Validate(e.chainContext, e.privacy.upgradeHash, e.privacy.activation); err != nil {
		return core.Hash{}, err
	}
	policy, ok := e.state.StakingPolicy()
	if !ok || policy.DepositFeeBPS != staking.DepositFeeBPS || u.ActivationHeight < policy.ActivationHeight {
		return core.Hash{}, errors.New("staking factory policy mismatch")
	}
	pin, _ := core.ParseHash(u.VerifierKeyHash)
	for _, lane := range []chan *shielded.Verifier{e.privacy.pipeline.admission, e.privacy.pipeline.consensus} {
		for i := 0; i < cap(lane); i++ {
			v := <-lane
			err := v.ConfigureBridge(key, pin, u.ActivationHeight)
			lane <- v
			if err != nil {
				return core.Hash{}, err
			}
		}
	}
	e.staking = &stakingRuntime{u, u.Hash()}
	return shielded.CombinedUpgradeHash(e.privacy.upgradeHash, e.staking.hash), nil
}
func (e *Engine) StakingExecution() (staking.Ledger, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.StakingExecution()
}
func (e *Engine) StakingUpgrade() (shielded.BridgeUpgrade, core.Hash, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.staking == nil {
		return shielded.BridgeUpgrade{}, core.Hash{}, false
	}
	return e.staking.upgrade, e.staking.hash, true
}
func stakingBridgeReceipt(s *state.Store, o shielded.BridgeOperation) uvm.Receipt {
	l, _ := s.StakingExecution()
	index := o.TicketIndex
	if index == 0 {
		index = l.TicketCount()
	}
	ticket, _ := l.Ticket(index)
	methods := map[uint8]string{shielded.BridgeDeposit: "deposit_request", shielded.BridgeDepositClaim: "deposit_claim", shielded.BridgeWithdraw: "withdraw_request", shielded.BridgeWithdrawClaim: "withdraw_claim"}
	amount, fee := ticket.Amount, uint64(0)
	if o.Action == shielded.BridgeDeposit {
		amount = o.Statement.Burn[1]
		fee = amount / 10
		if amount%10 != 0 {
			fee++
		}
	}
	return uvm.Receipt{Contract: staking.Factory, Method: methods[o.Action], Success: true, ReturnValue: int64(index), Amount: strconv.FormatUint(amount, 10), Fee: strconv.FormatUint(fee, 10), ExecutionUnits: ShieldedExecutionUnits, ResourceLimit: o.MaxExecutionUnits}
}
