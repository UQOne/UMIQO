package block

import (
	"errors"
	"fmt"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/staking"
	"github.com/UQOne/UMIQO/pkg/state"
)

func (e *Engine) StakingPolicy() (staking.Policy, uint64, uint64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.state.StakingPolicy()
	return p, e.state.StakingStructureCount(), e.store.Height(), ok
}

func (e *Engine) StakingStructure(index uint64) (staking.Structure, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.StakingStructure(index)
}

func (e *Engine) StakingStructureByCode(code string) (staking.Structure, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.StakingStructureByCode(code)
}

func (e *Engine) executeStakingCall(staged *state.Store, tx core.Transaction, height uint64) (uvm.Receipt, error) {
	var receipt uvm.Receipt
	if tx.ExecutionID != nil || tx.Protocol != nil || tx.Fee != 0 || tx.MaxExecutionUnits != staking.CreateExecutionUnits {
		return receipt, errors.New("invalid signed staking factory call")
	}
	if e.chainContext == (core.Hash{}) || tx.ChainContext != e.chainContext {
		return receipt, errors.New("staking factory requires configured chain context")
	}
	owner, err := core.ParseAccountID(tx.SenderAccountID)
	if err != nil {
		return receipt, err
	}
	args := tx.Public.Args
	feeEnabled := e.staking != nil && height >= e.staking.upgrade.ActivationHeight && e.staking.upgrade.VersionAt(height) == shielded.BridgeUpgradeVersion
	switch tx.Public.Method {
	case "set_fee_address":
		if !feeEnabled || len(args) != 9 || args[0] < 1 || uint64(args[0]) > staking.MaxStructures {
			return receipt, errors.New("invalid staking fee address call")
		}
		dest, err := staking.DecodeFeeAddress(args[1:])
		if err != nil {
			return receipt, err
		}
		if err = staged.SetStructureFeeAddress(e.chainContext, owner, uint64(args[0]), tx.Nonce, dest); err != nil {
			return receipt, err
		}
		return uvm.Receipt{Contract: staking.Factory, Method: "set_fee_address", Success: true, ReturnValue: args[0], Amount: "0", Fee: "0", ExecutionUnits: staking.CreateExecutionUnits, ResourceLimit: tx.MaxExecutionUnits}, nil
	case "withdraw_address":
		if len(args) != 1 || args[0] < 1 || uint64(args[0]) > staking.MaxStructures {
			return receipt, errors.New("withdrawal requires a structure index")
		}
		amount, err := staged.WithdrawStakeAddress(owner, uint64(args[0]), tx.Nonce)
		if err != nil {
			return receipt, err
		}
		return uvm.Receipt{Contract: staking.Factory, Method: "withdraw_address", Success: true, Amount: fmt.Sprint(amount), Fee: "0", ExecutionUnits: staking.CreateExecutionUnits, ResourceLimit: tx.MaxExecutionUnits}, nil
	case "create":
	default:
		return receipt, errors.New("unknown staking method")
	}
	var code string
	recipient := owner
	if len(args) == 9 && feeEnabled {
		recipient, err = staking.DecodeFeeAddress(args[1:])
		if err != nil {
			return receipt, err
		}
		if args[0] == 0 {
			args = nil
		} else {
			args = args[:1]
		}
	}
	if len(args) != 0 {
		if len(args) != 1 || e.staking == nil || e.staking.upgrade.VersionAt(height) == shielded.BridgeUpgradeVersionLegacy || height < e.staking.upgrade.ActivationHeight {
			return receipt, errors.New("unexpected staking creation arguments")
		}
		code, err = staking.DecodeStructureCode(args[0])
		if err != nil {
			return receipt, err
		}
	}
	record, err := staged.CreateStakingStructureWithFee(e.chainContext, owner, tx.Nonce, height, code, recipient)
	if err != nil {
		return receipt, err
	}
	return uvm.Receipt{Contract: staking.Factory, Method: "create", Success: true, ReturnValue: int64(record.Index), Amount: fmt.Sprint(staking.CreationFee), Fee: "0", ExecutionUnits: staking.CreateExecutionUnits, ResourceLimit: tx.MaxExecutionUnits}, nil
}
