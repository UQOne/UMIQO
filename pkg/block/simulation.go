package block

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/apps"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/state"
)

const MaxSimulationUnits uint64 = 100_000

var ErrSimulationBusy = errors.New("execution snapshot busy; retry later")
var ErrSimulationInput = errors.New("invalid simulation input")

type Simulation struct {
	ChainContext              string      `json:"chain_context"`
	FinalizedHeight           uint64      `json:"finalized_height"`
	BlockHash                 string      `json:"block_hash"`
	StateRoot                 string      `json:"state_root"`
	ReadOnly                  bool        `json:"read_only"`
	StateChangesApplied       bool        `json:"state_changes_applied"`
	Success                   bool        `json:"simulation_success"`
	ExecutionLimit            uint64      `json:"execution_limit"`
	RequiredMaxExecutionUnits uint64      `json:"required_max_execution_units"`
	ValidationScope           string      `json:"validation_scope"`
	SignatureChecked          bool        `json:"signature_checked"`
	NonceChecked              bool        `json:"nonce_checked"`
	Receipt                   uvm.Receipt `json:"receipt"`
}

func (e *Engine) snapshotSimulation(ctx context.Context) (*state.Store, map[string]uvm.Program, uint64, int, Simulation, error) {
	var result Simulation
	if err := ctx.Err(); err != nil {
		return nil, nil, 0, 0, result, err
	}
	if !e.mu.TryLock() {
		return nil, nil, 0, 0, result, ErrSimulationBusy
	}
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, 0, 0, result, err
	}
	result = Simulation{ChainContext: e.chainContext.String(), FinalizedHeight: e.store.Height(), ReadOnly: true}
	if result.FinalizedHeight > 0 {
		b, err := e.store.Block(result.FinalizedHeight)
		if err != nil {
			return nil, nil, 0, 0, result, err
		}
		result.BlockHash = b.Hash().String()
		result.StateRoot = b.Header.StateRoot.String()
	} else {
		result.StateRoot = e.state.Root().String()
	}
	programs := make(map[string]uvm.Program, len(e.programs))
	for name, p := range e.programs {
		programs[name] = p
	}
	return e.state.Clone(), programs, e.vm.ExecutionUnitLimit, e.vm.MaxCallDepth, result, nil
}

func (e *Engine) SimulateCall(ctx context.Context, call core.PublicCall, limit uint64) (Simulation, error) {
	if call.Contract == "" || call.Method == "" || len(call.Args) > 64 || limit > MaxSimulationUnits {
		return Simulation{}, ErrSimulationInput
	}
	fork, programs, ceiling, depth, result, err := e.snapshotSimulation(ctx)
	if err != nil {
		return result, err
	}
	if limit == 0 {
		limit = ceiling
		if limit > MaxSimulationUnits {
			limit = MaxSimulationUnits
		}
	}
	if limit > ceiling {
		return result, fmt.Errorf("%w: execution_limit exceeds VM ceiling %d", ErrSimulationInput, ceiling)
	}
	result.ExecutionLimit = limit
	result.RequiredMaxExecutionUnits = ceiling
	result.ValidationScope = "contract_execution"
	program, ok := programs[call.Contract]
	if deployed, exists := fork.App(call.Contract); exists {
		if deployed.Program != nil {
			result.Receipt = apps.Execute(fork, deployed, call.Method, call.Args, core.AccountID{}, limit)
			result.Success = result.Receipt.Success
			return result, ctx.Err()
		}
		program, ok = *deployed.Legacy, true
	}
	if !ok {
		result.Receipt = uvm.Receipt{Contract: call.Contract, Method: call.Method, ErrorCode: uvm.ErrUnknownContract, Error: "contract not deployed"}
		return result, nil
	}
	fn, exists := program.Functions[call.Method]
	if exists && fn.Permission != "" && fn.Permission != "public" {
		result.Receipt = uvm.Receipt{Contract: call.Contract, Method: call.Method, ErrorCode: "KVM_PERMISSION_DENIED", Error: "public simulation requires public entrypoint"}
		return result, nil
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	vm := uvm.New(limit)
	vm.MaxCallDepth = depth
	result.Receipt = vm.ExecuteReceipt(program, call.Method, call.Args, fork, programs)
	result.Receipt.ResourceLimit = limit
	result.Success = result.Receipt.Success
	return result, ctx.Err()
}

func (e *Engine) SimulateTransfer(ctx context.Context, from, to []byte, amount uint64) (Simulation, error) {
	if e.unified.Load() && (!e.direct.Load() || len(to) != core.AccountIDSize || to[0] != byte(core.AccountUser)) {
		return Simulation{}, ErrUnifiedTransfer
	}
	if _, err := core.ParseAccountID(from); err != nil {
		return Simulation{}, ErrSimulationInput
	}
	if err := core.ValidateTransferRecipient(to); err != nil {
		return Simulation{}, ErrSimulationInput
	}
	if amount == 0 {
		return Simulation{}, fmt.Errorf("%w: amount must be positive", ErrSimulationInput)
	}
	fork, _, _, _, result, err := e.snapshotSimulation(ctx)
	if err != nil {
		return result, err
	}
	units := core.TransferUnits(to)
	result.ExecutionLimit, result.RequiredMaxExecutionUnits = units, units
	result.ValidationScope = "transfer_balance"
	result.Receipt = transferReceipt(amount, units)
	if len(to) == core.StakeDestinationSize {
		dest, _ := core.ParseStakeDestination(to)
		sender, _ := core.ParseAccountID(from)
		simulated := core.Transaction{Kind: core.TxTransfer, SenderAccountID: from, Nonce: fork.Nonce(from), Transfer: &core.NativeTransfer{Recipient: to, Amount: amount}}
		err = fork.ApplyStakeDeposit(sender, dest, simulated.Nonce, amount, simulated.ID())
	} else {
		err = fork.TransferUMIQ(from, to, amount)
	}
	result.Success = err == nil
	result.Receipt.Success = result.Success
	if err != nil {
		result.Receipt.Error = err.Error()
		result.Receipt.ErrorCode = "TRANSFER_REJECTED"
	}
	return result, ctx.Err()
}

type ContractInfo struct {
	Standard   string                  `json:"standard,omitempty"`
	Name       string                  `json:"name,omitempty"`
	Address    string                  `json:"address,omitempty"`
	Compiler   string                  `json:"compiler,omitempty"`
	SourceHash string                  `json:"source_sha256,omitempty"`
	Parameters map[string][]apps.Param `json:"parameters,omitempty"`
	Contract   string                  `json:"contract"`
	Functions  []uvm.ABIFunction       `json:"functions"`
}

func (e *Engine) Contracts() ([]ContractInfo, error) {
	if !e.mu.TryLock() {
		return nil, ErrSimulationBusy
	}
	defer e.mu.Unlock()
	out := make([]ContractInfo, 0, len(e.programs))
	for name, p := range e.programs {
		item := ContractInfo{Contract: name, Functions: []uvm.ABIFunction{}}
		for name, fn := range p.Functions {
			item.Functions = append(item.Functions, uvm.ABIFunction{Name: name, Parameters: append([]string{}, fn.Parameters...), Permission: fn.Permission})
		}
		sort.Slice(item.Functions, func(i, j int) bool { return item.Functions[i].Name < item.Functions[j].Name })
		out = append(out, item)
	}
	for _, r := range e.state.AppRecords() {
		id := apps.ID(r.Address)
		address, _ := r.Address.Address()
		item := ContractInfo{Contract: id, Name: r.Name(), Address: address, SourceHash: fmt.Sprintf("%x", r.Digest), Functions: []uvm.ABIFunction{}}
		if apps.IsUMIQ543(r) {
			item.Standard = apps.UMIQ543
		}
		if r.Legacy != nil {
			item.Compiler = r.Legacy.ABI.Compiler
			item.Functions = append(item.Functions, r.Legacy.ABI.Functions...)
		} else {
			item.Compiler = apps.Version
			item.Parameters = map[string][]apps.Param{}
			for name, fn := range r.Program.Functions {
				params := []string{}
				for _, p := range fn.Params {
					params = append(params, p.Name)
				}
				item.Parameters[name] = fn.Params
				item.Functions = append(item.Functions, uvm.ABIFunction{Name: name, Parameters: params, Permission: "public"})
			}
		}
		sort.Slice(item.Functions, func(i, j int) bool { return item.Functions[i].Name < item.Functions[j].Name })
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Contract < out[j].Contract })
	return out, nil
}
