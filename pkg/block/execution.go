package block

import (
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/logix/apps"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/staking"
	"github.com/UQOne/UMIQO/pkg/state"
)

func (e *Engine) execute(base *state.Store, txs []core.Transaction, proposer []byte, height uint64, blockTime ...time.Time) (*state.Store, *blockReceipts, error) {
	return e.executeTransactions(base, txs, proposer, height, true, blockTime...)
}

func (e *Engine) executeTransactions(base *state.Store, txs []core.Transaction, proposer []byte, height uint64, finish bool, blockTime ...time.Time) (*state.Store, *blockReceipts, error) {
	if len(txs) > 0 && !core.ValidChainContext(e.chainContext) {
		return nil, nil, core.ErrChainContext
	}
	if e.upgrades.StrictMessages(height) {
		for i, tx := range txs {
			if err := tx.CheckMessagePolicy(); err != nil {
				return nil, nil, fmt.Errorf("transaction %d: %w", i, err)
			}
		}
	}
	if _, active := base.StakingExecution(); active && (e.staking == nil || height < e.staking.upgrade.ActivationHeight) {
		return nil, nil, errors.New("staking execution configuration missing")
	}
	at := base.StakingTime()
	if e.staking != nil && height >= e.staking.upgrade.ActivationHeight && len(blockTime) > 0 {
		unix := blockTime[0].Unix()
		if unix < 0 || unix > time.Now().Unix()+shielded.BridgeMaxFutureSeconds {
			return nil, nil, errors.New("staking block timestamp outside allowed clock window")
		}
		at = uint64(unix)
	}
	if base.HasShieldedState() && (e.privacy == nil || height < e.privacy.activation) {
		return nil, nil, ErrPrivacyInactive
	}
	mode := base.SignatureMode()
	if (mode != state.ClassicalSignatures || signing.IsHybrid(proposer)) && !base.IsActiveSigner(proposer) {
		return nil, nil, errors.New("active committee proposer required")
	}

	tokens, err := e.privacyProofsLocked(txs, height)
	if err != nil {
		return nil, nil, err
	}
	staged := base.Clone()
	if e.upgrades.Incremental(height) {
		staged.EnableIncrementalRoot()
	}
	if e.staking != nil {
		if err := staged.SettleStaking(e.chainContext, e.staking.upgrade, height, at); err != nil {
			return nil, nil, err
		}
	}
	if e.privacy != nil {
		if err := staged.BeginPrivacyBlock(height, e.privacy.policy()); err != nil {
			return nil, nil, err
		}
	}
	var eligible core.Hash
	if pending, ok := staged.PendingTransition(staged.Epoch().CurrentEpoch + 1); ok {
		eligible = pending.Transition.TransitionID
	}
	receipts := newBlockReceipts(txs)
	var accounts state.TransferAccounts
	for i, tx := range txs {
		if err := checkSignatureMode(staged, tx, mode); err != nil {
			return nil, nil, fmt.Errorf("transaction %d: %w", i, err)
		}
		verifyErr := tx.VerifyForChain(e.chainContext, height, e.maxTxTTLBlocks, true)
		if verifyErr != nil {
			return nil, nil, fmt.Errorf("transaction %d: %w", i, verifyErr)
		}
		if required := e.transactionExecutionUnits(tx); tx.MaxExecutionUnits < required {
			return nil, nil, fmt.Errorf("transaction %d: resource limit %d below required %d", i, tx.MaxExecutionUnits, required)
		}
		if tx.Kind == core.TxShielded {
			token := tokens[i]
			if err := staged.ApplyVerifiedPrivacyWithPolicy(token, [32]byte(e.chainContext), height, e.privacy.policy()); err != nil {
				return nil, nil, fmt.Errorf("transaction %d privacy state: %w", i, err)
			}
			if o, _, bridge := token.Bridge(); bridge {
				receipts.full = append(receipts.full, stakingBridgeReceipt(staged, o))
			} else if coin, ok := token.Operation(); ok && coin.Disclosure != nil {
				payment, _ := coin.PublicPayment()
				receipts.full = append(receipts.full, uvm.Receipt{
					Contract:       core.NativeAssetUMIQ,
					Method:         "public_payment",
					Success:        true,
					Amount:         payment.Amount,
					Fee:            "0",
					ExecutionUnits: ShieldedExecutionUnits,
					ResourceLimit:  tx.MaxExecutionUnits,
				})
			} else {
				receipts.full = append(receipts.full, uvm.Receipt{
					Contract:       core.NativeAssetUMIQ,
					Method:         "privacy",
					Success:        true,
					Fee:            "0",
					ExecutionUnits: ShieldedExecutionUnits,
					ResourceLimit:  tx.MaxExecutionUnits,
				})
			}
			continue
		}
		if tx.Kind == core.TxPublic && tx.Public.Contract == staking.Factory {
			receipt, err := e.executeStakingCall(staged, tx, height)
			if err != nil {
				return nil, nil, fmt.Errorf("transaction %d staking: %w", i, err)
			}
			receipts.full = append(receipts.full, receipt)
			continue
		}
		if tx.Kind == core.TxTransfer {
			if err := applyTransfer(staged, &accounts, tx); err != nil {
				return nil, nil, fmt.Errorf("transaction %d: %w", i, err)
			}
			receipts.addTransfer(tx.Transfer.Amount, tx.MaxExecutionUnits)
			continue
		}
		if err := staged.ConsumeNonce(tx.SenderAccountID, tx.Nonce); err != nil {
			return nil, nil, fmt.Errorf("transaction %d: %w", i, err)
		}
		if tx.IsAccountEnrollment() {
			if err := staged.EnrollAccount(tx.Sender); err != nil {
				return nil, nil, err
			}
			receipts.full = append(receipts.full, uvm.Receipt{
				Contract:       tx.Public.Contract,
				Method:         tx.Public.Method,
				Success:        true,
				ExecutionUnits: core.AccountEnrollmentUnits,
				ResourceLimit:  tx.MaxExecutionUnits,
			})
			continue
		}
		if tx.Kind == core.TxProtocol {
			if err := e.authorizeTransition(staged, tx, height); err != nil {
				return nil, nil, fmt.Errorf("transaction %d: %w", i, err)
			}
			if err := staged.ApplyValidatorTransition(e.protocolNetwork, *tx.Protocol.ValidatorSet, height); err != nil {
				return nil, nil, fmt.Errorf("transaction %d: %w", i, err)
			}
			receipts.full = append(receipts.full, uvm.Receipt{
				Contract:       "protocol",
				Method:         "validator_set_transition",
				Success:        true,
				ExecutionUnits: e.transactionExecutionUnits(tx),
			})
		} else if tx.Kind == core.TxPrivate {
			if err := e.proofs.Verify(*tx.Private); err != nil {
				return nil, nil, fmt.Errorf("transaction %d proof: %w", i, err)
			}
			apply := staged.ApplyPrivate
			if !e.upgrades.StrictMessages(height) {
				apply = staged.ApplyHistoricalPrivate
			}
			if err := apply(*tx.Private); err != nil {
				return nil, nil, fmt.Errorf("transaction %d: %w", i, err)
			}
			receipts.full = append(receipts.full, uvm.Receipt{Contract: "private", Method: "commit", Success: true})
		} else {
			if tx.ExecutionID != nil && !staged.ApplyExecution(*tx.ExecutionID) {
				receipts.full = append(receipts.full, uvm.Receipt{Contract: tx.Public.Contract, Method: tx.Public.Method, Success: true, Duplicate: true})
				continue
			}
			if e.logixHeight != 0 && height >= e.logixHeight && tx.Public.Contract == apps.Registry && tx.Public.Method == "deploy" {
				receipt, err := e.installLogix(staged, tx)
				if err != nil {
					return nil, nil, fmt.Errorf("transaction %d deploy: %w", i, err)
				}
				receipts.full = append(receipts.full, receipt)
				continue
			}
			if deployed, ok := staged.App(tx.Public.Contract); ok {
				if e.logixHeight == 0 || height < e.logixHeight {
					return nil, nil, errors.New("Logix upgrade inactive")
				}
				if deployed.Program != nil {
					signer, err := core.ParseAccountID(tx.SenderAccountID)
					if err != nil {
						return nil, nil, err
					}
					receipt := apps.Execute(staged, deployed, tx.Public.Method, tx.Public.Args, signer, e.vm.ExecutionUnitLimit)
					if !receipt.Success {
						return nil, nil, fmt.Errorf("transaction %d: %s", i, receipt.Error)
					}
					receipts.full = append(receipts.full, receipt)
					continue
				}
			}
			program, ok := e.programs[tx.Public.Contract]
			if deployed, exists := staged.App(tx.Public.Contract); exists && deployed.Legacy != nil {
				program, ok = *deployed.Legacy, true
			}
			if !ok {
				return nil, nil, fmt.Errorf("contract %q not deployed", tx.Public.Contract)
			}
			fn, ok := program.Functions[tx.Public.Method]
			if !ok {
				return nil, nil, fmt.Errorf("method %q not found", tx.Public.Method)
			}
			switch fn.Permission {
			case "", "public":
			case "validator":
				if string(tx.Sender) != string(proposer) {
					return nil, nil, fmt.Errorf("transaction %d: validator permission required", i)
				}
			default:
				return nil, nil, fmt.Errorf("transaction %d: unsupported permission %q", i, fn.Permission)
			}
			receipt := e.vm.ExecuteReceipt(program, tx.Public.Method, tx.Public.Args, staged, e.programs)
			if !receipt.Success {
				return nil, nil, fmt.Errorf("transaction %d execution: %s", i, receipt.Error)
			}
			receipts.full = append(receipts.full, receipt)
		}
	}
	if finish {
		if e.privacy != nil {
			if err := staged.EndPrivacyBlock(height, e.privacy.policy()); err != nil {
				return nil, nil, err
			}
		}
		if err := staged.ActivateBoundary(height, eligible); err != nil {
			return nil, nil, err
		}
	}
	if err := staged.CheckSupplyInvariant(); err != nil {
		return nil, nil, err
	}
	return staged, receipts, nil
}
