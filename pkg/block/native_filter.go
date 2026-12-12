package block

import (
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
)

func (e *Engine) filterNativeTransfersLocked(txs []core.Transaction, height uint64) (executable, rejected []core.Transaction, handled bool) {
	return e.filterNativeTransfersOnLocked(e.state, txs, height)
}

func (e *Engine) filterNativeTransfersOnLocked(base *state.Store, txs []core.Transaction, height uint64) (executable, rejected []core.Transaction, handled bool) {
	if len(txs) == 0 || height == base.Epoch().EpochEndHeight {
		return nil, nil, false
	}
	hasStake := false
	for _, tx := range txs {
		if tx.Transfer != nil && len(tx.Transfer.Recipient) == core.StakeDestinationSize {
			hasStake = true
		}
		if tx.Kind != core.TxTransfer {
			return nil, nil, false
		}
	}
	if e.unified.Load() && !e.direct.Load() {
		return nil, txs, true
	}
	mode := base.SignatureMode()
	staged := base.Clone()
	if hasStake {
		if e.staking == nil {
			return nil, nil, false
		}
		if err := staged.SettleStaking(e.chainContext, e.staking.upgrade, height, base.StakingTime()); err != nil {
			return nil, nil, false
		}
	}
	if err := staged.CheckSupplyInvariant(); err != nil {
		return nil, nil, false
	}
	var accounts state.TransferAccounts
	for _, tx := range txs {
		if !e.acceptsNative(tx) || checkSignatureMode(staged, tx, mode) != nil {
			rejected = append(rejected, tx)
			continue
		}
		expected := staged.Nonce(tx.SenderAccountID)
		if tx.Nonce > expected {
			continue
		}
		if tx.Nonce < expected {
			rejected = append(rejected, tx)
			continue
		}
		verifyErr := tx.VerifyForChain(e.chainContext, height, e.maxTxTTLBlocks, true)
		if verifyErr != nil || tx.MaxExecutionUnits < e.transactionExecutionUnits(tx) {
			rejected = append(rejected, tx)
			continue
		}
		if err := applyTransfer(staged, &accounts, tx); err != nil {
			rejected = append(rejected, tx)
			continue
		}
		executable = append(executable, tx)
	}
	return executable, rejected, true
}

func applyTransfer(staged *state.Store, accounts *state.TransferAccounts, tx core.Transaction) error {
	if len(tx.Transfer.Recipient) != core.StakeDestinationSize {
		return staged.ApplyNativeTransfer(accounts, tx.SenderAccountID, tx.Transfer.Recipient, tx.Nonce, tx.Transfer.Amount)
	}
	dest, err := core.ParseStakeDestination(tx.Transfer.Recipient)
	if err != nil {
		return err
	}
	sender, err := core.ParseAccountID(tx.SenderAccountID)
	if err != nil {
		return err
	}
	return staged.ApplyStakeDeposit(sender, dest, tx.Nonce, tx.Transfer.Amount, tx.ID())
}
