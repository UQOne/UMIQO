package node

import (
	"context"
	"errors"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/UQOne/UMIQO/pkg/storage"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

func (n *Node) addTransaction(tx core.Transaction) error {
	if !core.ValidChainContext(n.ChainContext) {
		return core.ErrChainContext
	}
	if err := tx.CheckMessagePolicy(); err != nil {
		return err
	}
	tx = tx.ClonePrivacyPayload()
	if err := n.Engine.ValidateGovernanceAdmission(tx); err != nil {
		return err
	}
	if err := n.Engine.ValidatePrivacyAdmission(tx); err != nil {
		return err
	}
	height := n.Store.Height() + 1
	if err := tx.VerifyForChain(n.ChainContext, height, n.MaxTxTTLBlocks, true); err != nil {
		if n.Transactions != nil {
			status := txindex.Rejected
			if errors.Is(err, core.ErrTransactionExpired) {
				status = txindex.Expired
			}
			_ = n.Transactions.SetStatus(tx.ID(), status, err.Error())
		}
		return err
	}
	if n.Transactions != nil {
		if err := n.Transactions.Received(tx); err != nil {
			return err
		}
	}
	if err := n.Pool.Add(tx); err != nil {
		if n.Transactions != nil {
			_ = n.Transactions.SetStatus(tx.ID(), txindex.Rejected, err.Error())
		}
		return err
	}
	if n.Transactions != nil {
		if err := n.Transactions.SetStatus(tx.ID(), txindex.Mempool, ""); err != nil {
			n.Pool.Remove([]core.Transaction{tx})
			return err
		}
	}
	if n.emptyBlockInterval.Load() > 0 {
		n.signalProduction()
	}
	return nil
}

func (n *Node) pruneExpired(height uint64) int {
	if !core.ValidChainContext(n.ChainContext) {
		return 0
	}
	ids := n.Pool.RemoveExpired(height)
	if n.Transactions != nil {
		for _, id := range ids {
			_ = n.Transactions.SetStatus(id, txindex.Expired, core.ErrTransactionExpired.Error())
		}
	}
	return len(ids)
}

func (n *Node) AcceptTransaction(_ context.Context, tx core.Transaction) error {
	err := n.addTransaction(tx)
	if tx.Kind == core.TxShielded && errors.Is(err, block.ErrPrivacyBusy) {
		return p2p.ErrTransactionBusy
	}
	return err
}

func (n *Node) AcceptTransactionsBatch(txs []core.Transaction) error {
	if !core.ValidChainContext(n.ChainContext) {
		return core.ErrChainContext
	}
	txs = append([]core.Transaction(nil), txs...)
	for i := range txs {
		txs[i] = txs[i].ClonePrivacyPayload()
	}
	endValidation := n.BeginAdmissionStage("transaction_context_validation")
	defer endValidation()
	if len(txs) == 0 {
		return errors.New("empty transaction batch")
	}
	for _, tx := range txs {
		if err := n.Engine.ValidatePrivacyAdmission(tx); err != nil {
			return err
		}
	}
	height := n.Store.Height() + 1
	for _, tx := range txs {
		if err := tx.VerifyForChain(n.ChainContext, height, n.MaxTxTTLBlocks, true); err != nil {
			return err
		}
	}
	endValidation()
	return n.commitAdmissionBatch(txs, func() error { return n.Pool.AddBatch(txs) })
}

func (n *Node) commitAdmissionBatch(txs []core.Transaction, register func() error) error {
	if n.Transactions != nil {
		if err := n.measureAdmission("admission_wal", func() error { return n.Transactions.ReceivedBatch(txs) }); err != nil {
			return err
		}
	}
	if err := n.measureAdmission("mempool_registration", register); err != nil {
		if n.Transactions != nil {
			_ = n.Transactions.RejectReceivedBatch(txs, err.Error())
		}
		return err
	}
	if n.Transactions != nil {
		if err := n.Transactions.SetStatusBatch(txs, txindex.Mempool, ""); err != nil {
			n.Pool.Remove(txs)
			return err
		}
	}
	if n.emptyBlockInterval.Load() > 0 {
		n.signalProduction()
	}
	return nil
}

func (n *Node) Submit(ctx context.Context, tx core.Transaction) error {
	tx = tx.ClonePrivacyPayload()
	if err := n.addTransaction(tx); err != nil {
		return err
	}
	if n.Network != nil {
		return n.Network.BroadcastTransaction(ctx, tx)
	}
	return nil
}

func (n *Node) TransactionReceipt(id core.Hash) (uvm.Receipt, bool) {
	indexed, ok := n.Store.(storage.IndexedAdapter)
	if !ok {
		return uvm.Receipt{}, false
	}
	_, height, err := indexed.Transaction(id)
	if err != nil {
		return uvm.Receipt{}, false
	}
	b, err := n.Store.Block(height)
	if err != nil {
		return uvm.Receipt{}, false
	}
	for index, tx := range b.Transactions {
		if tx.ID() == id {
			return n.Engine.Receipt(b.Hash(), index)
		}
	}
	return uvm.Receipt{}, false
}
