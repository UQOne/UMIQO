package node

import (
	"context"
	"errors"
	"fmt"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/edverify"
	"github.com/UQOne/UMIQO/pkg/mempool"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

var ErrBatchUnavailable = errors.New("transfer batch admission unavailable")

func (n *Node) SubmitTransferBatch(ctx context.Context, txs []core.Transaction) ([]core.Hash, error) {
	return n.SubmitTransferBatchWhenReady(ctx, txs, nil)
}

func (n *Node) SubmitTransferBatchWhenReady(ctx context.Context, txs []core.Transaction, wait func() error) ([]core.Hash, error) {
	if len(txs) == 0 || len(txs) > p2p.MaxPublicBatchTransfers {
		return nil, errors.New("invalid public transfer count")
	}
	ids, err := n.verifyTransferBatch(ctx, txs)
	if err != nil {
		return nil, err
	}
	if wait != nil {
		if err := wait(); err != nil {
			return nil, err
		}
	}
	height := n.Store.Height() + 1
	policies := n.Engine.TransferPolicyErrors(txs)
	var finalized []bool
	if n.Transactions != nil {
		finalized = n.Transactions.FinalizedMask(ids)
	}
	present := n.Pool.ContainsBatch(ids)
	filter := present != nil || finalized != nil
	pending := txs
	if filter {
		pending = make([]core.Transaction, 0, len(txs))
	}
	for i, tx := range txs {
		if finalized != nil && finalized[i] {
			continue
		}
		if err := tx.CheckChainWindow(n.ChainContext, height, n.MaxTxTTLBlocks, true); err != nil {
			return nil, fmt.Errorf("transfer %d: %w", i, err)
		}
		if policies != nil && policies[i] != nil {
			return nil, fmt.Errorf("transfer %d: %w", i, policies[i])
		}
		if filter && (present == nil || !present[i]) {
			pending = append(pending, tx)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(pending) > 0 {
		err := n.commitAdmissionBatch(pending, func() error { return n.Pool.AddBatch(pending) })
		if errors.Is(err, mempool.ErrFull) {
			return nil, errors.Join(p2p.ErrTransactionBusy, err)
		}
		if err != nil {
			return nil, errors.Join(ErrBatchUnavailable, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if n.hasBroadcastRecipients() {
		for i, tx := range txs {
			if finalized != nil && finalized[i] {
				continue
			}
			if err := n.Network.BroadcastTransaction(ctx, tx); err != nil {
				return nil, errors.Join(ErrBatchUnavailable, err)
			}
		}
	}
	return ids, nil
}

func (n *Node) verifyTransferBatch(ctx context.Context, txs []core.Transaction) ([]core.Hash, error) {
	if !core.ValidChainContext(n.ChainContext) {
		return nil, core.ErrChainContext
	}
	if edverify.Enabled() {
		candidates := make([]edverify.Candidate, 0, len(txs))
		for _, tx := range txs {
			if c, ok := tx.EdwardsCandidate(); ok {
				candidates = append(candidates, c)
			}
		}
		edverify.Prime(ctx, candidates)
	}
	ids := make([]core.Hash, len(txs))
	errs := make([]error, len(txs))
	err := n.AdmissionWorkers.RunContext(ctx, len(txs), func(i int) error {
		tx := &txs[i]
		switch {
		case tx.Kind != core.TxTransfer || tx.FormatVersion != 4:
			errs[i] = fmt.Errorf("transfer %d requires a hybrid tx/v4 transfer", i)
		case tx.ChainContext != n.ChainContext:
			errs[i] = fmt.Errorf("transfer %d: chain context mismatch", i)
		default:
			id, err := tx.VerifyAndRememberID()
			if err != nil {
				errs[i] = fmt.Errorf("transfer %d: %w", i, err)
			}
			ids[i] = id
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	seen := make(map[core.Hash]struct{}, len(txs))
	for i, id := range ids {
		if errs[i] != nil {
			return nil, errs[i]
		}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("duplicate transfer at %d", i)
		}
		seen[id] = struct{}{}
	}
	return ids, nil
}
