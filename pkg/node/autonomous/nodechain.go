package autonomous

import (
	"context"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/storage"
)

type NodeChain struct{ Node *node.Node }

func (c NodeChain) FinalizedHeight() uint64    { return c.Node.Store.Height() }
func (c NodeChain) Nonce(sender []byte) uint64 { return c.Node.Engine.Nonce(sender) }
func (c NodeChain) Submit(ctx context.Context, tx core.Transaction) error {
	return c.Node.Submit(ctx, tx)
}
func (c NodeChain) PrepareTransaction(tx *core.Transaction) {
	tx.ChainContext = c.Node.ChainContext
	tx.ValidUntilHeight = c.Node.Store.Height() + c.Node.MaxTxTTLBlocks
	if tx.MaxExecutionUnits == 0 {
		tx.MaxExecutionUnits = 100_000
	}
}
func (c NodeChain) FinalizedTransaction(id core.Hash) bool {
	indexed, ok := c.Node.Store.(storage.IndexedAdapter)
	if !ok {
		return false
	}
	_, _, err := indexed.Transaction(id)
	return err == nil
}

var _ Chain = NodeChain{}
