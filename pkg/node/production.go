package node

import (
	"bytes"
	"context"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

func (n *Node) Produce(ctx context.Context, max int) (core.Block, error) {
	if n.ProductionPaused() {
		return core.Block{}, ErrProductionPaused
	}
	if n.Finality != nil {
		return n.propose(ctx, max, nil, false)
	}
	var previous core.Hash
	if n.Store.Height() > 0 {
		b, err := n.Store.Block(n.Store.Height())
		if err != nil {
			return core.Block{}, err
		}
		previous = b.Hash()
	}
	expected := n.Consensus.Proposer(n.Store.Height()+1, previous)
	pub := signing.Public(n.Key)
	if !bytes.Equal(expected.ID, pub) {
		return core.Block{}, ErrNotProposer
	}
	expired := n.pruneExpired(n.Store.Height() + 1)
	buildStarted := time.Now()
	txs, fillSample, selectErr := n.selectBlockTransactions(n.Store.Height()+1, 0, max, expired)
	if selectErr != nil {
		return core.Block{}, selectErr
	}
	b, err := n.Engine.Build(txs, n.Key, time.Now())
	if err != nil {
		return core.Block{}, err
	}
	fillSample.BlockBuildMS = float64(time.Since(buildStarted)) / float64(time.Millisecond)
	n.recordBlockFillSample(fillSample)
	n.Pool.Remove(txs)
	if n.Transactions != nil {
		if err = n.Transactions.MarkBlock(b, txindex.Finalized); err != nil {
			return b, err
		}
	}
	if n.Network != nil {
		if err = n.Network.BroadcastBlock(ctx, b); err != nil {
			return b, err
		}
	}
	return b, nil
}

func (n *Node) ProduceFromPacemaker(ctx context.Context, max int, token PacemakerToken) (core.Block, error) {
	if n.ProductionPaused() {
		return core.Block{}, ErrProductionPaused
	}
	if n.Finality == nil {
		return n.Produce(ctx, max)
	}
	return n.propose(ctx, max, &token, false)
}

func (n *Node) ProduceReady(ctx context.Context, max int) (core.Block, error) {
	if n.ProductionPaused() {
		return core.Block{}, ErrProductionPaused
	}
	if n.Finality == nil {
		return n.Produce(ctx, max)
	}
	return n.propose(ctx, max, nil, true)
}

func (n *Node) SetProductionPaused(paused bool) {
	n.productionPaused.Store(paused)
	if !paused {
		n.productionMaxHeight.Store(0)
		n.signalProduction()
	}
}

func (n *Node) AllowProductionBlocks(blocks uint64) {
	n.productionMaxHeight.Store(n.Store.Height() + blocks)
	n.productionPaused.Store(false)
	n.signalProduction()
}

func (n *Node) signalProduction() {
	select {
	case n.productionSignal <- struct{}{}:
	default:
	}
}

func (n *Node) ProductionPaused() bool {
	limit := n.productionMaxHeight.Load()
	return n.productionPaused.Load() || (limit > 0 && n.Store.Height() >= limit)
}
