package node

import (
	"context"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

func (n *Node) AcceptBlock(_ context.Context, b core.Block) error {
	if n.Finality != nil {
		return errors.New("uncertified block rejected; Finality Certificate required")
	}
	current := n.Store.Height()
	if b.Header.Height <= current {
		existing, err := n.Store.Block(b.Header.Height)
		if err == nil && existing.Hash() == b.Hash() {
			return nil
		}
		return errors.New("conflicting historical block")
	}
	var previous core.Hash
	if current > 0 {
		last, err := n.Store.Block(current)
		if err != nil {
			return err
		}
		previous = last.Hash()
	}
	expected := n.Consensus.Proposer(current+1, previous)
	if string(expected.ID) != string(b.Header.Proposer) {
		return errors.New("block proposer does not match APoS selection")
	}
	if err := n.Engine.Import(b); err != nil {
		return err
	}
	if n.Transactions != nil {
		if err := n.Transactions.MarkBlock(b, txindex.Finalized); err != nil {
			return err
		}
	}
	n.Pool.Remove(b.Transactions)
	return nil
}

func (n *Node) BlocksFrom(height uint64, limit int) []core.Block {
	if limit <= 0 {
		return nil
	}
	out := make([]core.Block, 0, limit)
	for h := height; h <= n.Store.Height() && len(out) < limit; h++ {
		b, err := n.Store.Block(h)
		if err != nil {
			break
		}
		out = append(out, b)
	}
	return out
}
