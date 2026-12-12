package block

import (
	"context"

	"github.com/UQOne/UMIQO/pkg/logix/apps"
)

type NFTSnapshot struct {
	apps.NFT543
	ChainContext    string `json:"chain_context"`
	FinalizedHeight uint64 `json:"finalized_height"`
	BlockHash       string `json:"block_hash"`
	StateRoot       string `json:"state_root"`
}

func (e *Engine) NFT543(ctx context.Context, contract string, id int64) (NFTSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return NFTSnapshot{}, err
	}
	if !e.mu.TryLock() {
		return NFTSnapshot{}, ErrSimulationBusy
	}
	item, err := apps.ReadUMIQ543(e.state, contract, id)
	height, chain := e.store.Height(), e.chainContext
	e.mu.Unlock()
	if err != nil {
		return NFTSnapshot{}, err
	}
	if height == 0 {
		return NFTSnapshot{}, apps.ErrNotUMIQ543
	}
	b, err := e.store.Block(height)
	if err != nil {
		return NFTSnapshot{}, err
	}
	return NFTSnapshot{NFT543: item, ChainContext: chain.String(), FinalizedHeight: height, BlockHash: b.Hash().String(), StateRoot: b.Header.StateRoot.String()}, ctx.Err()
}
