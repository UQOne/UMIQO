package node

import (
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
)

func (n *Node) preparePublicChild(parent core.Block) (prebuiltProposal, bool) {
	started := time.Now()
	snapshot := n.Pool.PublicChildSnapshot(parent)
	if snapshot == nil || snapshot.Len() == 0 {
		return prebuiltProposal{}, false
	}
	count := snapshot.Len()
	limits := n.Engine.Limits()
	if n.Engine.BinaryBlocksAt(parent.Header.Height + 1) {
		snapshot.MinBytes = snapshot.MinBinaryBytes
	}
	take := min(count, limits.MaxBytes/snapshot.MinBytes)
	if snapshot.MinUnits != 0 {
		take = int(min(uint64(take), limits.MaxExecutionUnits/snapshot.MinUnits))
	}
	prefix := snapshot.AppendTo(nil, take)
	included, _, bytes, units, stats, err := n.Engine.SelectByCapacityAt(parent.Header.Height+1, prefix, 0)
	if err != nil || len(included) == 0 {
		return prebuiltProposal{}, false
	}
	if limits.MaxBytes-bytes >= snapshot.MinBytes && limits.MaxExecutionUnits-units >= snapshot.MinUnits &&
		limits.MaxBytes-bytes > limits.MaxBytes/8 && limits.MaxExecutionUnits-units > limits.MaxExecutionUnits/8 {
		return prebuiltProposal{}, false
	}
	selected := time.Since(started)
	block, err := n.Engine.ProposeChild(parent, included, n.Key, n.Clock())
	if err != nil {
		return prebuiltProposal{}, false
	}
	now := time.Now().UTC()
	sample := BlockFillSample{Height: block.Header.Height, CandidateTXTotal: count, ExaminedTXTotal: len(prefix), IncludedTXTotal: len(included),
		MempoolSizeAtBuildStart: count, MempoolSizeAtBuildEnd: n.Pool.Len(), SkipBytesLimit: stats.DeferredByBytes,
		SkipEULimit: stats.DeferredByEU, BlockFillBytesRatio: float64(bytes) / float64(limits.MaxBytes),
		BlockFillEURatio: float64(units) / float64(limits.MaxExecutionUnits), ExecutedDuringSelection: true,
		SelectionMS: float64(selected) / float64(time.Millisecond), BlockBuildMS: float64(time.Since(started)) / float64(time.Millisecond)}
	n.recordConsensusEventAt(block.Header.Height, 0, block.Hash(), "PUBLIC_CHILD_EXECUTED", now)
	return prebuiltProposal{Block: block, Fill: sample, BuiltAt: now, BuildMS: sample.BlockBuildMS, MemoryOnly: true}, true
}
