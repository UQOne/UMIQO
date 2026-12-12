package node

import (
	"context"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

type prebuiltProposal struct {
	Block      core.Block
	Fill       BlockFillSample
	BuiltAt    time.Time
	BuildMS    float64
	MemoryOnly bool
}

func (n *Node) finishProduction() {
	n.productionInFlight.Store(false)
	if n.productionRetry.Swap(false) {
		n.recordConsensusEvent(n.Store.Height()+1, 0, core.Hash{}, "PRODUCER_COMPLETION_WAKE")
		n.signalProduction()
	}
}

const proposalReadinessWindow = 100 * time.Millisecond

func (n *Node) deferProposalReadiness(height uint64, parent core.Hash, max int, now time.Time) bool {
	n.mu.Lock()
	if built, ok := n.prebuiltChildren[parent]; ok && built.Block.Header.Height == height {
		n.mu.Unlock()
		return false
	}
	inFlight := n.prebuildInFlight[parent]
	n.mu.Unlock()
	if !inFlight && len(n.Pool.SelectReservedForHeight(height, max)) >= max {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.readinessHeight != height {
		if n.readinessTimer != nil {
			n.readinessTimer.Stop()
		}
		n.readinessHeight = height
		n.readinessDeadline = now.Add(proposalReadinessWindow)
		n.readinessTimer = time.AfterFunc(proposalReadinessWindow, func() {
			n.mu.Lock()
			current := n.readinessHeight == height && n.Store.Height()+1 == height
			n.mu.Unlock()
			if current {
				n.recordConsensusEvent(height, 0, parent, "PROPOSAL_READINESS_DEADLINE")
				n.signalProduction()
			}
		})
	}
	return now.Before(n.readinessDeadline)
}

func (n *Node) scheduleChildPrebuild(parent core.Block) {
	max := int(n.prebuildMax.Load())
	public := max == 0
	if parent.Header.Height != n.Store.Height()+1 {
		return
	}
	if public && (len(parent.Transactions) < 64 || n.EpochLength == 0 || parent.Header.Height%n.EpochLength == 0 || n.Pool.Len() < 2*len(parent.Transactions)-len(parent.Transactions)/8) {
		return
	}
	parentHash := parent.Hash()
	if public {
		n.mu.Lock()
		_, ready := n.prebuiltChildren[parentHash]
		busy := n.prebuildInFlight[parentHash]
		n.mu.Unlock()
		if ready || busy {
			return
		}
	}
	childHeight := parent.Header.Height + 1
	committee, err := n.committeeForHeight(childHeight)
	if err != nil {
		return
	}
	if public && (len(committee) != 1 || !signing.IsHybrid(committee[0].ID)) {
		return
	}
	expected, err := proposerForCommittee(committee, childHeight, 0, parentHash)
	if err != nil || string(expected.ID) != string(signing.Public(n.Key)) {
		return
	}
	n.mu.Lock()
	if _, ok := n.prebuiltChildren[parentHash]; ok {
		n.mu.Unlock()
		return
	}
	if n.prebuildInFlight[parentHash] {
		if public {
			n.mu.Unlock()
			return
		}
		if n.prebuildPending == nil {
			n.prebuildPending = make(map[core.Hash]core.Block)
		}
		n.prebuildPending[parentHash] = parent
		n.mu.Unlock()
		return
	}
	n.prebuildInFlight[parentHash] = true
	n.mu.Unlock()
	go func() {
		if public {
			built, ok := n.preparePublicChild(parent)
			n.finishChildPrebuild(parentHash, built, ok)
			return
		}
		started := time.Now()
		candidates := n.Pool.SelectReservedForHeight(childHeight, 0)
		if len(candidates) < max {
			eligible := n.Pool.SelectReservedThroughHeight(childHeight, 0)
			if executable, _, ok := n.Engine.FilterExecutableAfter(parentHash, eligible, signing.Public(n.Key), childHeight); ok {
				candidates = executable
			}
		}
		if len(candidates) < max {
			n.recordConsensusEvent(childHeight, 0, parentHash, "PREBUILD_INSUFFICIENT_CANDIDATES")
			n.finishChildPrebuild(parentHash, prebuiltProposal{}, false)
			return
		}
		included, _, bytes, units, stats, err := n.Engine.SelectByCapacityAt(childHeight, candidates, max)
		if err != nil {
			n.recordConsensusEvent(childHeight, 0, parentHash, "PREBUILD_CAPACITY_FAILURE")
			n.finishChildPrebuild(parentHash, prebuiltProposal{}, false)
			return
		}
		if len(included) < max {
			n.recordConsensusEvent(childHeight, 0, parentHash, "PREBUILD_CAPACITY_LIMIT")
			n.finishChildPrebuild(parentHash, prebuiltProposal{}, false)
			return
		}
		block, err := n.Engine.ProposeChild(parent, included, n.Key, n.Clock())
		if err != nil {
			eligible := n.Pool.SelectReservedThroughHeight(childHeight, 0)
			if executable, _, ok := n.Engine.FilterExecutableAfter(parentHash, eligible, signing.Public(n.Key), childHeight); ok && len(executable) >= max {
				var selectErr error
				included, _, bytes, units, stats, selectErr = n.Engine.SelectByCapacityAt(childHeight, executable, max)
				if selectErr == nil && len(included) >= max {
					block, err = n.Engine.ProposeChild(parent, included, n.Key, n.Clock())
					if err == nil {
						candidates = executable
						n.recordConsensusEvent(childHeight, 0, parentHash, "PREBUILD_RESERVATION_RECOVERED")
					}
				}
			}
		}
		if err != nil {
			n.recordConsensusEvent(childHeight, 0, parentHash, "PREBUILD_EXECUTION_FAILURE")
			n.finishChildPrebuild(parentHash, prebuiltProposal{}, false)
			return
		}
		if err = n.ProposalStore.PrepareBlock(block); err != nil {
			n.recordConsensusEvent(childHeight, 0, parentHash, "PREBUILD_DURABILITY_FAILURE")
			n.finishChildPrebuild(parentHash, prebuiltProposal{}, false)
			return
		}
		sample := BlockFillSample{Height: childHeight, Round: 0, CandidateTXTotal: len(candidates), IncludedTXTotal: len(included), MempoolSizeAtBuildStart: len(candidates), MempoolSizeAtBuildEnd: n.Pool.Len(), SkipBytesLimit: stats.DeferredByBytes, SkipEULimit: stats.DeferredByEU}
		if max > 0 {
			sample.BlockFillTXRatio = float64(len(included)) / float64(max)
		}
		limits := n.Engine.Limits()
		if limits.MaxBytes > 0 {
			sample.BlockFillBytesRatio = float64(bytes) / float64(limits.MaxBytes)
		}
		if limits.MaxExecutionUnits > 0 {
			sample.BlockFillEURatio = float64(units) / float64(limits.MaxExecutionUnits)
		}
		sample.BlockBuildMS = float64(time.Since(started)) / float64(time.Millisecond)
		builtAt := time.Now().UTC()
		n.finishChildPrebuild(parentHash, prebuiltProposal{Block: block, Fill: sample, BuiltAt: builtAt, BuildMS: sample.BlockBuildMS}, true)
		n.recordConsensusEventAt(childHeight, 0, block.Hash(), "NEXT_PROPOSAL_PREBUILT", builtAt)
		go n.armFastFCRecovery(parent)
	}()
}

func (n *Node) armFastFCRecovery(parent core.Block) {
	syncNetwork, ok := n.Network.(p2p.FinalizedSyncNetwork)
	if !ok {
		return
	}
	for _, delay := range []time.Duration{100 * time.Millisecond, 250 * time.Millisecond} {
		timer := time.NewTimer(delay)
		<-timer.C
		if n.Store.Height() >= parent.Header.Height {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		n.recordConsensusEvent(parent.Header.Height, 0, parent.Hash(), "FC_FAST_REQUEST_SENT")
		_ = syncNetwork.RequestFinalizedFrom(ctx, parent.Header.Height)
		cancel()
	}
}

func (n *Node) scheduleChildPrebuildFromCandidates() {
	height := n.Store.Height() + 1
	n.mu.Lock()
	parents := make([]core.Block, 0, 1)
	for _, candidate := range n.candidates {
		if candidate.Header.Height == height {
			parents = append(parents, candidate)
		}
	}
	n.mu.Unlock()
	for _, parent := range parents {
		n.scheduleChildPrebuild(parent)
	}
}

func (n *Node) finishChildPrebuild(parent core.Hash, built prebuiltProposal, success bool) {
	n.mu.Lock()
	delete(n.prebuildInFlight, parent)
	retry, retryPending := n.prebuildPending[parent]
	delete(n.prebuildPending, parent)
	if success {
		height := n.Store.Height()
		if built.Block.Header.Height <= height {
			success = false
		} else if built.Block.Header.Height == height+1 && height > 0 {
			head, err := n.Store.Block(height)
			if err != nil || head.Hash() != parent {
				success = false
			}
		}
	}
	if success {
		n.prebuiltChildren[parent] = built
	}
	n.mu.Unlock()
	if !success {
		if retryPending {
			n.recordConsensusEvent(retry.Header.Height+1, 0, parent, "NEXT_PROPOSAL_PREBUILD_RETRY")
			n.scheduleChildPrebuild(retry)
		}
		return
	}
	if n.Store.Height()+1 == built.Block.Header.Height {
		if head, err := n.Store.Block(n.Store.Height()); err == nil && head.Hash() == parent {
			n.recordConsensusEvent(built.Block.Header.Height, 0, built.Block.Hash(), "PREBUILT_READY_AFTER_FC_WAKE")
			n.signalProduction()
		}
	}
}

func (n *Node) prunePrebuiltChildrenLocked(height uint64, finalizedHash core.Hash) {
	if n.readinessHeight <= height {
		if n.readinessTimer != nil {
			n.readinessTimer.Stop()
		}
		n.readinessTimer = nil
		n.readinessHeight = 0
		n.readinessDeadline = time.Time{}
	}
	for parent, built := range n.prebuiltChildren {
		if built.Block.Header.Height <= height || (built.Block.Header.Height == height+1 && parent != finalizedHash) {
			delete(n.prebuiltChildren, parent)
		}
	}
	for hash, parent := range n.prebuildPending {
		if parent.Header.Height <= height {
			delete(n.prebuildPending, hash)
		}
	}
}

func (n *Node) signalCurrentBundleReady() {
	max := int(n.prebuildMax.Load())
	if max <= 0 || len(n.Pool.SelectReservedForHeight(n.Store.Height()+1, max)) < max {
		return
	}
	height := n.Store.Height() + 1
	n.recordConsensusEvent(height, 0, core.Hash{}, "CURRENT_BUNDLE_READY_WAKE")
	n.signalProduction()
}

func (n *Node) takePrebuiltChild(parent core.Hash, height uint64) (prebuiltProposal, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	built, ok := n.prebuiltChildren[parent]
	if ok {
		delete(n.prebuiltChildren, parent)
	}
	return built, ok && built.Block.Header.Height == height && built.Block.Header.PreviousHash == parent
}

func (n *Node) hasPrebuiltChild(parent core.Hash, height uint64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	built, ok := n.prebuiltChildren[parent]
	return ok && built.Block.Header.Height == height
}
