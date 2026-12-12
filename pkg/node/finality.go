package node

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

var errFinalityAlreadyInstalled = errors.New("finalized state already installed")

func (n *Node) markHeightFinalizing(height uint64, hash core.Hash) (time.Time, error) {
	cancelledAt := time.Now().UTC()
	n.mu.Lock()
	defer n.mu.Unlock()
	if height <= n.Store.Height() {
		block, err := n.Store.Block(height)
		if err != nil {
			return time.Time{}, err
		}
		if block.Hash() != hash {
			return time.Time{}, errors.New("conflicting certificate below finalized height")
		}
		return time.Time{}, errFinalityAlreadyInstalled
	}
	if n.finalizingHeight != 0 && (n.finalizingHeight != height || n.finalizingHash != hash) {
		return time.Time{}, errors.New("conflicting height is already finalizing")
	}
	if n.finalizingHeight == 0 {
		n.finalizingHeight = height
		n.finalizingHash = hash
		n.consensusStep = "FINALIZING"
		n.activeRoundHeight = 0
		n.pacemakerGeneration++
	}
	return cancelledAt, nil
}

func (n *Node) HandleFinalized(ctx context.Context, entry consensus.FinalizedBlock) error {
	return n.handleFinalizedFrom(ctx, "local-or-unknown", entry)
}

func (n *Node) HandleFinalizedFrom(ctx context.Context, source string, entry consensus.FinalizedBlock) error {
	return n.handleFinalizedFrom(ctx, source, entry)
}

func (n *Node) handleFinalizedFrom(ctx context.Context, source string, entry consensus.FinalizedBlock) error {
	if entry.Block.Hash() != entry.Certificate.BlockHash || entry.Block.Header.Height != entry.Certificate.Height || entry.Certificate.ChainContext != n.ChainContext {
		return errors.New("finalized block/certificate mismatch")
	}
	if entry.Certificate.NetworkID != n.NetworkID || entry.Certificate.Epoch != n.epoch(entry.Certificate.Height) || entry.Certificate.Phase != consensus.MessagePrecommit {
		return errors.New("finalized entry consensus domain mismatch")
	}
	if entry.Certificate.Height > n.Store.Height()+1 {
		return n.probeFutureFinality(ctx, source, entry.Certificate)
	}
	committee, committeeErr := n.committeeForHeight(entry.Certificate.Height)
	if committeeErr != nil {
		return committeeErr
	}
	if err := entry.Certificate.Verify(committee); err != nil {
		return err
	}
	return n.acceptCatchupEntry(ctx, entry)
}

func (n *Node) finalize(ctx context.Context, entry consensus.FinalizedBlock) error {
	lockStarted := time.Now()
	n.finalizeMu.Lock()
	lockWait := time.Since(lockStarted)
	defer n.finalizeMu.Unlock()
	height := entry.Block.Header.Height
	if height <= n.Store.Height() {
		existing, err := n.Store.Block(height)
		if err == nil && existing.Hash() == entry.Block.Hash() {
			return n.Finality.Append(entry)
		}
		return errors.New("FINALIZED block would be reverted")
	}
	if height != n.Store.Height()+1 {
		return errors.New("finality gap")
	}
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "STATE_COMMIT_STARTED")
	n.recordConsensusEventAt(height, entry.Certificate.Round, entry.Block.Hash(), "COMMIT_LOCK_ACQUIRED", time.Now().UTC())
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "FINALITY_LOG_APPEND_STARTED")
	logStarted := time.Now()
	fsyncsBefore := n.Finality.Metrics().FsyncTotal
	if err := n.Finality.Append(entry); err != nil {
		return err
	}
	logFinished := time.Now()
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "FINALITY_LOG_FSYNC_FINISHED")
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "PREPARED_STATE_APPLY_STARTED")
	preparedMetrics, err := n.Engine.ImportPrepared(entry.Block)
	if err != nil {
		return err
	}
	if n.epochState != nil {
		if err = n.epochState.ApplyFinalized(height); err != nil {
			return fmt.Errorf("activate epoch after finalized height %d: %w", height, err)
		}
	}
	commitFinished := time.Now()
	logMetrics := n.Finality.Metrics()
	n.metricsMu.Lock()
	n.stateCommitSamples.add(5000, StateCommitSample{
		Height:              height,
		Transactions:        len(entry.Block.Transactions),
		CommitLockWaitMS:    float64(lockWait) / float64(time.Millisecond),
		FinalityLogTotalMS:  float64(logFinished.Sub(logStarted)) / float64(time.Millisecond),
		FinalityLogEncodeMS: logMetrics.LastEncodeMS,
		FinalityLogAppendMS: logMetrics.LastAppendMS,
		FinalityLogFsyncMS:  logMetrics.LastFsyncMS,
		ArtifactLookupMS:    float64(preparedMetrics.ArtifactLookup) / float64(time.Millisecond),
		DerivedBlockWriteMS: float64(preparedMetrics.BlockWrite) / float64(time.Millisecond),
		StateInstallMS:      float64(preparedMetrics.StateInstall) / float64(time.Millisecond),
		TotalCommitMS:       float64(commitFinished.Sub(logStarted)) / float64(time.Millisecond),
		FsyncCount:          logMetrics.FsyncTotal - fsyncsBefore,
		ObjectsChanged:      preparedMetrics.ObjectsChanged,
	})
	n.metricsMu.Unlock()
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "PREPARED_STATE_APPLY_FINISHED")
	n.recordCollectorFinalized(entry.Certificate.Round)
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "STATE_COMMIT_FINISHED")
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "FC_STATE_APPLY_FINISHED_AT")
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "FINALIZED")
	n.recordConsensusEvent(height, entry.Certificate.Round, entry.Block.Hash(), "HEIGHT_ADVANCED")
	n.retireFinalizedTransactions(entry)
	n.mu.Lock()
	for hash, candidate := range n.candidates {
		if candidate.Header.Height <= height {
			delete(n.candidates, hash)
			delete(n.proposalRounds, hash)
		}
	}
	n.prunePrebuiltChildrenLocked(height, entry.Block.Hash())
	delete(n.pendingCertificates, entry.Block.Hash())
	delete(n.validQC, height)
	n.round = 0
	n.finalizingHeight = 0
	n.finalizingHash = core.Hash{}
	n.activeRoundHeight = 0
	n.activeRound = 0
	n.consensusStep = "PROPOSE"
	n.pacemakerGeneration++
	n.roundStartedAt = n.Clock().UTC()
	n.recoveryBroadcast = false
	n.lastRecoveryRound = 0
	for key := range n.recoveryHints {
		delete(n.recoveryHints, key)
	}
	historical := n.catchupMode != "LIVE" && height < n.catchupTargetHeight
	rejoin := n.catchupMode != "LIVE" && height >= n.catchupTargetHeight
	n.mu.Unlock()
	if rejoin {
		n.finishCatchupLocked()
	}
	n.recordConsensusEvent(height+1, 0, core.Hash{}, "NEXT_HEIGHT_READY")
	select {
	case n.finalizedSignal <- struct{}{}:
	default:
	}
	if max := int(n.prebuildMax.Load()); max > 0 && n.hasPrebuiltChild(entry.Block.Hash(), height+1) {
		if committee, committeeErr := n.committeeForHeight(height + 1); committeeErr == nil {
			if proposer, proposerErr := proposerForCommittee(committee, height+1, 0, entry.Block.Hash()); proposerErr == nil && string(proposer.ID) == string(signing.Public(n.Key)) {
				n.recordConsensusEvent(height+1, 0, core.Hash{}, "PROPOSER_FASTPATH_TRIGGERED")
				go func() {
					_, _ = n.ProduceReady(ctx, max)
				}()
			}
		}
	}
	if !historical {
		if network, err := n.consensusNetwork(); err == nil {
			_ = network.BroadcastFinalized(ctx, entry)
		}
	}
	if gate, ok := n.Network.(interface {
		RefreshNodeStake(consensus.FinalizedBlock)
	}); ok {
		gate.RefreshNodeStake(entry)
	}
	go n.pruneFinalizedConsensus(entry)
	return nil
}

func (n *Node) retireFinalizedTransactions(entry consensus.FinalizedBlock) {
	height, round, hash := entry.Block.Header.Height, entry.Certificate.Round, entry.Block.Hash()
	var ids []core.Hash
	if n.Transactions != nil {
		n.recordConsensusEvent(height, round, hash, "TX_INDEX_UPDATE_STARTED")
		ids = n.Transactions.MarkCanonicalBlock(entry.Block)
		n.recordConsensusEvent(height, round, hash, "TX_INDEX_UPDATE_FINISHED")
	}
	n.recordConsensusEvent(height, round, hash, "MEMPOOL_CLEANUP_STARTED")
	if ids != nil {
		n.Pool.RemoveIDs(ids)
	} else {
		n.Pool.Remove(entry.Block.Transactions)
	}
	n.recordConsensusEvent(height, round, hash, "MEMPOOL_CLEANUP_FINISHED")
}

func (n *Node) pruneFinalizedConsensus(entry consensus.FinalizedBlock) {
	height, round, hash := entry.Block.Header.Height, entry.Certificate.Round, entry.Block.Hash()
	if n.BeforeConsensusPrune != nil && n.BeforeConsensusPrune(height, hash) != nil {
		return
	}
	_ = n.ProposalStore.RemoveFinalized(height)
	_ = n.VoteGuard.RemoveFinalized(height)
	n.recordConsensusEvent(height, round, hash, "DERIVED_FINALIZATION_FINISHED")
}

func (n *Node) FinalizedFrom(height uint64, limit int) []consensus.FinalizedBlock {
	if n.Finality == nil || limit <= 0 {
		return nil
	}
	out := []consensus.FinalizedBlock{}
	transfers := 0
	for h := height; h <= n.Finality.Height() && len(out) < limit; h++ {
		entry, err := n.Finality.Entry(h)
		if err != nil {
			break
		}
		out = append(out, entry)
		for i := range entry.Block.Transactions {
			if tx := &entry.Block.Transactions[i]; tx.Kind == core.TxTransfer && tx.FormatVersion == 4 {
				transfers++
			}
		}
		if transfers >= 1100 {
			break
		}
	}
	return out
}

func (n *Node) LastFinalized() (consensus.FinalizedBlock, bool) {
	if n.Finality == nil {
		return consensus.FinalizedBlock{}, false
	}
	return n.Finality.Last()
}
