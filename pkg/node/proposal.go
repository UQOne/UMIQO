package node

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

func (n *Node) propose(ctx context.Context, max int, timer *PacemakerToken, activationOnly bool) (core.Block, error) {
	if max > 0 {
		n.prebuildMax.Store(int64(max))
	}
	if !n.productionInFlight.CompareAndSwap(false, true) {
		if activationOnly {
			n.productionRetry.Store(true)
			n.recordConsensusEvent(n.Store.Height()+1, 0, core.Hash{}, "PRODUCER_BUSY_RETRY_QUEUED")
			if !n.productionInFlight.Load() && n.productionRetry.Swap(false) {
				n.signalProduction()
			}
		}
		return core.Block{}, ErrProductionInFlight
	}
	defer n.finishProduction()
	n.mu.Lock()
	readyAt := n.consensusReadyAt
	catchingUp := n.catchupMode != "LIVE"
	n.mu.Unlock()
	if catchingUp {
		return core.Block{}, ErrCatchingUp
	}
	if time.Now().Before(readyAt) {
		return core.Block{}, errors.New("consensus sync grace period")
	}
	n.mu.Lock()
	height := n.Store.Height() + 1
	if timer != nil && (timer.Height != height || timer.Round != n.round || timer.Step != n.consensusStep || timer.Generation != n.pacemakerGeneration) {
		n.mu.Unlock()
		n.staleTimerFired.Add(1)
		return core.Block{}, ErrStalePacemaker
	}
	if n.finalizingHeight != 0 {
		n.mu.Unlock()
		if timer != nil {
			n.staleTimerFired.Add(1)
		}
		return core.Block{}, ErrHeightFinalizing
	}
	needsRecoveryBroadcast := timer != nil && !n.recoveryBroadcast
	if needsRecoveryBroadcast {
		n.recoveryBroadcast = true
		n.lastRecoveryRound = n.round
	}
	n.mu.Unlock()
	var previous core.Hash
	if height > 1 {
		last, err := n.Store.Block(height - 1)
		if err != nil {
			return core.Block{}, err
		}
		previous = last.Hash()
	}
	if activationOnly && max > 0 && n.BatchStore != nil && n.deferProposalReadiness(height, previous, max, time.Now()) {
		n.recordConsensusEvent(height, 0, previous, "PROPOSAL_READINESS_WAIT")
		return core.Block{}, ErrProposalReadinessPending
	}
	if needsRecoveryBroadcast {
		n.rebroadcastDurableConsensus(ctx, height)
	}
	n.mu.Lock()
	if n.Store.Height()+1 != height {
		n.mu.Unlock()
		return core.Block{}, ErrStalePacemaker
	}
	if timer != nil && (timer.Height != height || timer.Round != n.round || timer.Step != n.consensusStep || timer.Generation != n.pacemakerGeneration) {
		n.mu.Unlock()
		n.staleTimerFired.Add(1)
		return core.Block{}, ErrStalePacemaker
	}
	if n.finalizingHeight != 0 {
		n.mu.Unlock()
		return core.Block{}, ErrHeightFinalizing
	}
	round := n.round
	resumeRound := activationOnly && n.activeRoundHeight == height
	if resumeRound {
		round = n.activeRound
		if _, signed := n.VoteGuard.Message(n.NetworkID, n.epoch(height), height, round, consensus.MessageProposal); signed {
			n.mu.Unlock()
			return core.Block{}, ErrRoundAlreadyActive
		}
	} else {
		n.round++
		n.roundStartedAt = n.Clock().UTC()
		n.activeRoundHeight = height
		n.activeRound = round
		n.consensusStep = "PROPOSE"
		n.pacemakerGeneration++
	}
	n.mu.Unlock()
	if !resumeRound {
		n.recordConsensusEvent(height, round, core.Hash{}, "HEIGHT_STARTED")
		n.recordConsensusEvent(height, round, core.Hash{}, "ROUND_START")
	}
	if timer != nil && n.hasPrebuiltChild(previous, height) {
		n.recoveryTimeoutWithReadyBundle.Add(1)
		n.recordConsensusEvent(height, round, previous, "RECOVERY_TIMEOUT_WITH_READY_BUNDLE")
	}
	committee, err := n.committeeForHeight(height)
	if err != nil {
		return core.Block{}, err
	}
	expected, err := proposerForCommittee(committee, height, round, previous)
	if err != nil {
		return core.Block{}, err
	}
	if string(expected.ID) != string(signing.Public(n.Key)) {
		if resumeRound {
			return core.Block{}, ErrRoundAlreadyActive
		}
		return core.Block{}, ErrNotProposer
	}
	if resumeRound {
		n.recordConsensusEvent(height, round, core.Hash{}, "PROPOSAL_PREPARATION_RESUMED")
	}
	n.recordConsensusEvent(height, round, core.Hash{}, "PROPOSER_ACTIVATED")
	n.recordConsensusEvent(height, round, core.Hash{}, "PROPOSAL_BUILD_STARTED")
	buildStarted := time.Now()
	var block core.Block
	var validQC *consensus.Certificate
	var fillSample BlockFillSample
	var selectedFromPool bool
	var durablePrepared bool
	n.mu.Lock()
	if qc, ok := n.validQC[height]; ok {
		if candidate, exists := n.candidates[qc.BlockHash]; exists {
			block = candidate
			copyOfQC := qc
			validQC = &copyOfQC
		}
	}
	n.mu.Unlock()
	if validQC == nil && round == 0 {
		if prepared, ok := n.takePrebuiltChild(previous, height); ok && (!prepared.MemoryOnly || max == 0 || len(prepared.Block.Transactions) <= max) {
			block = prepared.Block
			fillSample = prepared.Fill
			selectedFromPool = true
			durablePrepared = !prepared.MemoryOnly
			if prepared.MemoryOnly {
				fillSample.SkipExpired += n.pruneExpired(height)
			}
			n.recordConsensusEvent(height, round, block.Hash(), "NEXT_PROPOSAL_CACHE_HIT")
		}
	}
	if block.Header.Height != 0 {
		n.recordConsensusEvent(height, round, block.Hash(), "BUNDLE_SELECTED")
	}
	if validQC == nil && block.Header.Height == 0 {
		expired := n.pruneExpired(height)
		txs, sample, selectErr := n.selectProposalTransactions(height, round, max, expired, &block)
		if selectErr != nil {
			return core.Block{}, selectErr
		}
		if activationOnly && len(txs) == 0 && n.deferEmptyBlock(height, n.Clock()) {
			return core.Block{}, ErrEmptyBlockDeferred
		}
		if block.Header.Height == 0 {
			block, err = n.Engine.Propose(txs, n.Key, n.Clock())
			if err != nil {
				return core.Block{}, err
			}
		}
		fillSample = sample
		selectedFromPool = true
	}
	if activationOnly && validQC == nil && len(block.Transactions) == 0 && n.deferEmptyBlock(height, n.Clock()) {
		return core.Block{}, ErrEmptyBlockDeferred
	}
	n.recordConsensusEvent(height, round, block.Hash(), "BUNDLE_SELECTED")
	if selectedFromPool {
		fillSample.BlockBuildMS = float64(time.Since(buildStarted)) / float64(time.Millisecond)
		n.recordBlockFillSample(fillSample)
	}
	n.recordConsensusEvent(height, round, block.Hash(), "PROPOSAL_BUILD_FINISHED")
	if round == 0 && validQC == nil && n.prebuildMax.Load() == 0 {
		n.scheduleChildPrebuild(block)
	}
	message := consensus.Message{
		ChainContext:     n.ChainContext,
		NetworkID:        n.NetworkID,
		Epoch:            n.epoch(height),
		Height:           height,
		Round:            round,
		ValidatorSetHash: consensus.ValidatorSetHash(committee),
		BlockHash:        block.Hash(),
		Type:             consensus.MessageProposal,
	}
	if validQC != nil {
		message.ValidQCID = validQC.ID()
	}
	message, evidence, err := n.VoteGuard.Sign(message, n.Key)
	if evidence != nil {
		_ = n.HandleEvidence(ctx, *evidence)
	}
	if err != nil {
		return core.Block{}, err
	}
	n.recordConsensusEvent(height, round, block.Hash(), "PROPOSAL_SIGNED")
	proposal := consensus.Proposal{Message: message, Block: block, ValidQC: validQC}
	storeProposal := func() error {
		if durablePrepared {
			return n.ProposalStore.PutPrepared(proposal)
		}
		return n.ProposalStore.Put(proposal)
	}
	if len(committee) == 1 && signing.IsHybrid(committee[0].ID) && round == 0 &&
		validQC == nil && !durablePrepared && len(block.Transactions) >= 64 && n.prebuildMax.Load() == 0 {
		err = n.handleProposal(ctx, proposal, true, func() error {
			return n.publishLocalProposal(ctx, proposal)
		})
	} else {
		if err = storeProposal(); err == nil {
			err = n.publishLocalProposal(ctx, proposal)
		}
		if err == nil {
			err = n.handleProposal(ctx, proposal, true, nil)
		}
	}
	if err != nil {
		return core.Block{}, err
	}
	return block, nil
}

func (n *Node) publishLocalProposal(ctx context.Context, proposal consensus.Proposal) error {
	height, round, hash := proposal.Message.Height, proposal.Message.Round, proposal.Message.BlockHash
	n.mu.Lock()
	if n.Store.Height()+1 != height || n.finalizingHeight != 0 {
		n.mu.Unlock()
		return ErrHeightFinalizing
	}
	n.candidates[hash] = proposal.Block
	n.proposalRounds[hash] = round
	n.mu.Unlock()
	n.recordConsensusEvent(height, round, hash, "PROPOSAL_SENT")
	if n.Transactions != nil {
		go n.Transactions.MarkBlockDerived(proposal.Block, txindex.Proposed)
	}
	return n.broadcastProposal(ctx, proposal)
}

func (n *Node) rebroadcastDurableConsensus(ctx context.Context, height uint64) {
	network, err := n.consensusNetwork()
	if err != nil {
		return
	}
	for _, proposal := range n.ProposalStore.RecoveryProposals(height, 64) {
		_ = network.BroadcastProposal(ctx, proposal)
	}
	for _, message := range n.VoteGuard.RecoveryMessages(n.NetworkID, height, 128) {
		if n.routeVote(ctx, message) == nil {
			n.durableVotesRebroadcast.Add(1)
		}
	}
}

func (n *Node) HandleProposal(ctx context.Context, proposal consensus.Proposal) error {
	return n.handleProposal(ctx, proposal, false, nil)
}

func (n *Node) handleProposal(ctx context.Context, proposal consensus.Proposal, local bool, publish func() error) error {
	if n.IsCatchingUp() {
		return ErrCatchingUp
	}
	height := n.Store.Height() + 1
	if proposal.Message.ConsensusVersion != 2 || proposal.Message.ChainContext != n.ChainContext || proposal.Message.NetworkID != n.NetworkID || proposal.Message.Epoch != n.epoch(height) || proposal.Message.Height != height {
		return errors.New("proposal consensus domain mismatch")
	}
	committee, err := n.committeeForHeight(height)
	if err != nil {
		return err
	}
	if proposal.Message.ValidatorSetHash != consensus.ValidatorSetHash(committee) {
		return errors.New("proposal validator set hash mismatch")
	}
	if len(proposal.BatchReference) != 0 {
		proposal, err = n.expandCompactProposal(proposal)
		if err != nil {
			return err
		}
		n.recordConsensusEvent(height, proposal.Message.Round, proposal.Message.BlockHash, "COMPACT_PROPOSAL_EXPANDED")
	}
	n.mu.Lock()
	finalizingHeight, finalizingHash := n.finalizingHeight, n.finalizingHash
	n.mu.Unlock()
	if finalizingHeight == height && finalizingHash != proposal.Message.BlockHash {
		return ErrHeightFinalizing
	}
	var previous core.Hash
	if height > 1 {
		last, err := n.Store.Block(height - 1)
		if err != nil {
			return err
		}
		previous = last.Hash()
	}
	expected, err := proposerForCommittee(committee, height, proposal.Message.Round, previous)
	if err != nil {
		return err
	}
	if string(expected.ID) != string(proposal.Message.ValidatorID) {
		return errors.New("proposal signer is not selected proposer")
	}
	if proposal.ValidQC != nil {
		if err := proposal.ValidQC.Verify(committee); err != nil {
			return fmt.Errorf("invalid proposal valid QC: %w", err)
		}
	}
	n.recordConsensusEvent(height, proposal.Message.Round, proposal.Message.BlockHash, "PROPOSAL_RECEIVED")
	n.recordConsensusEvent(height, proposal.Message.Round, proposal.Message.BlockHash, "VALIDATION_STARTED")
	if local && publish != nil {
		err = n.Engine.ValidateAndStoreProposal(proposal, n.ProposalStore)
	} else {
		err = n.Engine.ValidateProposal(proposal)
	}
	if err != nil {
		return err
	}
	n.recordConsensusEvent(height, proposal.Message.Round, proposal.Message.BlockHash, "VALIDATION_FINISHED")
	if publish != nil {
		if err := publish(); err != nil {
			return err
		}
	}
	if proposal.ValidQC != nil {
		n.mu.Lock()
		previousQC, ok := n.validQC[height]
		if !ok || proposal.ValidQC.Round > previousQC.Round {
			n.validQC[height] = *proposal.ValidQC
		}
		n.mu.Unlock()
	}
	n.observeRound(proposal.Message.Round, "PROPOSAL", proposal.Message.Height, proposal.Message.BlockHash)
	n.scheduleChildPrebuild(proposal.Block)
	if !local {
		if err := n.ProposalStore.Put(proposal); err != nil {
			return err
		}
	}
	n.mu.Lock()
	n.candidates[proposal.Block.Hash()] = proposal.Block
	n.proposalRounds[proposal.Block.Hash()] = proposal.Message.Round
	pending, hasPending := n.pendingCertificates[proposal.Block.Hash()]
	n.mu.Unlock()
	n.scheduleChildPrebuild(proposal.Block)
	if n.Transactions != nil {
		go n.Transactions.MarkBlockDerived(proposal.Block, txindex.InBlock)
	}
	if hasPending {
		return n.HandleCertificate(ctx, pending)
	}
	voteHash := proposal.Block.Hash()
	if locked, ok := n.VoteGuard.Locked(n.NetworkID, proposal.Message.Epoch, height); ok {
		if proposal.ValidQC == nil || proposal.ValidQC.Round <= locked.Round {
			voteHash = locked.BlockHash
		}
	} else {
		n.mu.Lock()
		preferred, ok := n.validQC[height]
		n.mu.Unlock()
		if ok {
			voteHash = preferred.BlockHash
		}
	}
	vote := consensus.Message{
		ChainContext:     n.ChainContext,
		NetworkID:        n.NetworkID,
		Epoch:            proposal.Message.Epoch,
		Height:           height,
		Round:            proposal.Message.Round,
		ValidatorSetHash: consensus.ValidatorSetHash(committee),
		BlockHash:        voteHash,
		Type:             consensus.MessagePrevote,
	}
	localID := signing.Public(n.Key)
	member := false
	for _, validator := range committee {
		if string(validator.ID) == string(localID) {
			member = true
			break
		}
	}
	if !member {
		return nil
	}
	vote, evidence, err := n.VoteGuard.Sign(vote, n.Key)
	if evidence != nil {
		_ = n.HandleEvidence(ctx, *evidence)
	}
	if err != nil {
		return err
	}
	n.recordConsensusEvent(height, proposal.Message.Round, voteHash, "PREVOTE_SENT")
	if err = n.routeVote(ctx, vote); err != nil {
		return err
	}
	return nil
}
