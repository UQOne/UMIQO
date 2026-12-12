package node

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

func (n *Node) routeVote(ctx context.Context, vote consensus.Message) error {
	if n.IsCatchingUp() {
		return ErrCatchingUp
	}
	committee, err := n.committeeForHeight(vote.Height)
	if err != nil {
		return err
	}
	selection, err := consensus.SelectCollectors(committee, vote.NetworkID, vote.Epoch, vote.Height, vote.Round, vote.Type)
	if err != nil {
		return err
	}
	targets := [][]byte{selection.Primary.ID}
	if len(selection.Backups) > 0 {
		targets = append(targets, selection.Backups[0].ID)
	}
	localID := signing.Public(n.Key)
	remote := make([][]byte, 0, len(targets))
	localHandled := false
	for _, target := range targets {
		if string(target) == string(localID) {
			if !localHandled {
				localHandled = true
				if err = n.HandleCollectorVote(ctx, vote, time.Now().UTC()); err != nil {
					return err
				}
			}
			continue
		}
		remote = append(remote, target)
	}
	if len(remote) == 0 {
		return nil
	}
	network, err := n.consensusNetwork()
	if err != nil {
		return err
	}
	if routed, ok := network.(p2p.CollectorNetwork); ok {
		return routed.SendVoteToCollectors(ctx, vote, remote)
	}
	return network.BroadcastVote(ctx, vote)
}

func (n *Node) HandleCollectorVote(ctx context.Context, vote consensus.Message, sentAt time.Time) error {
	n.recordCollectorDelivery(sentAt)
	return n.HandleVote(ctx, vote)
}

func collectorKey(v consensus.Message) string {
	return fmt.Sprintf("%s/%d/%d/%d/%s", v.NetworkID, v.Epoch, v.Height, v.Round, v.Type)
}

func (n *Node) HandleVote(ctx context.Context, vote consensus.Message) error {
	if n.IsCatchingUp() {
		return ErrCatchingUp
	}
	if vote.Height != n.Store.Height()+1 {
		n.recordCollectorRejected(consensus.RejectWrongHeight)
		return errors.New("stale or future vote height")
	}
	if vote.ConsensusVersion != 2 || vote.ChainContext != n.ChainContext || vote.NetworkID != n.NetworkID || vote.Epoch != n.epoch(vote.Height) {
		if vote.NetworkID != n.NetworkID {
			n.recordCollectorRejected(consensus.RejectWrongNetwork)
		} else {
			n.recordCollectorRejected(consensus.RejectWrongEpoch)
		}
		return errors.New("vote consensus domain mismatch")
	}
	committee, err := n.committeeForHeight(vote.Height)
	if err != nil {
		return err
	}
	if vote.ValidatorSetHash != consensus.ValidatorSetHash(committee) {
		return errors.New("vote validator set hash mismatch")
	}
	if vote.Type != consensus.MessagePrevote && vote.Type != consensus.MessagePrecommit {
		n.recordCollectorRejected(consensus.RejectWrongPhase)
		return errors.New("unexpected consensus vote phase")
	}
	n.mu.Lock()
	key := collectorKey(vote)
	collector := n.collectors[key]
	if collector == nil {
		committee, committeeErr := n.committeeForHeight(vote.Height)
		if committeeErr != nil {
			n.mu.Unlock()
			return committeeErr
		}
		collector = consensus.NewDomainCollector(committee, vote.NetworkID, vote.Epoch, vote.Height, vote.Round, vote.Type)
		n.collectors[key] = collector
	}
	verifyStarted := time.Now()
	certificate, evidence, err := collector.Add(vote)
	verifyDuration := time.Since(verifyStarted)
	n.mu.Unlock()
	n.recordVoteVerify(verifyDuration)
	if err != nil {
		return err
	}
	n.observeRound(vote.Round, string(vote.Type), vote.Height, vote.BlockHash)
	if vote.Type == consensus.MessagePrecommit {
		hintKey := fmt.Sprintf("%d/%d", vote.Height, vote.Round)
		n.mu.Lock()
		shouldHint := !n.recoveryHints[hintKey]
		if shouldHint {
			n.recoveryHints[hintKey] = true
		}
		n.mu.Unlock()
		if shouldHint {
			if localPrevote, ok := n.VoteGuard.Message(n.NetworkID, vote.Epoch, vote.Height, vote.Round, consensus.MessagePrevote); ok {
				_ = n.routeVote(ctx, localPrevote)
			}
		}
	}
	if evidence != nil {
		if err = n.HandleEvidence(ctx, *evidence); err != nil {
			return err
		}
	}
	if certificate == nil {
		return nil
	}
	n.recordQuorumBuild(verifyDuration)
	committee, committeeErr := n.committeeForHeight(vote.Height)
	if committeeErr != nil {
		return committeeErr
	}
	selection, selectionErr := consensus.SelectCollectors(committee, vote.NetworkID, vote.Epoch, vote.Height, vote.Round, vote.Type)
	isPrimaryCollector := selectionErr == nil && string(selection.Primary.ID) == string(signing.Public(n.Key))
	if selectionErr == nil && !isPrimaryCollector {
		n.collectorMetricsMu.Lock()
		n.collectorFailovers++
		n.collectorMetricsMu.Unlock()
	}
	if isPrimaryCollector && n.suppressPrimaryCollectorBroadcast.Swap(false) {
		n.recordConsensusEvent(vote.Height, vote.Round, vote.BlockHash, "COLLECTOR_PRIMARY_BROADCAST_SUPPRESSED")
		return nil
	}
	if vote.Type == consensus.MessagePrevote {
		n.recordConsensusEvent(vote.Height, vote.Round, vote.BlockHash, "PREVOTE_QUORUM_REACHED")
		network, networkErr := n.consensusNetwork()
		if networkErr != nil {
			return networkErr
		}
		n.recordConsensusEvent(vote.Height, vote.Round, vote.BlockHash, "PREVOTE_QC_BROADCAST")
		broadcastStarted := time.Now()
		if err = network.BroadcastCertificate(ctx, *certificate); err != nil {
			return err
		}
		n.recordQCBroadcast(time.Since(broadcastStarted))
		return n.HandleCertificate(ctx, *certificate)
	}
	n.recordConsensusEvent(vote.Height, vote.Round, vote.BlockHash, "PRECOMMIT_QUORUM_REACHED")
	n.recordConsensusEvent(vote.Height, vote.Round, vote.BlockHash, "FC_CREATED")
	network, networkErr := n.consensusNetwork()
	if networkErr != nil {
		return networkErr
	}
	if targeted, ok := network.(p2p.PriorityCertificateNetwork); ok {
		if nextCommittee, e := n.committeeForHeight(vote.Height + 1); e == nil {
			targets := make([][]byte, 0, 2)
			for nextRound := uint32(0); nextRound < 2; nextRound++ {
				if proposer, selectErr := proposerForCommittee(nextCommittee, vote.Height+1, nextRound, vote.BlockHash); selectErr == nil {
					targets = append(targets, proposer.ID)
				}
			}
			if len(targets) > 0 {
				n.recordConsensusEvent(vote.Height, vote.Round, vote.BlockHash, "FC_ENQUEUE_TO_NEXT_PROPOSER_STARTED")
				_ = targeted.SendCertificateTo(ctx, *certificate, targets)
				n.recordConsensusEvent(vote.Height, vote.Round, vote.BlockHash, "FC_ENQUEUED_TO_NEXT_PROPOSER")
			}
		}
	}
	n.recordConsensusEvent(vote.Height, vote.Round, vote.BlockHash, "FC_BROADCAST")
	broadcastStarted := time.Now()
	if err = network.BroadcastCertificate(ctx, *certificate); err != nil {
		return err
	}
	n.recordQCBroadcast(time.Since(broadcastStarted))
	return n.HandleCertificate(ctx, *certificate)
}
