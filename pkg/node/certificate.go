package node

import (
	"context"
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

func (n *Node) HandleCertificate(ctx context.Context, certificate consensus.Certificate) error {
	now := time.Now().UTC()
	return n.handleCertificate(ctx, certificate, p2p.ControlMessageTiming{ReceivedAt: now, ReactorDequeuedAt: now})
}

func (n *Node) HandleCertificateTimed(ctx context.Context, certificate consensus.Certificate, timing p2p.ControlMessageTiming) error {
	return n.handleCertificate(ctx, certificate, timing)
}

func (n *Node) handleCertificate(ctx context.Context, certificate consensus.Certificate, timing p2p.ControlMessageTiming) error {
	if timing.ReceivedAt.IsZero() {
		timing.ReceivedAt = time.Now().UTC()
	}
	if !timing.BuiltAt.IsZero() {
		if certificate.Phase == consensus.MessagePrecommit {
			n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "FC_BUILT_AT", timing.BuiltAt)
		} else if certificate.Phase == consensus.MessagePrevote {
			n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "PREVOTE_QC_BUILT_AT", timing.BuiltAt)
		}
	}
	if certificate.Phase == consensus.MessagePrecommit {
		n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "FC_RECEIVED", timing.ReceivedAt)
	} else if certificate.Phase == consensus.MessagePrevote {
		n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "PREVOTE_QC_RECEIVED", timing.ReceivedAt)
	}
	if certificate.ConsensusVersion != 2 || certificate.ChainContext != n.ChainContext || certificate.NetworkID != n.NetworkID || certificate.Epoch != n.epoch(certificate.Height) {
		return errors.New("certificate consensus domain mismatch")
	}
	if certificate.Phase == consensus.MessagePrecommit && certificate.Height > n.Store.Height()+1 {
		source := timing.SourcePeer
		if source == "" {
			source = "local-or-unknown"
		}
		return n.probeFutureFinality(ctx, source, certificate)
	}
	committee, committeeErr := n.committeeForHeight(certificate.Height)
	if committeeErr != nil {
		return committeeErr
	}
	if err := certificate.Verify(committee); err != nil {
		return err
	}
	verifiedAt := time.Now().UTC()
	if certificate.Phase == consensus.MessagePrecommit {
		n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "FC_VERIFIED_AT", verifiedAt)
		n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "FC_VERIFIED", verifiedAt)
	} else if certificate.Phase == consensus.MessagePrevote {
		n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "PREVOTE_QC_VERIFIED_AT", verifiedAt)
	}
	if certificate.Height <= n.Store.Height() {
		hash, ok := n.Finality.HashAt(certificate.Height)
		if !ok || hash != certificate.BlockHash {
			return errors.New("conflicting certificate below finalized height")
		}
		return nil
	}
	if certificate.Height != n.Store.Height()+1 {
		return errors.New("future certificate gap")
	}
	if certificate.Phase == consensus.MessagePrecommit {
		cancelledAt, err := n.markHeightFinalizing(certificate.Height, certificate.BlockHash)
		if errors.Is(err, errFinalityAlreadyInstalled) {
			return nil
		}
		if err != nil {
			return err
		}
		n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "FC_PACEMAKER_CANCELLED_AT", cancelledAt)
		n.recordFCTiming(timing.ReceivedAt, timing.ReactorDequeuedAt, verifiedAt, cancelledAt)
		if relay, ok := n.Network.(p2p.CertificateRelayNetwork); ok {
			_ = relay.RelayCertificate(ctx, certificate)
			n.recordConsensusEvent(certificate.Height, certificate.Round, certificate.BlockHash, "FC_RELAY_ENQUEUED")
		}
	}
	n.mu.Lock()
	_, candidateKnown := n.candidates[certificate.BlockHash]
	if !candidateKnown {
		n.pendingCertificates[certificate.BlockHash] = certificate
		n.mu.Unlock()
		if certificate.Phase == consensus.MessagePrecommit {
			n.fcReceivedWithoutBlock.Add(1)
			n.enterCatchup(ctx, certificate.Height, &certificate, false)
		}
		return nil
	}
	n.mu.Unlock()
	if certificate.Phase == consensus.MessagePrevote {
		if highestVoteRound, ok := n.VoteGuard.HighestVoteRound(n.NetworkID, certificate.Epoch, certificate.Height); ok && certificate.Round < highestVoteRound {
			n.recordCollectorRejected(consensus.RejectLowerDurableVoteRound)
			return errors.New("PREVOTE QC is older than durable vote round")
		}
		n.observeRound(certificate.Round, string(certificate.Phase)+"_QC", certificate.Height, certificate.BlockHash)
		n.mu.Lock()
		previous, ok := n.validQC[certificate.Height]
		if !ok || certificate.Round > previous.Round || (certificate.Round == previous.Round && certificate.BlockHash.String() < previous.BlockHash.String()) {
			n.validQC[certificate.Height] = certificate
		}
		n.mu.Unlock()
		if err := n.ProposalStore.PutQC(certificate); err != nil {
			return err
		}
		precommit := consensus.Message{
			ChainContext:     n.ChainContext,
			NetworkID:        certificate.NetworkID,
			Epoch:            certificate.Epoch,
			Height:           certificate.Height,
			Round:            certificate.Round,
			ValidatorSetHash: certificate.ValidatorSetHash,
			BlockHash:        certificate.BlockHash,
			Type:             consensus.MessagePrecommit,
		}
		member := false
		for _, validator := range committee {
			if string(validator.ID) == string(signing.Public(n.Key)) {
				member = true
				break
			}
		}
		if !member {
			return nil
		}
		precommit, evidence, err := n.VoteGuard.Sign(precommit, n.Key)
		if evidence != nil {
			_ = n.HandleEvidence(ctx, *evidence)
		}
		if err != nil {
			return err
		}
		n.recordConsensusEvent(certificate.Height, certificate.Round, certificate.BlockHash, "PRECOMMIT_SENT")
		return n.routeVote(ctx, precommit)
	}
	if certificate.Phase != consensus.MessagePrecommit {
		return errors.New("Finality Certificate must contain PRECOMMIT quorum")
	}
	n.mu.Lock()
	block := n.candidates[certificate.BlockHash]
	n.mu.Unlock()
	n.recordConsensusEvent(certificate.Height, certificate.Round, certificate.BlockHash, "FC_STATE_APPLY_STARTED_AT")
	return n.finalize(ctx, consensus.FinalizedBlock{Block: block, Certificate: certificate})
}
