package node

import (
	"encoding/hex"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

type ConsensusDebugSnapshot struct {
	Height                           uint64                        `json:"height"`
	Round                            uint32                        `json:"round"`
	Step                             string                        `json:"step"`
	Proposer                         string                        `json:"proposer"`
	LockedRound                      *uint32                       `json:"locked_round,omitempty"`
	LockedHash                       string                        `json:"locked_hash,omitempty"`
	ValidRound                       *uint32                       `json:"valid_round,omitempty"`
	ValidHash                        string                        `json:"valid_hash,omitempty"`
	Prevotes                         int                           `json:"prevotes"`
	Precommits                       int                           `json:"precommits"`
	Quorum                           uint64                        `json:"quorum"`
	LastFinalizedHeight              uint64                        `json:"last_finalized_height"`
	LastFinalizedHash                string                        `json:"last_finalized_hash,omitempty"`
	RoundStartedAt                   time.Time                     `json:"round_started_at"`
	TimeoutMS                        int64                         `json:"timeout_ms"`
	TimerGeneration                  uint64                        `json:"timer_generation"`
	Finalizing                       bool                          `json:"finalizing"`
	FinalizingHash                   string                        `json:"finalizing_hash,omitempty"`
	Events                           []ConsensusEvent              `json:"events"`
	Collectors                       []consensus.CollectorSnapshot `json:"collectors,omitempty"`
	Mode                             string                        `json:"mode"`
	HighestObservedFinalizedHeight   uint64                        `json:"highest_observed_finalized_height"`
	CatchupTargetHeight              uint64                        `json:"catchup_target_height"`
	CatchupNextHeight                uint64                        `json:"catchup_next_height"`
	PendingFCCount                   int                           `json:"pending_fc_count"`
	PendingBlockCount                int                           `json:"pending_block_count"`
	LastCatchupProgressAt            time.Time                     `json:"last_catchup_progress_at,omitempty"`
	PacemakerEnabled                 bool                          `json:"pacemaker_enabled"`
	RoundStartedWhileCatchingUpTotal uint64                        `json:"round_started_while_catching_up_total"`
	VoteSentWhileCatchingUpTotal     uint64                        `json:"vote_sent_while_catching_up_total"`
	ProposalSentWhileCatchingUpTotal uint64                        `json:"proposal_sent_while_catching_up_total"`
	CatchupStallTotal                uint64                        `json:"catchup_stall_total"`
	CatchupPeerSwitchTotal           uint64                        `json:"catchup_peer_switch_total"`
	CatchupRetryTotal                uint64                        `json:"catchup_retry_total"`
	CatchupInvalidResponseTotal      uint64                        `json:"catchup_invalid_response_total"`
	CatchupEmptyResponseTotal        uint64                        `json:"catchup_empty_response_total"`
	FCReceivedWithoutBlockTotal      uint64                        `json:"fc_received_without_block_total"`
	CatchupLastFailure               string                        `json:"catchup_last_failure,omitempty"`
	FutureHintCount                  int                           `json:"future_hint_count"`
	FutureHintBytes                  int                           `json:"future_hint_bytes"`
	FutureHintAcceptedTotal          uint64                        `json:"future_hint_accepted_total"`
	FutureHintRejectedTotal          uint64                        `json:"future_hint_rejected_total"`
	SyncProbeActive                  bool                          `json:"sync_probe_active"`
	SyncProbeSource                  string                        `json:"sync_probe_source,omitempty"`
	SyncProbeHeight                  uint64                        `json:"sync_probe_height,omitempty"`
	SyncProbeDeadline                time.Time                     `json:"sync_probe_deadline,omitempty"`
	RecoveryTimeoutWithReadyBundle   uint64                        `json:"recovery_timeout_with_ready_bundle_total"`
}

func (n *Node) ConsensusSnapshot() ConsensusDebugSnapshot {
	height := n.Store.Height() + 1
	var previous core.Hash
	if height > 1 {
		if block, err := n.Store.Block(height - 1); err == nil {
			previous = block.Hash()
		}
	}
	n.mu.Lock()
	round := n.round
	startedAt := n.roundStartedAt
	timeout := n.roundTimeout
	generation := n.pacemakerGeneration
	finalizingHeight, finalizingHash := n.finalizingHeight, n.finalizingHash
	catchupMode := n.catchupMode
	catchupTarget := n.catchupTargetHeight
	catchupNext := height
	catchupPending := len(n.catchupPending)
	catchupProgress := n.catchupLastProgressAt
	catchupStalls := n.catchupStallTotal
	catchupPeerSwitches := n.catchupPeerSwitchTotal
	catchupLastFailure := n.catchupLastFailure
	futureHintCount, futureHintBytes := len(n.futureHints), n.futureHintBytes
	probeActive, probeSource, probeHeight, probeDeadline := n.syncProbeActive, n.syncProbeSource, n.syncProbeHeight, n.syncProbeDeadline
	pendingFCs := len(n.pendingCertificates)
	valid, hasValid := n.validQC[height]
	committee, _ := n.committeeForHeight(height)
	prevotes, precommits := 0, 0
	var observedHash core.Hash
	collectorSnapshots := []consensus.CollectorSnapshot{}
	for hash, candidate := range n.candidates {
		if candidate.Header.Height != height {
			continue
		}
		for _, phase := range []consensus.MessageType{consensus.MessagePrevote, consensus.MessagePrecommit} {
			key := fmt.Sprintf("%s/%d/%d/%d/%s", n.NetworkID, n.epoch(height), height, round, phase)
			if collector := n.collectors[key]; collector != nil {
				count := collector.Count(n.NetworkID, n.epoch(height), height, round, hash)
				if phase == consensus.MessagePrevote && count > prevotes {
					prevotes, observedHash = count, hash
				}
				if phase == consensus.MessagePrecommit && count > precommits {
					precommits, observedHash = count, hash
				}
			}
		}
	}
	for _, collector := range n.collectors {
		for _, diagnostic := range collector.Snapshots() {
			if diagnostic.Height+2 >= height {
				collectorSnapshots = append(collectorSnapshots, diagnostic)
			}
		}
	}
	n.mu.Unlock()
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}
	proposer, proposerErr := proposerForCommittee(committee, height, round, previous)
	if proposerErr != nil {
		proposer = consensus.Validator{}
	}
	events := n.ConsensusEvents()
	if len(events) > debugEventLimit {
		events = events[len(events)-debugEventLimit:]
	}
	snapshot := ConsensusDebugSnapshot{
		Height:                           height,
		Round:                            round,
		Step:                             "PROPOSE",
		Proposer:                         hex.EncodeToString(proposer.ID),
		Prevotes:                         prevotes,
		Precommits:                       precommits,
		RoundStartedAt:                   startedAt.UTC(),
		TimeoutMS:                        timeout.Milliseconds(),
		TimerGeneration:                  generation,
		Events:                           events,
		Collectors:                       collectorSnapshots,
		Mode:                             catchupMode,
		HighestObservedFinalizedHeight:   catchupTarget,
		CatchupTargetHeight:              catchupTarget,
		CatchupNextHeight:                catchupNext,
		PendingFCCount:                   pendingFCs,
		PendingBlockCount:                catchupPending,
		LastCatchupProgressAt:            catchupProgress,
		PacemakerEnabled:                 catchupMode == "LIVE",
		RoundStartedWhileCatchingUpTotal: n.roundStartedWhileCatchingUp.Load(),
		VoteSentWhileCatchingUpTotal:     n.voteSentWhileCatchingUp.Load(),
		ProposalSentWhileCatchingUpTotal: n.proposalSentWhileCatchingUp.Load(),
		RecoveryTimeoutWithReadyBundle:   n.recoveryTimeoutWithReadyBundle.Load(),
		CatchupStallTotal:                catchupStalls,
		CatchupPeerSwitchTotal:           catchupPeerSwitches,
		FCReceivedWithoutBlockTotal:      n.fcReceivedWithoutBlock.Load(),
		CatchupLastFailure:               catchupLastFailure,
		FutureHintCount:                  futureHintCount,
		FutureHintBytes:                  futureHintBytes,
		FutureHintAcceptedTotal:          n.futureHintAcceptedTotal.Load(),
		FutureHintRejectedTotal:          n.futureHintRejectedTotal.Load(),
	}
	snapshot.SyncProbeActive, snapshot.SyncProbeSource, snapshot.SyncProbeHeight, snapshot.SyncProbeDeadline = probeActive, probeSource, probeHeight, probeDeadline
	if probeActive && catchupMode == "LIVE" {
		snapshot.Mode = "SYNC_PROBING"
		snapshot.PacemakerEnabled = true
	}
	if catchupMode != "LIVE" {
		snapshot.Step = "CATCHING_UP"
	}
	if measured, ok := n.Network.(p2p.FinalizedSyncMeasuredNetwork); ok {
		syncMetrics := measured.FinalizedSyncMetrics()
		snapshot.CatchupPeerSwitchTotal = syncMetrics.PeerSwitchTotal
		snapshot.CatchupRetryTotal = syncMetrics.RetryTotal
		snapshot.CatchupInvalidResponseTotal = syncMetrics.InvalidResponseTotal
		snapshot.CatchupEmptyResponseTotal = syncMetrics.EmptyResponseTotal
	}
	if finalizingHeight == height {
		snapshot.Step = "FINALIZING"
		snapshot.Finalizing = true
		snapshot.FinalizingHash = finalizingHash.String()
	}
	if prevotes > 0 {
		if !snapshot.Finalizing {
			snapshot.Step = "PREVOTE"
		}
	}
	if precommits > 0 {
		if !snapshot.Finalizing {
			snapshot.Step = "PRECOMMIT"
		}
	}
	if observedHash != (core.Hash{}) && !hasValid {
		snapshot.ValidHash = observedHash.String()
	}
	if locked, ok := n.VoteGuard.Locked(n.NetworkID, n.epoch(height), height); ok {
		lockedRound := locked.Round
		snapshot.LockedRound = &lockedRound
		snapshot.LockedHash = locked.BlockHash.String()
	}
	if hasValid {
		validRound := valid.Round
		snapshot.ValidRound = &validRound
		snapshot.ValidHash = valid.BlockHash.String()
	}
	var total uint64
	for _, validator := range committee {
		if validator.Active {
			total += validator.Stake
		}
	}
	snapshot.Quorum = total*2/3 + 1
	if finalized, ok := n.LastFinalized(); ok {
		snapshot.LastFinalizedHeight = finalized.Block.Header.Height
		snapshot.LastFinalizedHash = finalized.Block.Hash().String()
	}
	return snapshot
}

func (n *Node) FinalizedSyncMetrics() p2p.FinalizedSyncMetrics {
	if measured, ok := n.Network.(p2p.FinalizedSyncMeasuredNetwork); ok {
		return measured.FinalizedSyncMetrics()
	}
	return p2p.FinalizedSyncMetrics{}
}
