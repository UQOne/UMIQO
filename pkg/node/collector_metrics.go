package node

import (
	"sort"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/UQOne/UMIQO/pkg/storage/journal"
)

const collectorMetricWindow = 4096

type ConsensusCollectorMetrics struct {
	Transport                   p2p.CollectorTransportMetrics         `json:"transport"`
	VoteWALToCollector          journal.Stats                         `json:"vote_wal_to_collector_ms"`
	CollectorHandlerWait        journal.Stats                         `json:"collector_handler_wait_ms"`
	VoteVerify                  journal.Stats                         `json:"vote_verify_ms"`
	QuorumBuild                 journal.Stats                         `json:"quorum_build_ms"`
	QCBroadcast                 journal.Stats                         `json:"qc_broadcast_ms"`
	FCReceiveToVerify           journal.Stats                         `json:"fc_receive_to_verify_ms"`
	FCReceiveToPacemakerCancel  journal.Stats                         `json:"fc_receive_to_pacemaker_cancel_ms"`
	FCReactorQueueWait          journal.Stats                         `json:"fc_reactor_queue_wait_ms"`
	CollectorFailoverCount      uint64                                `json:"collector_failover_count"`
	FinalizedBlocks             uint64                                `json:"finalized_blocks"`
	FirstRoundFinalizedBlocks   uint64                                `json:"first_round_finalized_blocks"`
	FirstRoundFinalizationRatio float64                               `json:"first_round_finalization_ratio"`
	RejectedVotes               map[consensus.VoteRejectReason]uint64 `json:"rejected_votes"`
	RoundChangeReasons          map[string]uint64                     `json:"round_change_reasons"`
	StaleTimerFiredTotal        uint64                                `json:"stale_timer_fired_total"`
	StaleTimerTransitionTotal   uint64                                `json:"stale_timer_transition_total"`
	RoundStartedAfterFCReceived uint64                                `json:"round_started_after_fc_received_total"`
	ActiveRoundsPerHeight       int                                   `json:"active_rounds_per_height"`
	ReactorQueueDepth           int64                                 `json:"reactor_queue_depth"`
	ReactorMaxQueueDepth        int64                                 `json:"reactor_max_queue_depth"`
	ReactorErrors               uint64                                `json:"reactor_errors"`
	ReactorHandlerRejected      uint64                                `json:"reactor_handler_rejected_total"`
}

func (n *Node) recordCollectorDelivery(sentAt time.Time) {
	if sentAt.IsZero() {
		return
	}
	duration := time.Since(sentAt)
	if duration < 0 || duration > time.Minute {
		return
	}
	n.collectorMetricsMu.Lock()
	n.collectorHandlerWait = appendCollectorMetric(n.collectorHandlerWait, duration)
	n.collectorMetricsMu.Unlock()
}

func (n *Node) recordVoteVerify(duration time.Duration) {
	n.collectorMetricsMu.Lock()
	n.collectorVoteVerify = appendCollectorMetric(n.collectorVoteVerify, duration)
	n.collectorMetricsMu.Unlock()
}

func (n *Node) recordQuorumBuild(duration time.Duration) {
	n.collectorMetricsMu.Lock()
	n.collectorQuorumBuild = appendCollectorMetric(n.collectorQuorumBuild, duration)
	n.collectorMetricsMu.Unlock()
}

func (n *Node) recordQCBroadcast(duration time.Duration) {
	n.collectorMetricsMu.Lock()
	n.collectorQCBroadcast = appendCollectorMetric(n.collectorQCBroadcast, duration)
	n.collectorMetricsMu.Unlock()
}

func (n *Node) recordFCTiming(receivedAt, reactorDequeuedAt, verifiedAt, cancelledAt time.Time) {
	if receivedAt.IsZero() {
		return
	}
	n.collectorMetricsMu.Lock()
	if !reactorDequeuedAt.IsZero() && !reactorDequeuedAt.Before(receivedAt) {
		n.fcReactorQueueWait = appendCollectorMetric(n.fcReactorQueueWait, reactorDequeuedAt.Sub(receivedAt))
	}
	if !verifiedAt.Before(receivedAt) {
		n.fcReceiveToVerify = appendCollectorMetric(n.fcReceiveToVerify, verifiedAt.Sub(receivedAt))
	}
	if !cancelledAt.Before(receivedAt) {
		n.fcReceiveToPacemakerCancel = appendCollectorMetric(n.fcReceiveToPacemakerCancel, cancelledAt.Sub(receivedAt))
	}
	n.collectorMetricsMu.Unlock()
}

func (n *Node) recordCollectorRejected(reason consensus.VoteRejectReason) {
	n.collectorMetricsMu.Lock()
	n.collectorRejected[reason]++
	n.collectorMetricsMu.Unlock()
}

func (n *Node) recordRoundChange(reason string) {
	n.collectorMetricsMu.Lock()
	n.roundChangeReasons[reason]++
	n.collectorMetricsMu.Unlock()
}

func (n *Node) recordCollectorFinalized(round uint32) {
	n.collectorMetricsMu.Lock()
	n.collectorFinalized++
	if round == 0 {
		n.collectorFirstRound++
	}
	n.collectorMetricsMu.Unlock()
}

func (n *Node) ConsensusCollectorMetrics() ConsensusCollectorMetrics {
	n.collectorMetricsMu.Lock()
	metrics := ConsensusCollectorMetrics{
		VoteWALToCollector: durationCollectorStats(n.collectorHandlerWait), CollectorHandlerWait: durationCollectorStats(n.collectorHandlerWait), VoteVerify: durationCollectorStats(n.collectorVoteVerify),
		QuorumBuild: durationCollectorStats(n.collectorQuorumBuild), QCBroadcast: durationCollectorStats(n.collectorQCBroadcast),
		FCReceiveToVerify: durationCollectorStats(n.fcReceiveToVerify), FCReceiveToPacemakerCancel: durationCollectorStats(n.fcReceiveToPacemakerCancel), FCReactorQueueWait: durationCollectorStats(n.fcReactorQueueWait),
		CollectorFailoverCount: n.collectorFailovers, FinalizedBlocks: n.collectorFinalized, FirstRoundFinalizedBlocks: n.collectorFirstRound,
		RejectedVotes: copyRejected(n.collectorRejected), RoundChangeReasons: copyReasons(n.roundChangeReasons),
		StaleTimerFiredTotal: n.staleTimerFired.Load(), StaleTimerTransitionTotal: n.staleTimerTransitions.Load(), RoundStartedAfterFCReceived: n.roundStartedAfterFC.Load(),
		ReactorQueueDepth: n.reactorQueueDepth.Load(), ReactorMaxQueueDepth: n.reactorMaxQueueDepth.Load(), ReactorErrors: n.reactorErrors.Load(), ReactorHandlerRejected: n.reactorHandlerRejected.Load(),
	}
	if n.collectorFinalized > 0 {
		metrics.FirstRoundFinalizationRatio = float64(n.collectorFirstRound) / float64(n.collectorFinalized)
	}
	n.collectorMetricsMu.Unlock()
	n.mu.Lock()
	if n.activeRoundHeight == n.Store.Height()+1 && n.finalizingHeight == 0 {
		metrics.ActiveRoundsPerHeight = 1
	}
	n.mu.Unlock()
	if measured, ok := n.Network.(p2p.CollectorMeasuredNetwork); ok {
		metrics.Transport = measured.CollectorTransportMetrics()
	}
	return metrics
}

func appendCollectorMetric(values []time.Duration, value time.Duration) []time.Duration {
	values = append(values, value)
	if len(values) > collectorMetricWindow {
		copy(values, values[len(values)-collectorMetricWindow:])
		values = values[:collectorMetricWindow]
	}
	return values
}

func durationCollectorStats(values []time.Duration) journal.Stats {
	if len(values) == 0 {
		return journal.Stats{}
	}
	ordered := append([]time.Duration(nil), values...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	var total time.Duration
	for _, value := range ordered {
		total += value
	}
	percentile := func(p float64) float64 {
		index := int(float64(len(ordered)-1)*p + 0.999999)
		return float64(ordered[index]) / float64(time.Millisecond)
	}
	return journal.Stats{Count: uint64(len(ordered)), P50MS: percentile(.50), P95MS: percentile(.95), MaxMS: float64(ordered[len(ordered)-1]) / float64(time.Millisecond), Average: float64(total) / float64(len(ordered)) / float64(time.Millisecond)}
}

func copyRejected(source map[consensus.VoteRejectReason]uint64) map[consensus.VoteRejectReason]uint64 {
	out := make(map[consensus.VoteRejectReason]uint64, len(source))
	for reason, count := range source {
		out[reason] = count
	}
	return out
}

func copyReasons(source map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(source))
	for reason, count := range source {
		out[reason] = count
	}
	return out
}
