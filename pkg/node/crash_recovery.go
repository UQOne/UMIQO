package node

import "github.com/UQOne/UMIQO/pkg/storage/finalitylog"

type CatchupRecoveryMetrics struct {
	CatchupRestartTotal       uint64              `json:"catchup_restart_total"`
	CatchupReplayTotal        uint64              `json:"catchup_replay_total"`
	AlreadyAppliedRecordTotal uint64              `json:"already_applied_record_total"`
	FinalityLog               finalitylog.Metrics `json:"finality_log"`
}

func (n *Node) CatchupRecoveryMetrics() CatchupRecoveryMetrics {
	metrics := CatchupRecoveryMetrics{CatchupRestartTotal: n.catchupRestartTotal.Load(), CatchupReplayTotal: n.catchupReplayTotal.Load(), AlreadyAppliedRecordTotal: n.alreadyAppliedRecordTotal.Load()}
	if n.Finality != nil {
		metrics.FinalityLog = n.Finality.Metrics()
	}
	return metrics
}
