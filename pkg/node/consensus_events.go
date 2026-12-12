package node

import (
	"time"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/storage/finalitylog"
	"github.com/UQOne/UMIQO/pkg/storage/journal"
)

type PacemakerToken struct {
	Height     uint64 `json:"height"`
	Round      uint32 `json:"round"`
	Step       string `json:"step"`
	Generation uint64 `json:"generation"`
}

type ConsensusEvent struct {
	Height     uint64    `json:"height"`
	Round      uint32    `json:"round"`
	BlockHash  core.Hash `json:"block_hash"`
	Phase      string    `json:"phase"`
	ObservedAt time.Time `json:"observed_at"`
}

type eventKey struct {
	height uint64
	round  uint32
	hash   core.Hash
	phase  string
}

type ConsensusWALMetrics struct {
	VoteGuard               journal.Metrics `json:"vote_guard"`
	ProposalStore           journal.Metrics `json:"proposal_store"`
	TotalBytesWritten       uint64          `json:"total_bytes_written"`
	DurableVotesRebroadcast uint64          `json:"durable_votes_rebroadcast"`
}

type FinalizedStateCommitMetrics struct {
	Engine      block.CommitPathMetrics `json:"engine"`
	FinalityLog finalitylog.Metrics     `json:"finality_log"`
	Samples     []StateCommitSample     `json:"samples"`
}

type StateCommitSample struct {
	Height              uint64  `json:"height"`
	Transactions        int     `json:"transactions"`
	CommitLockWaitMS    float64 `json:"commit_lock_wait_ms"`
	FinalityLogTotalMS  float64 `json:"finality_log_total_ms"`
	FinalityLogEncodeMS float64 `json:"finality_log_encode_ms"`
	FinalityLogAppendMS float64 `json:"finality_log_append_ms"`
	FinalityLogFsyncMS  float64 `json:"finality_log_fsync_ms"`
	ArtifactLookupMS    float64 `json:"artifact_lookup_ms"`
	DerivedBlockWriteMS float64 `json:"derived_block_write_ms"`
	StateInstallMS      float64 `json:"state_install_ms"`
	TotalCommitMS       float64 `json:"total_commit_ms"`
	FsyncCount          uint64  `json:"fsync_count"`
	ObjectsChanged      int     `json:"objects_changed"`
}

func (n *Node) FinalizedStateCommitMetrics() FinalizedStateCommitMetrics {
	n.metricsMu.Lock()
	samples := n.stateCommitSamples.snapshot()
	n.metricsMu.Unlock()
	return FinalizedStateCommitMetrics{Engine: n.Engine.CommitPathMetrics(), FinalityLog: n.Finality.Metrics(), Samples: samples}
}

const (
	consensusEventLimit = 5000
	debugEventLimit     = 200
)

func (n *Node) recordConsensusEvent(height uint64, round uint32, hash core.Hash, phase string) {
	n.recordConsensusEventAt(height, round, hash, phase, time.Now().UTC())
}

func (n *Node) recordConsensusEventAt(height uint64, round uint32, hash core.Hash, phase string, observedAt time.Time) {
	n.metricsMu.Lock()
	defer n.metricsMu.Unlock()
	if n.metricSeen == nil {
		n.metricSeen = map[eventKey]struct{}{}
	}
	key := eventKey{height, round, hash, phase}
	if _, exists := n.metricSeen[key]; exists {
		return
	}
	n.metricSeen[key] = struct{}{}
	old, full := n.consensusEvents.add(consensusEventLimit, ConsensusEvent{Height: height, Round: round, BlockHash: hash, Phase: phase, ObservedAt: observedAt.UTC()})
	select {
	case n.consensusProgress <- struct{}{}:
	default:
	}
	if full {
		delete(n.metricSeen, eventKey{old.Height, old.Round, old.BlockHash, old.Phase})
	}
}

func (n *Node) ConsensusEvents() []ConsensusEvent {
	n.metricsMu.Lock()
	defer n.metricsMu.Unlock()
	return n.consensusEvents.snapshot()
}

func (n *Node) ConsensusEventsFrom(height uint64) []ConsensusEvent {
	n.metricsMu.Lock()
	defer n.metricsMu.Unlock()
	out := make([]ConsensusEvent, 0)
	for event := range n.consensusEvents.all {
		if event.Height >= height {
			out = append(out, event)
		}
	}
	return out
}

func (n *Node) ConsensusWALMetrics() ConsensusWALMetrics {
	metrics := ConsensusWALMetrics{DurableVotesRebroadcast: n.durableVotesRebroadcast.Load()}
	if n.VoteGuard != nil {
		metrics.VoteGuard = n.VoteGuard.JournalMetrics()
	}
	if n.ProposalStore != nil {
		metrics.ProposalStore = n.ProposalStore.JournalMetrics()
	}
	metrics.TotalBytesWritten = metrics.VoteGuard.BytesWritten + metrics.ProposalStore.BytesWritten
	return metrics
}
