package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/UQOne/UMIQO/pkg/storage"
)

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	sent, received := s.node.NetworkBytes()
	var notesIndexMetrics any
	var checkpointMetrics any
	if disk, ok := s.node.Store.(interface {
		CheckpointStats() storage.CheckpointStats
	}); ok {
		checkpointMetrics = disk.CheckpointStats()
	}
	if disk, ok := s.node.Store.(interface {
		PrivacyIndexStats() storage.PrivacyIndexStats
	}); ok {
		notesIndexMetrics = disk.PrivacyIndexStats()
	}
	var admissionMetrics any
	if s.node.Transactions != nil {
		admissionMetrics = s.node.Transactions.AdmissionMetrics()
	}
	var dispatchMetrics any
	if measured, ok := s.node.Network.(interface {
		TransactionDispatchMetrics() p2p.TransactionDispatchMetrics
	}); ok {
		dispatchMetrics = measured.TransactionDispatchMetrics()
	}
	query := r.URL.Query()
	includeBlocks := query.Get("include_blocks") != "false"
	head := s.node.Store.Height()
	fromHeight, _ := strconv.ParseUint(query.Get("from_height"), 10, 64)
	if fromHeight == 0 {
		fromHeight = head
	}
	blockMetrics := []map[string]any{}
	for offset := uint64(0); includeBlocks && offset < 1000 && fromHeight <= head && offset <= head-fromHeight; offset++ {
		if r.Context().Err() != nil {
			return
		}
		height := fromHeight + offset
		block, err := s.node.Store.Block(height)
		if err != nil {
			continue
		}
		raw, _ := json.Marshal(block)
		blockMetrics = append(blockMetrics, map[string]any{
			"height": height, "tx_count": len(block.Transactions), "block_bytes": len(raw),
			"execution_units": block.Header.ExecutionUnits, "capacity_version": block.Header.CapacityVersion,
		})
	}
	respond(w, http.StatusOK, map[string]any{
		"observed_at":            time.Now().UTC(),
		"height":                 head,
		"mempool":                s.node.Pool.Len(),
		"admission_journal":      admissionMetrics,
		"privacy_verification":   s.node.Engine.PrivacyVerificationStats(),
		"privacy_notes_index":    notesIndexMetrics,
		"state_checkpoints":      checkpointMetrics,
		"transaction_dispatch":   dispatchMetrics,
		"peers":                  s.node.PeerCount(),
		"network_sent":           sent,
		"network_received":       received,
		"consensus_events":       s.node.ConsensusEventsFrom(fromHeight),
		"consensus_wal":          s.node.ConsensusWALMetrics(),
		"vote_collector":         s.node.ConsensusCollectorMetrics(),
		"finalized_state_commit": s.node.FinalizedStateCommitMetrics(),
		"block_fill":             s.node.BlockFillMetricsFrom(fromHeight),
		"catchup_sync":           s.node.FinalizedSyncMetrics(),
		"catchup_recovery":       s.node.CatchupRecoveryMetrics(),
		"include_blocks":         includeBlocks,
		"block_metrics":          blockMetrics,
	})
}
