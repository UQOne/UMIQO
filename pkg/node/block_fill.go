package node

import (
	"time"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

type BlockFillSample struct {
	Height                  uint64  `json:"height"`
	Round                   uint32  `json:"round"`
	ExaminedTXTotal         int     `json:"examined_tx_total"`
	CandidateTXTotal        int     `json:"candidate_tx_total"`
	IncludedTXTotal         int     `json:"included_tx_total"`
	SkipStaleNonce          int     `json:"skip_stale_nonce"`
	SkipFinalized           int     `json:"skip_finalized"`
	SkipDuplicate           int     `json:"skip_duplicate"`
	SkipBalance             int     `json:"skip_balance"`
	SkipExpired             int     `json:"skip_expired"`
	SkipBytesLimit          int     `json:"skip_bytes_limit"`
	SkipEULimit             int     `json:"skip_eu_limit"`
	SkipValidation          int     `json:"skip_validation"`
	RefillTXTotal           int     `json:"refill_tx_total"`
	RefillRounds            int     `json:"refill_rounds"`
	MempoolSizeAtBuildStart int     `json:"mempool_size_at_build_start"`
	MempoolSizeAtBuildEnd   int     `json:"mempool_size_at_build_end"`
	BlockFillTXRatio        float64 `json:"block_fill_tx_ratio"`
	BlockFillBytesRatio     float64 `json:"block_fill_bytes_ratio"`
	BlockFillEURatio        float64 `json:"block_fill_eu_ratio"`
	ExecutedDuringSelection bool    `json:"executed_during_selection,omitempty"`
	SelectionMS             float64 `json:"selection_ms"`
	BlockBuildMS            float64 `json:"block_build_ms"`
	UnderfillReason         string  `json:"underfill_reason,omitempty"`
}

func (n *Node) selectBlockTransactions(height uint64, round uint32, max, expired int) ([]core.Transaction, BlockFillSample, error) {
	return n.selectProposalTransactions(height, round, max, expired, nil)
}

func (n *Node) selectProposalTransactions(height uint64, round uint32, max, expired int, prepared *core.Block) ([]core.Transaction, BlockFillSample, error) {
	started := time.Now()
	var executionTime time.Duration
	snapshot := n.Pool.ProposalSnapshot(height)
	total := snapshot.Len()
	sample := BlockFillSample{Height: height, Round: round, CandidateTXTotal: total, MempoolSizeAtBuildStart: total, SkipExpired: expired}
	limits := n.Engine.Limits()
	if n.Engine.BinaryBlocksAt(height) {
		snapshot.MinBytes = snapshot.MinBinaryBytes
	}
	take := min(total, limits.MaxBytes/snapshot.MinBytes)
	if snapshot.MinUnits > 0 {
		take = int(min(uint64(take), limits.MaxExecutionUnits/snapshot.MinUnits))
	}
	if max > 0 {
		take = min(take, max)
	}
	var candidates, included, rejected []core.Transaction
	var usedBytes int
	var units uint64
	var capacityStats block.CapacitySelectionStats
	proposer := signing.Public(n.Key)
	full := func() bool {
		return snapshot.Len() == 0 || (max > 0 && len(included) == max) || limits.MaxBytes-usedBytes < snapshot.MinBytes || limits.MaxExecutionUnits-units < snapshot.MinUnits
	}
	tryExecution := prepared != nil && (!snapshot.MixedKinds || snapshot.ShieldedOnly)
	for {
		candidates = snapshot.AppendTo(candidates, take)
		if tryExecution && len(candidates) > 0 {
			tryExecution = false
			var err error
			included, _, usedBytes, units, capacityStats, err = n.Engine.SelectByCapacityAt(height, candidates, max)
			if err == nil && len(included) > 0 && full() {
				begin := time.Now()
				b, buildErr := n.Engine.Propose(included, n.Key, n.Clock())
				executionTime = time.Since(begin)
				if buildErr == nil {
					if b.Header.Height != height {
						return nil, sample, ErrStalePacemaker
					}
					*prepared = b
					sample.ExecutedDuringSelection = true
					break
				}
			}
		}
		executable, invalid := n.Engine.FilterExecutablePrefix(candidates, proposer, snapshot.MixedKinds)
		rejected = invalid
		var err error
		included, _, usedBytes, units, capacityStats, err = n.Engine.SelectByCapacityAt(height, executable, max)
		if err != nil {
			return nil, sample, err
		}
		if full() {
			break
		}
		take = len(candidates)
	}
	sample.ExaminedTXTotal = len(candidates)
	baseNonce := make(map[string]uint64)
	for _, tx := range rejected {
		key := string(tx.SenderAccountID)
		nonce, ok := baseNonce[key]
		if !ok {
			nonce = n.Engine.Nonce(tx.SenderAccountID)
			baseNonce[key] = nonce
		}
		if n.Transactions != nil {
			if record, exists := n.Transactions.Lifecycle(tx.ID()); exists && record.Status == txindex.Finalized {
				sample.SkipFinalized++
				continue
			}
		}
		if tx.Nonce < nonce {
			sample.SkipStaleNonce++
		} else {
			sample.SkipValidation++
		}
	}
	n.Pool.Remove(rejected)
	if n.Transactions != nil {
		for _, tx := range rejected {
			_ = n.Transactions.SetStatus(tx.ID(), txindex.Rejected, "not executable on finalized state")
		}
	}
	sample.IncludedTXTotal = len(included)
	sample.SkipBytesLimit = capacityStats.DeferredByBytes
	sample.SkipEULimit = capacityStats.DeferredByEU
	if max > 0 && len(candidates) > max {
		candidateIndex := make(map[core.Hash]int, len(candidates))
		for i, tx := range candidates {
			candidateIndex[tx.ID()] = i
		}
		for _, tx := range included {
			if candidateIndex[tx.ID()] >= max {
				sample.RefillTXTotal++
			}
		}
		if sample.RefillTXTotal > 0 {
			sample.RefillRounds = 1
		}
	}
	if max > 0 {
		sample.BlockFillTXRatio = float64(len(included)) / float64(max)
	}
	if limits.MaxBytes > 0 {
		sample.BlockFillBytesRatio = float64(usedBytes) / float64(limits.MaxBytes)
	}
	if limits.MaxExecutionUnits > 0 {
		sample.BlockFillEURatio = float64(units) / float64(limits.MaxExecutionUnits)
	}
	if max > 0 && len(included) < max {
		switch {
		case capacityStats.DeferredByBytes > 0 || (snapshot.Len() > 0 && limits.MaxBytes-usedBytes < snapshot.MinBytes):
			sample.UnderfillReason = "BYTE_LIMIT"
		case capacityStats.DeferredByEU > 0 || (snapshot.Len() > 0 && limits.MaxExecutionUnits-units < snapshot.MinUnits):
			sample.UnderfillReason = "EU_LIMIT"
		case total == 0:
			sample.UnderfillReason = "MEMPOOL_EMPTY"
		case len(rejected) > 0:
			sample.UnderfillReason = "MEMPOOL_EXHAUSTED_AFTER_FILTER"
		default:
			sample.UnderfillReason = "MEMPOOL_EXHAUSTED"
		}
	}
	sample.MempoolSizeAtBuildEnd = n.Pool.Len()
	sample.SelectionMS = float64(time.Since(started)-executionTime) / float64(time.Millisecond)
	return included, sample, nil
}

func (n *Node) recordBlockFillSample(sample BlockFillSample) {
	n.metricsMu.Lock()
	defer n.metricsMu.Unlock()
	n.blockFillSamples.add(1000, sample)
}

func (n *Node) BlockFillMetricsFrom(height uint64) []BlockFillSample {
	n.metricsMu.Lock()
	defer n.metricsMu.Unlock()
	out := make([]BlockFillSample, 0)
	for sample := range n.blockFillSamples.all {
		if sample.Height >= height {
			out = append(out, sample)
		}
	}
	return out
}
