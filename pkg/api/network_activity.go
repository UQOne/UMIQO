package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/storage"
)

type transactionWindowEntry struct {
	at    time.Time
	count uint64
}

type transactionWindowIndex struct {
	mu      sync.Mutex
	height  uint64
	lastNow time.Time
	entries []transactionWindowEntry
}

func (index *transactionWindowIndex) count(ctx context.Context, store storage.Adapter, now time.Time) (uint64, uint64, error) {
	index.mu.Lock()
	defer index.mu.Unlock()
	head := store.Height()
	if head < index.height || now.Before(index.lastNow) {
		index.height = 0
		index.entries = nil
	}
	index.lastNow = now
	from := now.Add(-24 * time.Hour)
	for index.height < head {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		block, err := store.Block(index.height + 1)
		if err != nil {
			return 0, 0, err
		}
		if block.Header.Height != index.height+1 || block.Header.Timestamp.IsZero() {
			return 0, 0, errors.New("invalid block metadata for activity index")
		}
		if len(block.Transactions) > 0 && block.Header.Timestamp.After(from) {
			index.entries = append(index.entries, transactionWindowEntry{at: block.Header.Timestamp, count: uint64(len(block.Transactions))})
		}
		index.height++
	}
	var count uint64
	kept := index.entries[:0]
	for _, entry := range index.entries {
		if !entry.at.After(from) {
			continue
		}
		kept = append(kept, entry)
		if !entry.at.After(now) {
			count += entry.count
		}
	}
	index.entries = kept
	return count, head, nil
}

func (s *Server) networkActivity(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	count, height, err := s.activityStats.count(r.Context(), s.node.Store, now)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, errors.New("daily transaction statistics temporarily unavailable"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, map[string]any{
		"chain_context": s.node.ChainContext.String(), "finalized_height": height,
		"transactions_24h": strconv.FormatUint(count, 10), "window_seconds": 86400,
		"from": now.Add(-24 * time.Hour), "to": now, "status": "AVAILABLE",
	})
}
