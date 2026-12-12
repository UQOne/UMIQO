package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
)

func (s *Server) privacyConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	height := uint64(0)
	if entry, ok := s.node.LastFinalized(); ok {
		height = entry.Block.Header.Height
	}
	respond(w, 200, struct {
		block.PrivacyProtocolInfo
		ChainContext    string `json:"chain_context"`
		FinalizedHeight uint64 `json:"finalized_height"`
	}{s.node.Engine.PrivacyInfo(height + 1), s.node.ChainContext.String(), height})
}

func (s *Server) privacyScan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	parse := func(name string, fallback uint64) (uint64, error) {
		if !q.Has(name) {
			return fallback, nil
		}
		return strconv.ParseUint(q.Get(name), 10, 64)
	}
	output, err := parse("output_cursor", 0)
	if err != nil {
		fail(w, 400, errors.New("invalid output cursor"))
		return
	}
	nullifier, err := parse("nullifier_cursor", 0)
	if err != nil {
		fail(w, 400, errors.New("invalid nullifier cursor"))
		return
	}
	limit, err := parse("limit", 128)
	if err != nil || limit == 0 || limit > 256 {
		fail(w, 400, errors.New("limit must be 1..256"))
		return
	}
	var requested core.Hash
	if q.Has("state_root") {
		requested, err = core.ParseHash(q.Get("state_root"))
		if err != nil {
			fail(w, 400, err)
			return
		}
	} else if output != 0 || nullifier != 0 {
		fail(w, 400, errors.New("state_root required for subsequent pages"))
		return
	}
	now := time.Now()
	checkpoint, cached := s.privacyScans.get(requested, now)
	if !q.Has("state_root") || !cached {
		entry, ok := s.node.LastFinalized()
		if !ok {
			fail(w, 503, errors.New("finalized checkpoint unavailable"))
			return
		}
		root := entry.Block.Header.StateRoot
		if q.Has("state_root") && requested != root {
			fail(w, 409, state.ErrPrivacyCheckpoint)
			return
		}
		checkpoint, cached = s.privacyScans.get(root, now)
		if !cached {
			view, captureErr := s.node.Engine.CapturePrivacyScan(root)
			if captureErr != nil {
				fail(w, 409, captureErr)
				return
			}
			checkpoint = s.privacyScans.put(privacyScanCheckpoint{root, view, entry.Block.Header.Height, entry.Block.Hash().String(), s.node.Engine.PrivacyInfo(entry.Block.Header.Height + 1).TransfersEnabled, now})
		}
	}
	page, err := checkpoint.view.Page(output, nullifier, int(limit))
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, state.ErrPrivacyCheckpoint) {
			code = http.StatusConflict
		}
		fail(w, code, err)
		return
	}
	respond(w, 200, struct {
		state.PrivacyScanPage
		ChainContext     string `json:"chain_context"`
		FinalizedHeight  uint64 `json:"finalized_height"`
		FinalizedHash    string `json:"finalized_hash"`
		TransfersEnabled bool   `json:"transfers_enabled"`
	}{page, s.node.ChainContext.String(), checkpoint.height, checkpoint.hash, checkpoint.enabled})
}
