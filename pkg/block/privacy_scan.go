package block

import (
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
)

func (e *Engine) CapturePrivacyScan(root core.Hash) (*state.PrivacyScanView, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.CapturePrivacyScan(root)
}

func (e *Engine) PrivacyScan(root core.Hash, outputCursor, nullifierCursor uint64, limit int) (state.PrivacyScanPage, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.PrivacyScan(root, outputCursor, nullifierCursor, limit)
}
