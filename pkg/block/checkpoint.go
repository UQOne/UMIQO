package block

import (
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/storage"
)

func (e *Engine) queueCheckpointLocked(b core.Block, force bool) {
	if !force && b.Header.Height != 1 && b.Header.Height%storage.CheckpointInterval != 0 {
		return
	}
	if disk, ok := e.store.(storage.CheckpointAdapter); ok {
		disk.QueueStateCheckpoint(storage.StateCheckpoint{Chain: e.chainContext, Height: b.Header.Height, BlockHash: b.Hash(), StateRoot: b.Header.StateRoot, State: e.state.Clone()})
	}
}

func (e *Engine) Checkpoint() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.store.Height() == 0 {
		return nil
	}
	b, err := e.store.Block(e.store.Height())
	if err != nil {
		return err
	}
	e.queueCheckpointLocked(b, true)
	return nil
}
