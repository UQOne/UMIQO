package block

import (
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
	"github.com/UQOne/UMIQO/pkg/storage"
)

func (e *Engine) ImportPrepared(b core.Block) (PreparedImportMetrics, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var metrics PreparedImportMetrics
	if e.state.HybridRequired() {
		if err := b.Verify(); err != nil {
			return metrics, err
		}
	}
	started := time.Now()
	artifact := e.artifacts[b.Hash()]
	metrics.ArtifactLookup = time.Since(started)
	if artifact == nil || artifact.ParentStateRoot != e.state.Root() || artifact.ResultingStateRoot != b.Header.StateRoot {
		e.artifactCacheMisses++
		return metrics, errors.New("validated execution artifact is unavailable for finalized block")
	}
	e.artifactCacheHits++
	if b.Header.Height != e.store.Height()+1 {
		return metrics, errors.New("prepared block height is not next")
	}
	if b.Header.Height > 1 {
		parent, err := e.store.Block(b.Header.Height - 1)
		if err != nil {
			return metrics, err
		}
		if parent.Hash() != b.Header.PreviousHash {
			return metrics, errors.New("prepared block parent is not finalized head")
		}
	}
	started = time.Now()
	if derived, ok := e.store.(storage.DerivedBlockAdapter); ok {
		if err := derived.PutBlockDerived(b); err != nil {
			return metrics, err
		}
	} else if err := e.store.PutBlock(b); err != nil {
		return metrics, err
	}
	metrics.BlockWrite = time.Since(started)
	started = time.Now()
	e.state.ReplacePrepared(artifact.State)
	e.receipts[b.Hash()] = artifact.receipts
	e.queuePrivacyIndexLocked(b)
	e.queueCheckpointLocked(b, false)
	metrics.StateInstall = time.Since(started)
	metrics.ObjectsChanged = artifact.Transactions * 3
	for hash, candidate := range e.artifacts {
		if candidate.Height <= b.Header.Height {
			delete(e.artifacts, hash)
		}
	}
	e.preparedImports++
	return metrics, nil
}

func (e *Engine) commit(b core.Block, staged *state.Store, receipts *blockReceipts) {
	e.state.Replace(staged)
	e.receipts[b.Hash()] = receipts
	e.queuePrivacyIndexLocked(b)
	e.queueCheckpointLocked(b, false)
	if _, asynchronous := e.store.(storage.CheckpointAdapter); !asynchronous {
		if snapshots, ok := e.store.(storage.SnapshotAdapter); ok {
			e.persistenceErr = snapshots.WriteSnapshot(b.Header.Height, e.state.Snapshot())
		}
	}
}

func (e *Engine) Import(b core.Block) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := b.Verify(); err != nil {
		return err
	}
	if err := e.validateBlockCapacityLocked(b); err != nil {
		return err
	}
	expected := e.store.Height() + 1
	if b.Header.Height != expected {
		return fmt.Errorf("expected block %d, got %d", expected, b.Header.Height)
	}
	if expected > 1 {
		previous, err := e.store.Block(expected - 1)
		if err != nil {
			return err
		}
		if previous.Hash() != b.Header.PreviousHash {
			return errors.New("previous block hash mismatch")
		}
	}
	staged, receipts, err := e.execute(e.state, b.Transactions, b.Header.Proposer, b.Header.Height, b.Header.Timestamp)
	if err != nil {
		return err
	}
	if staged.Root() != b.Header.StateRoot {
		return errors.New("imported block state root mismatch")
	}
	if b.Header.CapacityVersion > 0 {
		units, unitsErr := receipts.executionUnits()
		if unitsErr != nil {
			return unitsErr
		}
		if units != b.Header.ExecutionUnits {
			return errors.New("imported block execution units mismatch")
		}
	}
	if err = e.store.PutBlock(b); err != nil {
		return err
	}
	e.commit(b, staged, receipts)
	return nil
}
