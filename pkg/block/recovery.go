package block

import (
	"errors"
	"fmt"

	"github.com/UQOne/UMIQO/pkg/state"
)

func (e *Engine) Recover(snapshotHeight uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	height := e.store.Height()
	var policy state.PrivacyAnchorPolicy
	if e.privacy != nil {
		policy = e.privacy.policy()
	}
	if err := e.state.CheckPrivacyCheckpoint(snapshotHeight, policy); err != nil {
		return err
	}
	if e.state.HasShieldedState() && (e.privacy == nil || snapshotHeight < e.privacy.activation) {
		return ErrPrivacyInactive
	}
	if e.state.IncrementalRootEnabled() != e.upgrades.Incremental(snapshotHeight) {
		return errors.New("checkpoint state root version does not match pinned schedule")
	}
	if snapshotHeight > height {
		return errors.New("snapshot is ahead of block log")
	}
	if snapshotHeight > 0 {
		b, err := e.store.Block(snapshotHeight)
		if err != nil {
			return err
		}
		if err := e.checkReplayCapacity(b, snapshotHeight); err != nil {
			return err
		}
		if e.state.Root() != b.Header.StateRoot {
			return errors.New("snapshot state root mismatch")
		}
	}
	verifiedRoot := e.state.Root()
	if err := e.state.CheckSupplyInvariant(); err != nil {
		return err
	}
	for n := snapshotHeight + 1; n <= height; n++ {
		b, err := e.store.Block(n)
		if err != nil {
			return err
		}
		if err := e.checkReplayCapacity(b, n); err != nil {
			return err
		}
		if e.state.HybridRequired() {
			if !e.state.IsActiveSigner(b.Header.Proposer) {
				return errors.New("active hybrid proposer required during replay")
			}
			if err := b.Verify(); err != nil {
				return err
			}
		}
		if n != e.upgrades.RootV2 && len(b.Transactions) == 0 && e.privacy == nil && !e.state.HasShieldedState() && b.Header.Height != e.state.Epoch().EpochEndHeight {
			if b.Header.StateRoot != verifiedRoot {
				return fmt.Errorf("replay block %d state root mismatch", n)
			}
			if b.Header.CapacityVersion > 0 && b.Header.ExecutionUnits != 0 {
				return fmt.Errorf("replay block %d execution units mismatch", n)
			}
			continue
		}
		staged, receipts, err := e.execute(e.state, b.Transactions, b.Header.Proposer, b.Header.Height, b.Header.Timestamp)
		if err != nil {
			return fmt.Errorf("replay block %d: %w", n, err)
		}
		verifiedRoot = staged.Root()
		if verifiedRoot != b.Header.StateRoot {
			return fmt.Errorf("replay block %d state root mismatch", n)
		}
		if b.Header.CapacityVersion > 0 {
			units, unitsErr := receipts.executionUnits()
			if unitsErr != nil {
				return unitsErr
			}
			if units != b.Header.ExecutionUnits {
				return fmt.Errorf("replay block %d execution units mismatch", n)
			}
		}
		e.state.Replace(staged)
		if len(b.Transactions) > 0 {
			e.receipts[b.Hash()] = receipts
		}
	}
	if height > 0 && e.privacy != nil {
		b, err := e.store.Block(height)
		if err != nil {
			return err
		}
		e.queuePrivacyIndexLocked(b)
	}
	return nil
}
