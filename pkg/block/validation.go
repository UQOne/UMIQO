package block

import (
	"errors"
	"fmt"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
)

func (e *Engine) ValidateProposal(proposal consensus.Proposal) error {
	if err := proposal.Verify(); err != nil {
		return err
	}
	return e.validateSignedBlock(proposal.Block)
}

func (e *Engine) ValidateAndStoreProposal(proposal consensus.Proposal, store *consensus.ProposalStore) error {
	if err := store.Put(proposal); err != nil {
		return err
	}
	return e.validateSignedBlock(proposal.Block)
}

func (e *Engine) Validate(b core.Block) error {
	if err := b.Verify(); err != nil {
		return err
	}
	return e.validateSignedBlock(b)
}

func (e *Engine) validateSignedBlock(b core.Block) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.validateBlockCapacityLocked(b); err != nil {
		return err
	}
	expected := e.store.Height() + 1
	if b.Header.Height != expected {
		return fmt.Errorf("expected proposal height %d, got %d", expected, b.Header.Height)
	}
	if expected > 1 {
		previous, err := e.store.Block(expected - 1)
		if err != nil {
			return err
		}
		if previous.Hash() != b.Header.PreviousHash {
			return errors.New("proposal parent is not finalized head")
		}
	}
	parentRoot := e.state.Root()
	if artifact := e.artifacts[b.Hash()]; artifact != nil && artifact.ParentStateRoot == parentRoot && artifact.ResultingStateRoot == b.Header.StateRoot {
		return nil
	}
	epoch := e.state.Epoch()
	if epoch.ActiveValidatorSetHash != (core.Hash{}) && (b.Header.Epoch != epoch.CurrentEpoch || b.Header.ValidatorSetHash != epoch.ActiveValidatorSetHash) {
		return errors.New("block epoch validator set mismatch")
	}
	staged, receipts, err := e.execute(e.state, b.Transactions, b.Header.Proposer, b.Header.Height, b.Header.Timestamp)
	if err != nil {
		return err
	}
	if b.Header.CapacityVersion > 0 {
		units, unitsErr := receipts.executionUnits()
		if unitsErr != nil {
			return unitsErr
		}
		if units != b.Header.ExecutionUnits {
			return errors.New("proposal execution units mismatch")
		}
	}
	if staged.Root() != b.Header.StateRoot {
		return errors.New("proposal state root mismatch")
	}
	e.artifacts[b.Hash()] = &ExecutionArtifact{
		Height:             b.Header.Height,
		BlockHash:          b.Hash(),
		ParentStateRoot:    parentRoot,
		ResultingStateRoot: b.Header.StateRoot,
		State:              staged,
		receipts:           receipts,
		ExecutionUnits:     b.Header.ExecutionUnits,
		Transactions:       len(b.Transactions),
	}
	return nil
}

func (e *Engine) ValidateRange(blocks []core.Block) error {
	return e.ValidateRangeWithValidatorSet(blocks, nil)
}

func (e *Engine) ValidateRangeWithValidatorSet(blocks []core.Block, verify func(core.Block, state.ValidatorSetRecord) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(blocks) == 0 {
		return errors.New("empty block range")
	}
	staged := e.state.Clone()
	expected := e.store.Height() + 1
	var previous core.Hash
	if expected > 1 {
		parent, err := e.store.Block(expected - 1)
		if err != nil {
			return err
		}
		previous = parent.Hash()
	}
	prepared := make(map[core.Hash]*ExecutionArtifact, len(blocks))
	for _, b := range blocks {
		epochState := staged.Epoch()
		if verify != nil {
			record, ok := staged.ValidatorSet(epochState.CurrentEpoch)
			if !ok {
				return errors.New("canonical validator set unavailable for range block")
			}
			if err := verify(b, record); err != nil {
				return err
			}
		}
		if err := b.Verify(); err != nil {
			return err
		}
		if err := e.validateBlockCapacityLocked(b); err != nil {
			return err
		}
		if b.Header.Height != expected {
			return fmt.Errorf("expected range height %d, got %d", expected, b.Header.Height)
		}
		if expected > 1 && b.Header.PreviousHash != previous {
			return errors.New("range parent is not previous block")
		}
		parentRoot := staged.Root()
		epoch := staged.Epoch()
		if epoch.ActiveValidatorSetHash != (core.Hash{}) && (b.Header.Epoch != epoch.CurrentEpoch || b.Header.ValidatorSetHash != epoch.ActiveValidatorSetHash) {
			return errors.New("range block epoch validator set mismatch")
		}
		next, receipts, err := e.execute(staged, b.Transactions, b.Header.Proposer, b.Header.Height, b.Header.Timestamp)
		if err != nil {
			return err
		}
		if next.Root() != b.Header.StateRoot {
			return errors.New("range block state root mismatch")
		}
		if b.Header.CapacityVersion > 0 {
			units, unitsErr := receipts.executionUnits()
			if unitsErr != nil {
				return unitsErr
			}
			if units != b.Header.ExecutionUnits {
				return errors.New("range block execution units mismatch")
			}
		}
		hash := b.Hash()
		prepared[hash] = &ExecutionArtifact{
			Height:             b.Header.Height,
			BlockHash:          hash,
			ParentStateRoot:    parentRoot,
			ResultingStateRoot: b.Header.StateRoot,
			State:              next,
			receipts:           receipts,
			ExecutionUnits:     b.Header.ExecutionUnits,
			Transactions:       len(b.Transactions),
		}
		staged, previous, expected = next, hash, expected+1
	}
	for hash, artifact := range prepared {
		e.artifacts[hash] = artifact
	}
	return nil
}
