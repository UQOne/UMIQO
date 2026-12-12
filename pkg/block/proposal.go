package block

import (
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/state"
)

func (e *Engine) FilterExecutable(txs []core.Transaction, proposer []byte) (executable, rejected []core.Transaction) {
	return e.FilterExecutablePrefix(txs, proposer, false)
}

func (e *Engine) FilterExecutablePrefix(txs []core.Transaction, proposer []byte, mixedSnapshot bool) (executable, rejected []core.Transaction) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !mixedSnapshot {
		if executable, rejected, handled := e.filterNativeTransfersLocked(txs, e.store.Height()+1); handled {
			return executable, rejected
		}
	}
	staged := e.state.Clone()
	for _, tx := range txs {
		if tx.CheckMessagePolicy() != nil {
			rejected = append(rejected, tx)
			continue
		}
		expected := staged.Nonce(tx.SenderAccountID)
		if tx.Nonce > expected {
			continue
		}
		if tx.Nonce < expected {
			rejected = append(rejected, tx)
			continue
		}
		next, _, err := e.executeTransactions(staged, []core.Transaction{tx}, proposer, e.store.Height()+1, false)
		if err != nil {
			rejected = append(rejected, tx)
			continue
		}
		staged = next
		executable = append(executable, tx)
	}
	return executable, rejected
}

func (e *Engine) FilterExecutableAfter(parent core.Hash, txs []core.Transaction, proposer []byte, height uint64) (executable, rejected []core.Transaction, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	base, _, available := e.childBaseLocked(parent, height)
	if !available {
		return nil, nil, false
	}
	if executable, rejected, handled := e.filterNativeTransfersOnLocked(base, txs, height); handled {
		return executable, rejected, true
	}
	staged := base.Clone()
	for _, tx := range txs {
		if tx.CheckMessagePolicy() != nil {
			rejected = append(rejected, tx)
			continue
		}
		expected := staged.Nonce(tx.SenderAccountID)
		if tx.Nonce > expected {
			continue
		}
		if tx.Nonce < expected {
			rejected = append(rejected, tx)
			continue
		}
		next, _, err := e.executeTransactions(staged, []core.Transaction{tx}, proposer, height, false)
		if err != nil {
			rejected = append(rejected, tx)
			continue
		}
		staged = next
		executable = append(executable, tx)
	}
	return executable, rejected, true
}

func (e *Engine) childBaseLocked(parent core.Hash, childHeight uint64) (*state.Store, core.Hash, bool) {
	if childHeight == 0 {
		return nil, core.Hash{}, false
	}
	if artifact := e.artifacts[parent]; artifact != nil {
		return artifact.State, artifact.ResultingStateRoot, artifact.State != nil
	}
	headHeight := e.store.Height()
	if headHeight == 0 || headHeight != childHeight-1 {
		return nil, core.Hash{}, false
	}
	head, err := e.store.Block(headHeight)
	if err != nil || head.Hash() != parent {
		return nil, core.Hash{}, false
	}
	root := e.state.Root()
	if root != head.Header.StateRoot {
		return nil, core.Hash{}, false
	}
	return e.state, root, true
}

func (e *Engine) ProposeChild(parent core.Block, txs []core.Transaction, proposer signing.PrivateKey, now time.Time) (core.Block, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !signing.ValidKey(proposer) {
		return core.Block{}, errors.New("invalid proposer key")
	}
	parentHash := parent.Hash()
	height := parent.Header.Height + 1
	base, parentRoot, available := e.childBaseLocked(parentHash, height)
	if !available || parentRoot != parent.Header.StateRoot {
		return core.Block{}, errors.New("validated parent artifact unavailable")
	}
	for _, tx := range txs {
		if err := tx.CheckMessagePolicy(); err != nil {
			return core.Block{}, err
		}
	}
	staged, receipts, err := e.execute(base, txs, signing.Public(proposer), height, now)
	if err != nil {
		return core.Block{}, err
	}
	units, err := receipts.executionUnits()
	if err != nil {
		return core.Block{}, err
	}
	epoch := base.Epoch()
	resultingRoot := staged.Root()
	b := core.Block{
		Header: core.BlockHeader{
			Height:           height,
			Epoch:            epoch.CurrentEpoch,
			ValidatorSetHash: epoch.ActiveValidatorSetHash,
			PreviousHash:     parentHash,
			TxRoot:           core.TransactionsRootFor(signing.Public(proposer), txs),
			StateRoot:        resultingRoot,
			ExecutionUnits:   units,
			CapacityVersion:  e.upgrades.capacityVersion(height),
			Proposer:         append([]byte(nil), signing.Public(proposer)...),
			Timestamp:        now.UTC(),
		},
		Transactions: txs,
	}
	hash := b.Hash()
	b.Signature, err = signing.Sign(proposer, hash[:])
	if err != nil {
		return core.Block{}, err
	}
	if err = e.validateBlockCapacityLocked(b); err != nil {
		return core.Block{}, err
	}
	e.artifacts[hash] = &ExecutionArtifact{
		Height:             height,
		BlockHash:          hash,
		ParentStateRoot:    parentRoot,
		ResultingStateRoot: resultingRoot,
		State:              staged,
		receipts:           receipts,
		ExecutionUnits:     units,
		Transactions:       len(txs),
	}
	return b, nil
}

func (e *Engine) Build(txs []core.Transaction, proposer signing.PrivateKey, now time.Time) (core.Block, error) {
	b, err := e.Propose(txs, proposer, now)
	if err != nil {
		return core.Block{}, err
	}
	if err = e.Import(b); err != nil {
		return core.Block{}, err
	}
	return b, nil
}

func (e *Engine) Propose(txs []core.Transaction, proposer signing.PrivateKey, now time.Time) (core.Block, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !signing.ValidKey(proposer) {
		return core.Block{}, errors.New("invalid proposer key")
	}
	height := e.store.Height() + 1
	for _, tx := range txs {
		if err := tx.CheckMessagePolicy(); err != nil {
			return core.Block{}, err
		}
	}
	staged, receipts, err := e.execute(e.state, txs, signing.Public(proposer), height, now)
	if err != nil {
		return core.Block{}, err
	}
	var previous core.Hash
	if height > 1 {
		prior, err := e.store.Block(height - 1)
		if err != nil {
			return core.Block{}, err
		}
		previous = prior.Hash()
	}
	executionUnits, err := receipts.executionUnits()
	if err != nil {
		return core.Block{}, err
	}
	epoch := e.state.Epoch()
	resultingRoot := staged.Root()
	b := core.Block{
		Header: core.BlockHeader{
			Height:           height,
			Epoch:            epoch.CurrentEpoch,
			ValidatorSetHash: epoch.ActiveValidatorSetHash,
			PreviousHash:     previous,
			TxRoot:           core.TransactionsRootFor(signing.Public(proposer), txs),
			StateRoot:        resultingRoot,
			ExecutionUnits:   executionUnits,
			CapacityVersion:  e.upgrades.capacityVersion(height),
			Proposer:         append([]byte(nil), signing.Public(proposer)...),
			Timestamp:        now.UTC(),
		},
		Transactions: txs,
	}
	blockHash := b.Hash()
	b.Signature, err = signing.Sign(proposer, blockHash[:])
	if err != nil {
		return core.Block{}, err
	}
	if err = e.validateBlockCapacityLocked(b); err != nil {
		return core.Block{}, err
	}
	e.artifacts[blockHash] = &ExecutionArtifact{
		Height:             height,
		BlockHash:          blockHash,
		ParentStateRoot:    e.state.Root(),
		ResultingStateRoot: resultingRoot,
		State:              staged,
		receipts:           receipts,
		ExecutionUnits:     executionUnits,
		Transactions:       len(txs),
	}
	return b, nil
}
