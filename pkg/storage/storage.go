package storage

import (
	"errors"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
)

var ErrNotFound = errors.New("block not found")

type Adapter interface {
	PutBlock(core.Block) error
	Block(uint64) (core.Block, error)
	Height() uint64
}

type IndexedAdapter interface {
	Adapter
	BlockByHash(core.Hash) (core.Block, error)
	Transaction(core.Hash) (core.Transaction, uint64, error)
}

type SnapshotAdapter interface {
	Adapter
	WriteSnapshot(uint64, state.Snapshot) error
	ReadSnapshot() (uint64, state.Snapshot, error)
}

type DerivedBlockAdapter interface {
	Adapter
	PutBlockDerived(core.Block) error
}

type Memory struct {
	mu     sync.RWMutex
	blocks []core.Block
	byHash map[core.Hash]uint64
	txs    map[core.Hash]uint64
}

func NewMemory() *Memory { return &Memory{byHash: map[core.Hash]uint64{}, txs: map[core.Hash]uint64{}} }
func (m *Memory) PutBlock(b core.Block) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b.Header.Height != uint64(len(m.blocks)+1) {
		return errors.New("non-sequential block")
	}
	m.blocks = append(m.blocks, b)
	m.byHash[b.Hash()] = b.Header.Height
	for _, tx := range b.Transactions {
		m.txs[tx.ID()] = b.Header.Height
	}
	return nil
}
func (m *Memory) PutBlockDerived(b core.Block) error { return m.PutBlock(b) }

func (m *Memory) BlockByHash(hash core.Hash) (core.Block, error) {
	m.mu.RLock()
	height, ok := m.byHash[hash]
	m.mu.RUnlock()
	if !ok {
		return core.Block{}, ErrNotFound
	}
	return m.Block(height)
}
func (m *Memory) Transaction(id core.Hash) (core.Transaction, uint64, error) {
	m.mu.RLock()
	height, ok := m.txs[id]
	m.mu.RUnlock()
	if !ok {
		return core.Transaction{}, 0, ErrNotFound
	}
	b, err := m.Block(height)
	if err != nil {
		return core.Transaction{}, 0, err
	}
	for _, tx := range b.Transactions {
		if tx.ID() == id {
			return tx, height, nil
		}
	}
	return core.Transaction{}, 0, ErrNotFound
}
func (m *Memory) Block(height uint64) (core.Block, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if height == 0 || height > uint64(len(m.blocks)) {
		return core.Block{}, ErrNotFound
	}
	return m.blocks[height-1], nil
}
func (m *Memory) Height() uint64 { m.mu.RLock(); defer m.mu.RUnlock(); return uint64(len(m.blocks)) }
