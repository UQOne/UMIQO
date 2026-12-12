package storage

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
	"github.com/UQOne/UMIQO/pkg/storage/finalitylog"
)

type File struct {
	indexMu          sync.Mutex
	privacyIndex     *notesIndex
	checkpoints      *checkpointWriter
	closed           bool
	writeErr         error
	mu               sync.RWMutex
	dir              string
	source           *finalitylog.Log
	finalizedReader  *os.File
	log              *os.File
	blocks           []blockPosition
	recent           [256]blockIdentity
	last             core.Block
	lastTransferIDs  []core.Hash
	lastTransferKeys []string
	recovered        map[uint64]finalitylog.RecoveredTransfers
	byHash           map[core.Hash]uint64
	txs              map[core.Hash]uint64
}

type blockIdentity struct {
	height uint64
	hash   core.Hash
	count  int
}

func (f *File) RecentBlockIdentity(height uint64) (core.Hash, int, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	v := f.recent[height%uint64(len(f.recent))]
	return v.hash, v.count, height > 0 && v.height == height
}

type blockPosition struct {
	offset int64
	size   int
}

func OpenFile(dir string) (*File, error) { return openFile(dir, nil) }

func OpenFinalizedFile(dir string, source *finalitylog.Log) (*File, error) {
	if source == nil {
		return nil, errors.New("finalized record locator is required")
	}
	return openFile(dir, source)
}
func openFile(dir string, source *finalitylog.Log) (*File, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(abs, "blocks.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	db := &File{source: source, dir: abs, log: f, byHash: map[core.Hash]uint64{}, txs: map[core.Hash]uint64{}}
	if source != nil {
		if filepath.Clean(source.Path()) != db.finalizedPath() {
			_ = f.Close()
			return nil, errors.New("finality journal is not the sibling of the chain index")
		}
		if err = db.openFinalizedReader(); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	if err = db.recover(); err != nil {
		if db.finalizedReader != nil {
			_ = db.finalizedReader.Close()
		}
		_ = f.Close()
		return nil, err
	}
	if _, err = f.Seek(0, io.SeekEnd); err != nil {
		if db.finalizedReader != nil {
			_ = db.finalizedReader.Close()
		}
		_ = f.Close()
		return nil, err
	}
	return db, nil
}

func (f *File) recover() error {
	info, err := f.log.Stat()
	if err != nil {
		return err
	}
	var valid int64
	reader := bufio.NewReader(f.log)
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var row blockRow
			if err = json.Unmarshal(bytes.TrimSpace(line), &row); err != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				return fmt.Errorf("corrupt block log at byte %d: %w", valid, err)
			}
			var b core.Block
			recovered, found := f.matchRecovery(row)
			if found {
				b.Header = recovered.Header
			} else {
				b, err = f.resolveRow(row)
				if err != nil {
					return fmt.Errorf("block log at byte %d: %w", valid, err)
				}
			}
			if b.Header.Height != uint64(len(f.blocks)+1) {
				return fmt.Errorf("non-sequential recovered block %d", b.Header.Height)
			}
			if errors.Is(readErr, io.EOF) {
				if _, err = f.log.WriteAt([]byte{'\n'}, valid+int64(len(line))); err != nil {
					return err
				}
				line = append(line, '\n')
				if err = f.log.Sync(); err != nil {
					return err
				}
			}
			f.index(b, valid, len(line), false)
			if found {
				if f.recovered == nil {
					f.recovered = make(map[uint64]finalitylog.RecoveredTransfers)
				}
				f.recovered[b.Header.Height] = recovered
				f.recent[b.Header.Height%uint64(len(f.recent))].count = len(recovered.IDs)
				for _, id := range recovered.IDs {
					f.txs[id] = b.Header.Height
				}
			}
			valid += int64(len(line))
		} else if !errors.Is(readErr, io.EOF) {
			valid += int64(len(line))
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if _, ok := f.recovered[f.last.Header.Height]; ok {
		height := f.last.Header.Height
		f.last = core.Block{}
		f.last, err = f.Block(height)
		if err != nil {
			return err
		}
	}
	if valid < info.Size() {
		if err = f.log.Truncate(int64(valid)); err != nil {
			return err
		}
		if err = f.log.Sync(); err != nil {
			return err
		}
	}
	return nil
}

func (f *File) index(b core.Block, offset int64, size int, capture bool) {
	f.blocks = append(f.blocks, blockPosition{offset, size})
	f.last = b
	hash := b.Hash()
	f.byHash[hash] = b.Header.Height
	f.recent[b.Header.Height%uint64(len(f.recent))] = blockIdentity{b.Header.Height, hash, len(b.Transactions)}
	f.lastTransferIDs, f.lastTransferKeys = nil, nil
	if capture && len(b.Transactions) >= 64 && len(b.Transactions) <= 16384 {
		ids := make([]core.Hash, len(b.Transactions))
		keys := make([]string, len(ids))
		for i := range b.Transactions {
			ids[i], keys[i] = b.Transactions[i].IndexIdentity()
			f.txs[ids[i]] = b.Header.Height
		}
		f.lastTransferIDs, f.lastTransferKeys = ids, keys
		return
	}
	for i := range b.Transactions {
		f.txs[b.Transactions[i].ID()] = b.Header.Height
	}
}

func (f *File) FinalizedIndex(height uint64, hash core.Hash) (core.Block, []core.Hash, []string) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if len(f.lastTransferIDs) == 0 || f.last.Header.Height != height || f.last.Hash() != hash {
		return core.Block{}, nil, nil
	}
	return f.last, slices.Clone(f.lastTransferIDs), slices.Clone(f.lastTransferKeys)
}
func (f *File) PutBlock(b core.Block) error {
	return f.putBlock(b, true)
}
func (f *File) PutBlockDerived(b core.Block) error {
	return f.putBlock(b, false)
}
func (f *File) putBlock(b core.Block, durable bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	if b.Header.Height != uint64(len(f.blocks)+1) {
		return errors.New("non-sequential block")
	}
	var raw []byte
	var err error
	if f.source != nil {
		span, e := f.source.LocateBlock(b.Header.Height, b.Hash())
		if e != nil {
			return e
		}
		b = span.Block
		raw, err = json.Marshal(referenceRow{&finalizedReference{Version: 1, Height: b.Header.Height, Offset: span.Offset, Size: span.Size, SHA256: fmt.Sprintf("%x", span.Checksum)}})
	} else {
		raw, err = json.Marshal(b)
	}
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	offset, err := f.log.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if _, err = f.log.Write(raw); err != nil {
		f.writeErr = err
		return err
	}
	if durable {
		if err = f.log.Sync(); err != nil {
			f.writeErr = err
			return err
		}
	}
	f.index(b, offset, len(raw), f.source != nil && !durable)
	return nil
}
func (f *File) Block(height uint64) (core.Block, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if height == 0 || height > uint64(len(f.blocks)) {
		return core.Block{}, ErrNotFound
	}
	if height == f.last.Header.Height {
		return f.last, nil
	}
	position := f.blocks[height-1]
	raw := make([]byte, position.size)
	if _, err := f.log.ReadAt(raw, position.offset); err != nil {
		return core.Block{}, err
	}
	var row blockRow
	if err := json.Unmarshal(raw, &row); err != nil {
		return core.Block{}, err
	}
	b, err := f.resolveRow(row)
	if err != nil {
		return core.Block{}, err
	}
	if b.Header.Height != height {
		return core.Block{}, errors.New("block position mismatch")
	}
	return b, nil
}
func (f *File) Height() uint64 { f.mu.RLock(); defer f.mu.RUnlock(); return uint64(len(f.blocks)) }
func (f *File) BlockByHash(hash core.Hash) (core.Block, error) {
	f.mu.RLock()
	height, ok := f.byHash[hash]
	f.mu.RUnlock()
	if !ok {
		return core.Block{}, ErrNotFound
	}
	return f.Block(height)
}
func (f *File) Transaction(id core.Hash) (core.Transaction, uint64, error) {
	f.mu.RLock()
	height, ok := f.txs[id]
	f.mu.RUnlock()
	if !ok {
		return core.Transaction{}, 0, ErrNotFound
	}
	b, err := f.Block(height)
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
func (f *File) Close() error {
	f.indexMu.Lock()
	f.closed = true
	n := f.privacyIndex
	w := f.checkpoints
	f.indexMu.Unlock()
	var indexErr error
	if n != nil {
		indexErr = n.close()
	}
	if w != nil {
		indexErr = errors.Join(indexErr, w.close())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finalizedReader != nil {
		indexErr = errors.Join(indexErr, f.finalizedReader.Close())
	}
	return errors.Join(indexErr, f.log.Close())
}

func (f *File) WriteSnapshot(height uint64, s state.Snapshot) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	record := struct {
		Height uint64         `json:"height"`
		State  state.Snapshot `json:"state"`
	}{height, s}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	tmp := filepath.Join(f.dir, "state.snapshot.tmp")
	target := filepath.Join(f.dir, "state.snapshot")
	if err = os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	handle, err := os.OpenFile(tmp, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err = handle.Sync(); err != nil {
		_ = handle.Close()
		return err
	}
	if err = handle.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}
func (f *File) ReadSnapshot() (uint64, state.Snapshot, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	raw, err := os.ReadFile(filepath.Join(f.dir, "state.snapshot"))
	if err != nil {
		return 0, state.Snapshot{}, err
	}
	record := struct {
		Height uint64         `json:"height"`
		State  state.Snapshot `json:"state"`
	}{}
	if err = json.Unmarshal(raw, &record); err != nil {
		return 0, state.Snapshot{}, err
	}
	return record.Height, record.State, nil
}
