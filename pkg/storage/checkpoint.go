package storage

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
)

const CheckpointInterval = 256
const checkpointHeaderSize = 8 + 32 + 8 + 32 + 32
const checkpointMagic = "UMIQOCP1"

type StateCheckpoint struct {
	Chain     core.Hash
	Height    uint64
	BlockHash core.Hash
	StateRoot core.Hash
	State     *state.Store
}
type CheckpointAdapter interface{ QueueStateCheckpoint(StateCheckpoint) }
type CheckpointStats struct {
	Height    uint64 `json:"height"`
	Writes    uint64 `json:"writes"`
	Coalesced uint64 `json:"coalesced"`
	Failures  uint64 `json:"failures"`
	LastError string `json:"last_error,omitempty"`
}
type checkpointWriter struct {
	mu             sync.Mutex
	cond           *sync.Cond
	pending        *StateCheckpoint
	active, closed bool
	err            error
	stats          CheckpointStats
	done           chan struct{}
}

func checkpointPath(dir string, slot int) string {
	return filepath.Join(dir, fmt.Sprintf("state.checkpoint.%d", slot))
}
func checkpointHeader(c StateCheckpoint) []byte {
	b := make([]byte, checkpointHeaderSize)
	copy(b, checkpointMagic)
	copy(b[8:], c.Chain[:])
	binary.BigEndian.PutUint64(b[40:], c.Height)
	copy(b[48:], c.BlockHash[:])
	copy(b[80:], c.StateRoot[:])
	return b
}
func readCheckpointHeader(r io.Reader) (StateCheckpoint, error) {
	b := make([]byte, checkpointHeaderSize)
	if _, err := io.ReadFull(r, b); err != nil {
		return StateCheckpoint{}, err
	}
	if string(b[:8]) != checkpointMagic {
		return StateCheckpoint{}, errors.New("invalid checkpoint container version")
	}
	var c StateCheckpoint
	copy(c.Chain[:], b[8:40])
	c.Height = binary.BigEndian.Uint64(b[40:48])
	copy(c.BlockHash[:], b[48:80])
	copy(c.StateRoot[:], b[80:])
	return c, nil
}

func inspectCheckpoint(path string) (StateCheckpoint, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return StateCheckpoint{}, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return StateCheckpoint{}, 0, err
	}
	size := info.Size()
	if size < checkpointHeaderSize+32 {
		return StateCheckpoint{}, 0, io.ErrUnexpectedEOF
	}
	c, err := readCheckpointHeader(f)
	if err != nil {
		return c, 0, err
	}
	digest := sha256.New()
	if _, err = io.Copy(digest, io.NewSectionReader(f, 0, size-32)); err != nil {
		return c, 0, err
	}
	var tail [32]byte
	if _, err = f.ReadAt(tail[:], size-32); err != nil {
		return c, 0, err
	}
	if !bytes.Equal(tail[:], digest.Sum(nil)) {
		return c, 0, errors.New("checkpoint checksum mismatch")
	}
	return c, size - checkpointHeaderSize - 32, nil
}

func writeStateCheckpoint(dir string, slot int, c StateCheckpoint) error {
	target := checkpointPath(dir, slot)
	tmp := target + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	digest := sha256.New()
	out := bufio.NewWriterSize(io.MultiWriter(f, digest), 64*1024)
	if _, err = out.Write(checkpointHeader(c)); err != nil {
		return err
	}
	if err = out.Flush(); err != nil {
		return err
	}
	if err = c.State.WriteCheckpoint(out); err != nil {
		return err
	}
	if err = out.Flush(); err != nil {
		return err
	}
	if _, err = f.Write(digest.Sum(nil)); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, target); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		d, openErr := os.Open(dir)
		if openErr != nil {
			return openErr
		}
		err = d.Sync()
		closeErr := d.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
func (f *File) QueueStateCheckpoint(c StateCheckpoint) {
	f.indexMu.Lock()
	defer f.indexMu.Unlock()
	if f.closed || c.State == nil || c.Height == 0 {
		return
	}
	if f.checkpoints == nil {
		w := &checkpointWriter{done: make(chan struct{})}
		w.cond = sync.NewCond(&w.mu)
		f.checkpoints = w
		go f.runCheckpoints(w)
	}
	w := f.checkpoints
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending != nil {
		w.stats.Coalesced++
	}
	w.pending = &c
	w.cond.Signal()
}
func (f *File) runCheckpoints(w *checkpointWriter) {
	defer close(w.done)
	slot := 0
	var newest uint64
	for i := 0; i < 2; i++ {
		c, _, err := inspectCheckpoint(checkpointPath(f.dir, i))
		if err == nil && c.Height > newest {
			newest = c.Height
			slot = 1 - i
		}
	}
	for {
		w.mu.Lock()
		for w.pending == nil && !w.closed {
			w.cond.Wait()
		}
		if w.pending == nil {
			w.mu.Unlock()
			return
		}
		c := w.pending
		w.pending = nil
		w.active = true
		w.mu.Unlock()
		b, err := f.Block(c.Height)
		if err == nil && (b.Hash() != c.BlockHash || b.Header.StateRoot != c.StateRoot) {
			err = errors.New("checkpoint block mismatch")
		}
		if err == nil {
			err = writeStateCheckpoint(f.dir, slot, *c)
		}
		w.mu.Lock()
		w.active = false
		w.err = err
		if err == nil {
			slot = 1 - slot
			w.stats.Height = c.Height
			w.stats.Writes++
			w.stats.LastError = ""
		} else {
			w.stats.Failures++
			w.stats.LastError = err.Error()
		}
		c = nil
		w.cond.Broadcast()
		w.mu.Unlock()
	}
}
func (f *File) FlushCheckpoints() error {
	f.indexMu.Lock()
	w := f.checkpoints
	f.indexMu.Unlock()
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.active || w.pending != nil {
		w.cond.Wait()
	}
	return w.err
}
func (f *File) CheckpointStats() CheckpointStats {
	f.indexMu.Lock()
	w := f.checkpoints
	f.indexMu.Unlock()
	if w == nil {
		return CheckpointStats{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stats
}
func (w *checkpointWriter) close() error {
	w.mu.Lock()
	w.closed = true
	w.cond.Broadcast()
	w.mu.Unlock()
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (f *File) RestoreState(chain core.Hash) (uint64, *state.Store, error) {
	type candidate struct {
		slot       int
		checkpoint StateCheckpoint
		size       int64
	}
	var candidates []candidate
	for slot := 0; slot < 2; slot++ {
		c, size, err := inspectCheckpoint(checkpointPath(f.dir, slot))
		if err != nil || c.Chain != chain || c.Height == 0 || c.Height > f.Height() {
			continue
		}
		b, err := f.Block(c.Height)
		if err != nil {
			return 0, nil, err
		}
		if b.Hash() != c.BlockHash || b.Header.StateRoot != c.StateRoot {
			continue
		}
		candidates = append(candidates, candidate{slot, c, size})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].checkpoint.Height > candidates[j].checkpoint.Height })
	for _, candidate := range candidates {
		file, err := os.Open(checkpointPath(f.dir, candidate.slot))
		if err != nil {
			continue
		}
		s, err := state.ReadCheckpoint(bufio.NewReaderSize(io.NewSectionReader(file, checkpointHeaderSize, candidate.size), 64*1024), candidate.size)
		_ = file.Close()
		if err == nil && s.Root() == candidate.checkpoint.StateRoot {
			return candidate.checkpoint.Height, s, nil
		}
	}
	if height, snapshot, err := f.ReadSnapshot(); err == nil && height > 0 && height <= f.Height() {
		b, err := f.Block(height)
		if err != nil {
			return 0, nil, err
		}
		if s, err := state.FromSnapshot(snapshot); err == nil && s.Root() == b.Header.StateRoot {
			return height, s, nil
		}
	}
	return 0, nil, os.ErrNotExist
}
