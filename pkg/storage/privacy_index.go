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
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/state/persistent"
)

const notesIndexMagic = "UMIQNT03"
const notesIndexBatch = uint64(1024)
const notesIndexFrameLimit = 1 << 20

type PrivacyIndexCheckpoint struct {
	Chain     core.Hash
	Height    uint64
	BlockHash core.Hash
	StateRoot core.Hash
	Tree      shielded.Tree
}
type PrivacyIndexAdapter interface{ QueuePrivacyIndex(PrivacyIndexCheckpoint) }
type PrivacyIndexStats struct {
	QueuedHeight  uint64 `json:"queued_height"`
	IndexedHeight uint64 `json:"indexed_height"`
	Notes         uint64 `json:"notes"`
	BytesWritten  uint64 `json:"bytes_written"`
	Coalesced     uint64 `json:"coalesced"`
	Rebuilds      uint64 `json:"rebuilds"`
	Compactions   uint64 `json:"compactions"`
	Failed        bool   `json:"failed"`
}
type indexHead struct {
	chain, block, state core.Hash
	height, count       uint64
	root                shielded.Field
}
type notesIndex struct {
	mu           sync.Mutex
	cond         *sync.Cond
	wake         chan struct{}
	done         chan struct{}
	pending      *PrivacyIndexCheckpoint
	busy, closed bool
	err          error
	stats        PrivacyIndexStats
	path         string
	block        func(uint64) (core.Block, error)
	file         *os.File
	head         indexHead
}

func newNotesIndex(path string, block func(uint64) (core.Block, error)) *notesIndex {
	n := &notesIndex{path: path, block: block, wake: make(chan struct{}, 1), done: make(chan struct{})}
	n.cond = sync.NewCond(&n.mu)
	go n.run()
	return n
}
func (n *notesIndex) queue(c PrivacyIndexCheckpoint) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.err != nil || c.Height < n.stats.QueuedHeight {
		return
	}
	if n.pending != nil {
		n.stats.Coalesced++
	}
	n.pending = &c
	n.stats.QueuedHeight = c.Height
	select {
	case n.wake <- struct{}{}:
	default:
	}
}
func (n *notesIndex) run() {
	defer close(n.done)
	for range n.wake {
		for {
			n.mu.Lock()
			c := n.pending
			n.pending = nil
			if c == nil {
				closed := n.closed
				n.cond.Broadcast()
				n.mu.Unlock()
				if closed {
					if n.file != nil {
						n.recordError(n.file.Close())
					}
					return
				}
				break
			}
			n.busy = true
			n.mu.Unlock()
			written, rebuilt, err := n.persist(*c)
			n.mu.Lock()
			n.busy = false
			if err != nil {
				n.err = err
				n.stats.Failed = true
				n.pending = nil
			} else {
				n.stats.IndexedHeight = n.head.height
				n.stats.Notes = n.head.count
				n.stats.BytesWritten += written
				if rebuilt {
					n.stats.Rebuilds++
				}
			}
			n.cond.Broadcast()
			n.mu.Unlock()
		}
	}
}
func (n *notesIndex) recordError(err error) {
	if err != nil {
		n.mu.Lock()
		n.err = errors.Join(n.err, err)
		n.stats.Failed = true
		n.mu.Unlock()
	}
}
func (n *notesIndex) flush() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	for n.busy || n.pending != nil {
		n.cond.Wait()
	}
	return n.err
}
func (n *notesIndex) close() error {
	n.mu.Lock()
	n.closed = true
	select {
	case n.wake <- struct{}{}:
	default:
	}
	n.mu.Unlock()
	<-n.done
	return n.flush()
}

func writeIndexFrame(w io.Writer, body []byte) (uint64, error) {
	if len(body) == 0 || len(body) > notesIndexFrameLimit {
		return 0, errors.New("invalid notes index frame")
	}
	raw := make([]byte, 4, 4+len(body)+sha256.Size)
	binary.BigEndian.PutUint32(raw, uint32(len(body)))
	raw = append(raw, body...)
	sum := sha256.Sum256(body)
	raw = append(raw, sum[:]...)
	n, err := w.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	return uint64(n), err
}
func checkpointHead(c PrivacyIndexCheckpoint) indexHead {
	return indexHead{chain: c.Chain, block: c.BlockHash, state: c.StateRoot, height: c.Height, count: c.Tree.Count(), root: c.Tree.Root()}
}
func encodeIndexHead(h indexHead) []byte {
	b := make([]byte, 1, 145)
	b[0] = 2
	b = append(b, h.chain[:]...)
	b = binary.BigEndian.AppendUint64(b, h.height)
	b = append(b, h.block[:]...)
	b = append(b, h.state[:]...)
	b = binary.BigEndian.AppendUint64(b, h.count)
	b = append(b, h.root[:]...)
	return b
}
func decodeIndexHead(b []byte) (h indexHead, err error) {
	if len(b) != 145 || b[0] != 2 {
		return h, errors.New("invalid notes checkpoint")
	}
	copy(h.chain[:], b[1:33])
	h.height = binary.BigEndian.Uint64(b[33:41])
	copy(h.block[:], b[41:73])
	copy(h.state[:], b[73:105])
	h.count = binary.BigEndian.Uint64(b[105:113])
	copy(h.root[:], b[113:145])
	return
}
func appendIndex(w io.Writer, c PrivacyIndexCheckpoint, start uint64) (uint64, error) {
	var total uint64
	for start < c.Tree.Count() {
		end := min(start+notesIndexBatch, c.Tree.Count())
		body := binary.BigEndian.AppendUint64([]byte{1}, end)
		err := c.Tree.WalkIndex(start, end, func(level uint8, index uint64, value shielded.Field) error {
			body = append(body, level)
			body = binary.BigEndian.AppendUint64(body, index)
			body = append(body, value[:]...)
			return nil
		})
		if err != nil {
			return total, err
		}
		n, err := writeIndexFrame(w, body)
		total += n
		if err != nil {
			return total, err
		}
		start = end
	}
	n, err := writeIndexFrame(w, encodeIndexHead(checkpointHead(c)))
	return total + n, err
}

func readNotesIndex(path string, c PrivacyIndexCheckpoint, block func(uint64) (core.Block, error)) (indexHead, error) {
	f, err := os.Open(path)
	if err != nil {
		return indexHead{}, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	var magic [8]byte
	if _, err = io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != notesIndexMagic {
		return indexHead{}, errors.New("invalid notes index header")
	}
	var levels [shielded.TreeDepth + 1]persistent.Vector[shielded.Field]
	var head indexHead
	var count uint64
	dirty := false
	for {
		var size [4]byte
		_, err = io.ReadFull(r, size[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return head, err
		}
		length := binary.BigEndian.Uint32(size[:])
		if length == 0 || length > notesIndexFrameLimit {
			return head, errors.New("oversized notes index frame")
		}
		body := make([]byte, length)
		if _, err = io.ReadFull(r, body); err != nil {
			return head, err
		}
		var digest [32]byte
		if _, err = io.ReadFull(r, digest[:]); err != nil {
			return head, err
		}
		if sha256.Sum256(body) != digest {
			return head, errors.New("notes index checksum mismatch")
		}
		switch body[0] {
		case 1:
			if len(body) < 9 || (len(body)-9)%41 != 0 {
				return head, errors.New("invalid tree node frame")
			}
			next := binary.BigEndian.Uint64(body[1:9])
			if next <= count || next > c.Tree.Count() || next-count > notesIndexBatch {
				return head, errors.New("invalid notes index growth")
			}
			for p := 9; p < len(body); p += 41 {
				level := body[p]
				index := binary.BigEndian.Uint64(body[p+1 : p+9])
				var value shielded.Field
				copy(value[:], body[p+9:p+41])
				if int(level) > shielded.TreeDepth {
					return head, errors.New("invalid tree level")
				}
				limit := (next + (uint64(1) << level) - 1) >> level
				if index >= limit || index > uint64(levels[level].Len()) {
					return head, errors.New("invalid tree node position")
				}
				if index == uint64(levels[level].Len()) {
					levels[level].Append(value)
				} else {
					levels[level].Set(int(index), value)
				}
			}
			count = next
			dirty = true
		case 2:
			h, e := decodeIndexHead(body)
			if e != nil {
				return head, e
			}
			if h.count != count || h.height == 0 || h.height <= head.height {
				return head, errors.New("invalid notes checkpoint order")
			}
			head = h
			dirty = false
		default:
			return head, errors.New("unknown notes index record")
		}
	}
	if dirty || head.height == 0 || head.height > c.Height || head.chain != c.Chain {
		return head, errors.New("incomplete or foreign notes checkpoint")
	}
	anchorBlock, err := block(head.height)
	if err != nil {
		return head, err
	}
	if anchorBlock.Hash() != head.block || anchorBlock.Header.StateRoot != head.state {
		return head, errors.New("notes index is not on canonical chain")
	}
	wantCount := c.Tree.Count()
	for h := c.Height; h > head.height; h-- {
		b, e := block(h)
		if e != nil {
			return head, e
		}
		for _, tx := range b.Transactions {
			if tx.Kind == core.TxShielded {
				if wantCount < 2 {
					return head, errors.New("invalid canonical note count")
				}
				wantCount -= 2
			}
		}
	}
	if count != wantCount {
		return head, errors.New("checkpoint note count mismatch")
	}
	root, err := c.Tree.PrefixRoot(count)
	if err != nil || root != head.root {
		return head, errors.New("notes root mismatch")
	}
	for level := 0; level <= shielded.TreeDepth; level++ {
		want := (count + (uint64(1) << level) - 1) >> level
		if uint64(levels[level].Len()) != want {
			return head, errors.New("incomplete notes node index")
		}
	}
	err = c.Tree.WalkIndex(0, count, func(level uint8, index uint64, value shielded.Field) error {
		if levels[level].Get(int(index)) != value {
			return errors.New("notes node disagrees with canonical history")
		}
		return nil
	})
	return head, err
}
func (n *notesIndex) persist(c PrivacyIndexCheckpoint) (uint64, bool, error) {
	if c.Height == 0 {
		return 0, false, nil
	}
	if n.file == nil {
		head, err := readNotesIndex(n.path, c, n.block)
		if err != nil {
			return n.rebuild(c)
		}
		n.head = head
		n.file, err = os.OpenFile(n.path, os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return 0, false, err
		}
	}
	if c.Height < n.head.height || c.Chain != n.head.chain || c.Tree.Count() < n.head.count {
		return n.rebuild(c)
	}
	prefix, err := c.Tree.PrefixRoot(n.head.count)
	if err != nil || prefix != n.head.root {
		return n.rebuild(c)
	}
	if c.Height == n.head.height {
		if checkpointHead(c) != n.head {
			return n.rebuild(c)
		}
		return 0, false, nil
	}
	info, err := n.file.Stat()
	if err != nil {
		return 0, false, err
	}
	if info.Size() > max(int64(8<<20), int64(c.Tree.Count())*4*41) {
		written, _, err := n.rebuild(c)
		if err == nil {
			n.mu.Lock()
			n.stats.Compactions++
			n.mu.Unlock()
		}
		return written, false, err
	}
	written, err := appendIndex(n.file, c, n.head.count)
	if err == nil {
		err = n.file.Sync()
	}
	if err == nil {
		n.head = checkpointHead(c)
	}
	return written, false, err
}
func (n *notesIndex) rebuild(c PrivacyIndexCheckpoint) (written uint64, rebuilt bool, err error) {
	f, err := os.OpenFile(n.path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return 0, false, err
	}
	tmp := f.Name()
	defer func() { _ = f.Close(); _ = os.Remove(tmp) }()
	if _, err = io.Copy(f, bytes.NewBufferString(notesIndexMagic)); err != nil {
		return 0, false, err
	}
	written, err = appendIndex(f, c, 0)
	if err != nil {
		return written, false, err
	}
	written += uint64(len(notesIndexMagic))
	if err = f.Sync(); err != nil {
		return written, false, err
	}
	if err = f.Close(); err != nil {
		return written, false, err
	}
	if n.file != nil {
		if err = n.file.Close(); err != nil {
			return written, false, err
		}
		n.file = nil
	}
	if err = os.Rename(tmp, n.path); err != nil {
		return written, false, err
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(filepath.Dir(n.path))
		if e != nil {
			return written, false, e
		}
		err = d.Sync()
		_ = d.Close()
		if err != nil {
			return written, false, err
		}
	}
	n.file, err = os.OpenFile(n.path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return written, false, err
	}
	n.head = checkpointHead(c)
	return written, true, nil
}

func (f *File) QueuePrivacyIndex(c PrivacyIndexCheckpoint) {
	f.indexMu.Lock()
	defer f.indexMu.Unlock()
	if f.closed || c.Height == 0 {
		return
	}
	c.Tree = c.Tree.Clone()
	if f.privacyIndex == nil {
		f.privacyIndex = newNotesIndex(filepath.Join(f.dir, "notes.index"), f.Block)
	}
	f.privacyIndex.queue(c)
}
func (f *File) FlushPrivacyIndex() error {
	f.indexMu.Lock()
	n := f.privacyIndex
	f.indexMu.Unlock()
	if n == nil {
		return nil
	}
	return n.flush()
}
func (f *File) PrivacyIndexStats() PrivacyIndexStats {
	f.indexMu.Lock()
	n := f.privacyIndex
	f.indexMu.Unlock()
	if n == nil {
		return PrivacyIndexStats{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.stats
}
func (f *File) PrivacyIndexError() error {
	f.indexMu.Lock()
	n := f.privacyIndex
	f.indexMu.Unlock()
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.err == nil {
		return nil
	}
	return fmt.Errorf("derived notes index: %w", n.err)
}
