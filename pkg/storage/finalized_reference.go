package storage

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/storage/finalitylog"
)

func (f *File) finalizedPath() string {
	return filepath.Join(f.dir, "..", "consensus", "finalized.jsonl")
}

type finalizedReference struct {
	Version int    `json:"version"`
	Height  uint64 `json:"height"`
	Offset  int64  `json:"offset"`
	Size    int    `json:"size"`
	SHA256  string `json:"sha256"`
}

type referenceRow struct {
	Ref *finalizedReference `json:"finalized_ref"`
}
type blockRow struct {
	core.Block
	referenceRow
}

func (f *File) openFinalizedReader() error {
	var err error
	f.finalizedReader, err = os.Open(f.finalizedPath())
	return err
}

func (f *File) resolveRow(row blockRow) (core.Block, error) {
	if row.Ref == nil {
		return row.Block, nil
	}
	ref := row.Ref
	if ref.Version != 1 || ref.Height == 0 || ref.Size <= 0 || ref.Offset < 0 || len(ref.SHA256) != 64 || row.Header.Height != 0 {
		return core.Block{}, errors.New("invalid finalized block reference")
	}
	if f.finalizedReader == nil {
		if err := f.openFinalizedReader(); err != nil {
			return core.Block{}, err
		}
	}
	reader := io.NewSectionReader(f.finalizedReader, ref.Offset, int64(ref.Size))
	raw, err := bufio.NewReader(reader).ReadBytes('\n')
	if err != nil || len(raw) != ref.Size {
		return core.Block{}, errors.New("incomplete finalized record reference")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != ref.SHA256 {
		return core.Block{}, errors.New("finalized record checksum mismatch")
	}
	entry, err := finalitylog.DecodeRecord(raw, f.finalizedPath(), false)
	if err != nil {
		return core.Block{}, err
	}
	if entry.Block.Header.Height != ref.Height || entry.Certificate.Height != ref.Height || entry.Certificate.BlockHash != entry.Block.Hash() {
		return core.Block{}, errors.New("finalized record identity mismatch")
	}
	return entry.Block, nil
}

func (f *File) matchRecovery(row blockRow) (finalitylog.RecoveredTransfers, bool) {
	ref := row.Ref
	if f.source == nil || ref == nil || ref.Version != 1 || ref.Height == 0 || ref.Size <= 0 || ref.Offset < 0 || len(ref.SHA256) != 64 || row.Header.Height != 0 {
		return finalitylog.RecoveredTransfers{}, false
	}
	var checksum [32]byte
	if _, err := hex.Decode(checksum[:], []byte(ref.SHA256)); err != nil || hex.EncodeToString(checksum[:]) != ref.SHA256 {
		return finalitylog.RecoveredTransfers{}, false
	}
	return f.source.RecoveredAt(ref.Height, ref.Offset, ref.Size, checksum)
}

func (f *File) RecoveredTransfers(h uint64, source *finalitylog.Log) (finalitylog.RecoveredTransfers, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if source != nil && source != f.source {
		return finalitylog.RecoveredTransfers{}, false
	}
	r, ok := f.recovered[h]
	return r, ok
}
func (f *File) ReleaseRecovery() {
	f.mu.Lock()
	f.recovered = nil
	f.mu.Unlock()
}
