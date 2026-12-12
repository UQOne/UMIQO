package finalitylog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/mempool/admissionref"
)

type Entry = consensus.FinalizedBlock

type Log struct {
	bodyOffsets      admissionref.Lookup
	signatureOffsets admissionref.Lookup
	mu               sync.RWMutex
	file             *os.File
	entries          []entryPosition
	last             Entry
	metrics          Metrics
	writeErr         error
	recovered        map[uint64]RecoveredTransfers
	recoveredBytes   int
}

type entryPosition struct {
	offset   int64
	size     int
	hash     core.Hash
	checksum [32]byte
}

type Metrics struct {
	AppendTotal             uint64  `json:"append_total"`
	FsyncTotal              uint64  `json:"fsync_total"`
	BytesWritten            uint64  `json:"bytes_written"`
	LastEncodeMS            float64 `json:"last_encode_ms"`
	LastAppendMS            float64 `json:"last_append_ms"`
	LastFsyncMS             float64 `json:"last_fsync_ms"`
	FsyncsPerFinalizedBlock float64 `json:"fsyncs_per_finalized_block"`
	DurabilityMode          string  `json:"durability_mode"`
	RecoveredRecords        uint64  `json:"recovered_records"`
	TruncatedTailBytes      uint64  `json:"truncated_tail_bytes"`
}

func Open(dir string) (*Log, error) { return OpenForRecovery(dir, nil) }

func OpenForRecovery(dir string, workers *workpool.Pool) (*Log, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(abs, "finalized.jsonl"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{file: file}
	if err = l.recover(workers); err != nil {
		_ = file.Close()
		return nil, err
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{abs, filepath.Dir(abs)} {
			dir, e := os.Open(path)
			if e == nil {
				e = errors.Join(dir.Sync(), dir.Close())
			}
			if e != nil {
				_ = file.Close()
				return nil, e
			}
		}
	}
	if _, err = file.Seek(0, io.SeekEnd); err != nil {
		_ = file.Close()
		return nil, err
	}
	return l, nil
}

func (l *Log) SetAdmissionLookup(lookup admissionref.Lookup) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.signatureOffsets = lookup
}

func (l *Log) SetBodyLookup(lookup admissionref.Lookup) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bodyOffsets = lookup
}

func (l *Log) recover(workers *workpool.Pool) error {
	info, err := l.file.Stat()
	if err != nil {
		return err
	}
	reader := bufio.NewReader(l.file)
	var valid int64
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			entry, err := DecodeRecordWithWorkers(line, l.file.Name(), false, workers)
			if err != nil {
				if errors.Is(readErr, io.EOF) && !json.Valid(line) {
					break
				}
				return err
			}
			if err = l.validateNext(entry); err != nil {
				return err
			}
			if errors.Is(readErr, io.EOF) {
				if _, err = l.file.WriteAt([]byte{'\n'}, valid+int64(len(line))); err != nil {
					return err
				}
				line = append(line, '\n')
			}
			l.entries = append(l.entries, entryPosition{valid, len(line), entry.Block.Hash(), sha256.Sum256(line)})
			if workers != nil {
				l.rememberTransfers(entry)
			}
			l.last = entry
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
	if valid < info.Size() {
		l.metrics.TruncatedTailBytes += uint64(info.Size() - valid)
		if err = l.file.Truncate(int64(valid)); err != nil {
			return err
		}
	}
	if err = l.file.Sync(); err != nil {
		return err
	}
	l.metrics.RecoveredRecords = uint64(len(l.entries))
	return nil
}

func (l *Log) validateNext(entry Entry) error {
	expected := uint64(len(l.entries) + 1)
	if entry.Block.Header.Height != expected || entry.Certificate.Height != expected {
		return fmt.Errorf("expected finalized height %d", expected)
	}
	if entry.Block.Hash() != entry.Certificate.BlockHash {
		return errors.New("certificate/block hash mismatch")
	}
	if entry.Certificate.ConsensusVersion != 2 || entry.Certificate.ChainContext == ([32]byte{}) || entry.Certificate.ValidatorSetHash == ([32]byte{}) {
		return errors.New("incompatible finality log; certificate-store/v2 required")
	}
	return nil
}
func (l *Log) Append(entry Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.writeErr != nil {
		return l.writeErr
	}
	if entry.Block.Header.Height <= uint64(len(l.entries)) {
		existing, err := l.entry(entry.Block.Header.Height)
		if err != nil {
			return err
		}
		if existing.Block.Hash() == entry.Block.Hash() {
			return nil
		}
		return errors.New("FINALIZED block conflict")
	}
	if err := l.validateNext(entry); err != nil {
		return err
	}
	started := time.Now()
	raw, err := l.encode(entry)
	if err != nil {
		return err
	}
	l.metrics.LastEncodeMS = float64(time.Since(started)) / float64(time.Millisecond)
	offset, err := l.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if _, err = l.file.Write(raw); err != nil {
		l.writeErr = err
		return err
	}
	l.metrics.LastAppendMS = float64(time.Since(started))/float64(time.Millisecond) - l.metrics.LastEncodeMS
	fsyncStarted := time.Now()
	if err = l.file.Sync(); err != nil {
		l.writeErr = err
		return err
	}
	l.metrics.LastFsyncMS = float64(time.Since(fsyncStarted)) / float64(time.Millisecond)
	l.metrics.AppendTotal++
	l.metrics.FsyncTotal++
	l.metrics.BytesWritten += uint64(len(raw))
	l.entries = append(l.entries, entryPosition{offset, len(raw), entry.Block.Hash(), sha256.Sum256(raw)})
	l.last = entry
	return nil
}
func (l *Log) Metrics() Metrics {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := l.metrics
	if len(l.entries) > 0 {
		out.FsyncsPerFinalizedBlock = float64(out.FsyncTotal) / float64(len(l.entries))
	}
	out.DurabilityMode = "PRODUCTION_FSYNC"
	return out
}

type RecordSpan struct {
	Offset   int64
	Size     int
	Checksum [32]byte
	Block    core.Block
}

func (l *Log) Path() string { return l.file.Name() }
func (l *Log) LocateBlock(height uint64, hash core.Hash) (RecordSpan, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if height == 0 || height > uint64(len(l.entries)) || l.entries[height-1].hash != hash {
		return RecordSpan{}, errors.New("finalized record does not match derived block")
	}
	p := l.entries[height-1]
	entry, err := l.entry(height)
	if err != nil {
		return RecordSpan{}, err
	}
	return RecordSpan{p.offset, p.size, p.checksum, entry.Block}, nil
}

func (l *Log) HashAt(h uint64) (core.Hash, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if h == 0 || h > uint64(len(l.entries)) {
		return core.Hash{}, false
	}
	return l.entries[h-1].hash, true
}

func (l *Log) Height() uint64 { l.mu.RLock(); defer l.mu.RUnlock(); return uint64(len(l.entries)) }
func (l *Log) Entry(height uint64) (Entry, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.entry(height)
}
func (l *Log) entry(height uint64) (Entry, error) {
	if height == 0 || height > uint64(len(l.entries)) {
		return Entry{}, errors.New("finalized entry not found")
	}
	if l.last.Block.Header.Height == height {
		return l.last, nil
	}
	position := l.entries[height-1]
	raw := make([]byte, position.size)
	if _, err := l.file.ReadAt(raw, position.offset); err != nil {
		return Entry{}, err
	}
	entry, err := DecodeRecord(raw, l.file.Name(), false)
	if err != nil {
		return Entry{}, err
	}
	if entry.Block.Header.Height != height || entry.Certificate.Height != height || entry.Block.Hash() != entry.Certificate.BlockHash {
		return Entry{}, errors.New("finalized position mismatch")
	}
	return entry, nil
}
func (l *Log) Last() (Entry, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if len(l.entries) == 0 {
		return Entry{}, false
	}
	return l.last, true
}
func (l *Log) Close() error { l.mu.Lock(); defer l.mu.Unlock(); return l.file.Close() }
