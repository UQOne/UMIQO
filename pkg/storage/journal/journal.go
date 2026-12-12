package journal

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	journalMagic   = "KJNL"
	snapshotMagic  = "KSNP"
	formatVersion  = uint16(1)
	headerSize     = 20
	checksumSize   = 4
	maxPayloadSize = 64 << 20
	metricWindow   = 4096
)

var checksumTable = crc32.MakeTable(crc32.Castagnoli)

type Record struct {
	Sequence uint64
	Type     uint16
	Payload  []byte
}

type Stats struct {
	Count   uint64  `json:"count"`
	P50MS   float64 `json:"p50_ms"`
	P95MS   float64 `json:"p95_ms"`
	MaxMS   float64 `json:"max_ms"`
	Average float64 `json:"average_ms"`
}

type Metrics struct {
	Sequence          uint64  `json:"sequence"`
	Append            Stats   `json:"append"`
	Fsync             Stats   `json:"fsync"`
	MutexWait         Stats   `json:"mutex_wait"`
	BytesWritten      uint64  `json:"bytes_written"`
	QueueDepth        int64   `json:"queue_depth"`
	MaxQueueDepth     int64   `json:"max_queue_depth"`
	RecoveryMS        float64 `json:"recovery_ms"`
	RecoveredRecords  uint64  `json:"recovered_records"`
	TruncatedTailByte uint64  `json:"truncated_tail_bytes"`
}

type Journal struct {
	mu                 sync.Mutex
	path               string
	sequence           uint64
	failed             error
	writer             *os.File
	writerUsers        int
	appendDurations    []time.Duration
	fsyncDurations     []time.Duration
	mutexWaitDurations []time.Duration
	bytesWritten       uint64
	recoveryDuration   time.Duration
	recoveredRecords   uint64
	truncatedTailByte  uint64
	waiting            atomic.Int64
	maxWaiting         atomic.Int64
}

func Open(path string, snapshotSequence uint64) (*Journal, []Record, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	if err = os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, nil, err
	}
	j := &Journal{path: abs, sequence: snapshotSequence}
	snapshotFloor := snapshotSequence
	started := time.Now()
	segments, err := filepath.Glob(abs + ".*.sealed")
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(segments)
	segments = append(segments, abs)
	records := []Record{}
	for _, segment := range segments {
		read, truncated, readErr := readSegment(segment)
		if readErr != nil {
			return nil, nil, readErr
		}
		j.truncatedTailByte += truncated
		for _, record := range read {
			if record.Sequence <= snapshotFloor {
				continue
			}
			if record.Sequence <= j.sequence {
				return nil, nil, fmt.Errorf("journal sequence is not strictly increasing: got %d after %d", record.Sequence, j.sequence)
			}
			records = append(records, record)
			j.sequence = record.Sequence
		}
	}
	j.recoveryDuration = time.Since(started)
	j.recoveredRecords = uint64(len(records))
	return j, records, nil
}

func (j *Journal) KeepWriterOpen() func() error {
	j.mu.Lock()
	j.writerUsers++
	j.mu.Unlock()
	return sync.OnceValue(func() error {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.writerUsers--
		if j.writerUsers == 0 {
			if err := j.closeWriterLocked(); err != nil && j.failed == nil {
				j.failed = err
			}
		}
		return j.failed
	})
}

func (j *Journal) closeWriterLocked() error {
	if j.writer == nil {
		return nil
	}
	f := j.writer
	j.writer = nil
	return f.Close()
}

func (j *Journal) writeRecordLocked(raw []byte) (time.Duration, error) {
	if j.writer == nil {
		file, err := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return 0, err
		}
		j.writer = file
	}
	n, err := j.writer.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	var duration time.Duration
	if err == nil {
		started := time.Now()
		err = j.writer.Sync()
		duration = time.Since(started)
	}
	if j.writerUsers == 0 || err != nil {
		err = errors.Join(err, j.closeWriterLocked())
	}
	return duration, err
}

func (j *Journal) Append(recordType uint16, payload []byte) (uint64, error) {
	return j.AppendCommit(recordType, payload, nil)
}

func (j *Journal) AppendCommit(recordType uint16, payload []byte, commit func(uint64)) (uint64, error) {
	if len(payload) > maxPayloadSize {
		return 0, errors.New("journal payload exceeds limit")
	}
	queued := j.waiting.Add(1)
	for {
		maximum := j.maxWaiting.Load()
		if queued <= maximum || j.maxWaiting.CompareAndSwap(maximum, queued) {
			break
		}
	}
	started := time.Now()
	lockStarted := time.Now()
	j.mu.Lock()
	lockWait := time.Since(lockStarted)
	defer func() {
		j.mu.Unlock()
		j.waiting.Add(-1)
	}()
	if j.failed != nil {
		return 0, j.failed
	}
	sequence := j.sequence + 1
	raw := encodeRecord(journalMagic, sequence, recordType, payload)
	fsyncDuration, err := j.writeRecordLocked(raw)
	if err != nil {
		j.failed = err
		return 0, err
	}
	j.sequence = sequence
	j.bytesWritten += uint64(len(raw))
	j.appendDurations = appendMetric(j.appendDurations, time.Since(started))
	j.fsyncDurations = appendMetric(j.fsyncDurations, fsyncDuration)
	j.mutexWaitDurations = appendMetric(j.mutexWaitDurations, lockWait)
	if commit != nil {
		commit(sequence)
	}
	return sequence, nil
}

func (j *Journal) Compact(snapshotPath string, payload []byte) error {
	return j.CompactWith(snapshotPath, func(uint64) ([]byte, error) { return payload, nil })
}

func (j *Journal) CompactWith(snapshotPath string, snapshot func(uint64) ([]byte, error)) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failed != nil {
		return j.failed
	}
	payload, err := snapshot(j.sequence)
	if err != nil {
		return err
	}
	if err := WriteSnapshot(snapshotPath, j.sequence, payload); err != nil {
		return err
	}
	j.bytesWritten += uint64(headerSize + len(payload) + checksumSize)
	sequence, _, found, err := ReadSnapshot(snapshotPath)
	if err != nil || !found || sequence != j.sequence {
		if err == nil {
			err = errors.New("journal snapshot verification failed")
		}
		return err
	}
	if err = j.closeWriterLocked(); err != nil {
		j.failed = err
		return err
	}
	sealed := fmt.Sprintf("%s.%020d.sealed", j.path, j.sequence)
	if _, err = os.Stat(j.path); err == nil {
		_ = os.Remove(sealed)
		if err = os.Rename(j.path, sealed); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(j.path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(j.path)); err != nil {
		return err
	}
	if err = os.Remove(sealed); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (j *Journal) Metrics() Metrics {
	j.mu.Lock()
	defer j.mu.Unlock()
	return Metrics{
		Sequence:          j.sequence,
		Append:            durationStats(j.appendDurations),
		Fsync:             durationStats(j.fsyncDurations),
		MutexWait:         durationStats(j.mutexWaitDurations),
		BytesWritten:      j.bytesWritten,
		QueueDepth:        j.waiting.Load(),
		MaxQueueDepth:     j.maxWaiting.Load(),
		RecoveryMS:        millis(j.recoveryDuration),
		RecoveredRecords:  j.recoveredRecords,
		TruncatedTailByte: j.truncatedTailByte,
	}
}

func WriteSnapshot(path string, sequence uint64, payload []byte) error {
	if len(payload) > maxPayloadSize {
		return errors.New("snapshot payload exceeds limit")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return err
	}
	tmp := abs + ".tmp"
	raw := encodeRecord(snapshotMagic, sequence, 0, payload)
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, abs); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(abs))
}

func ReadSnapshot(path string) (sequence uint64, payload []byte, found bool, err error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	if len(raw) < 4 || string(raw[:4]) != snapshotMagic {
		return 0, nil, false, nil
	}
	record, consumed, complete, err := decodeRecord(raw, snapshotMagic)
	if err != nil {
		return 0, nil, false, err
	}
	if !complete || consumed != len(raw) {
		return 0, nil, false, errors.New("incomplete journal snapshot")
	}
	return record.Sequence, record.Payload, true, nil
}

func readSegment(path string) ([]Record, uint64, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	records := []Record{}
	offset := 0
	for offset < len(raw) {
		record, consumed, complete, decodeErr := decodeRecord(raw[offset:], journalMagic)
		if decodeErr != nil {
			return nil, 0, fmt.Errorf("journal %s at byte %d: %w", path, offset, decodeErr)
		}
		if !complete {
			truncated := uint64(len(raw) - offset)
			file, openErr := os.OpenFile(path, os.O_RDWR, 0)
			if openErr != nil {
				return nil, 0, openErr
			}
			if err = file.Truncate(int64(offset)); err == nil {
				err = file.Sync()
			}
			if err = errors.Join(err, file.Close()); err != nil {
				return nil, 0, err
			}
			return records, truncated, nil
		}
		records = append(records, record)
		offset += consumed
	}
	return records, 0, nil
}

func encodeRecord(magic string, sequence uint64, recordType uint16, payload []byte) []byte {
	raw := make([]byte, headerSize+len(payload)+checksumSize)
	copy(raw[:4], magic)
	binary.BigEndian.PutUint16(raw[4:6], formatVersion)
	binary.BigEndian.PutUint64(raw[6:14], sequence)
	binary.BigEndian.PutUint16(raw[14:16], recordType)
	binary.BigEndian.PutUint32(raw[16:20], uint32(len(payload)))
	copy(raw[headerSize:], payload)
	checksum := crc32.Checksum(raw[4:headerSize+len(payload)], checksumTable)
	binary.BigEndian.PutUint32(raw[headerSize+len(payload):], checksum)
	return raw
}

func decodeRecord(raw []byte, magic string) (Record, int, bool, error) {
	if len(raw) < headerSize {
		return Record{}, 0, false, nil
	}
	if string(raw[:4]) != magic {
		return Record{}, 0, false, errors.New("journal magic mismatch")
	}
	if binary.BigEndian.Uint16(raw[4:6]) != formatVersion {
		return Record{}, 0, false, errors.New("unsupported journal version")
	}
	payloadSize := int(binary.BigEndian.Uint32(raw[16:20]))
	if payloadSize < 0 || payloadSize > maxPayloadSize {
		return Record{}, 0, false, errors.New("invalid journal payload length")
	}
	total := headerSize + payloadSize + checksumSize
	if len(raw) < total {
		return Record{}, 0, false, nil
	}
	expected := binary.BigEndian.Uint32(raw[headerSize+payloadSize : total])
	actual := crc32.Checksum(raw[4:headerSize+payloadSize], checksumTable)
	if actual != expected {
		return Record{}, 0, false, errors.New("journal checksum mismatch")
	}
	return Record{Sequence: binary.BigEndian.Uint64(raw[6:14]), Type: binary.BigEndian.Uint16(raw[14:16]), Payload: append([]byte(nil), raw[headerSize:headerSize+payloadSize]...)}, total, true, nil
}

func appendMetric(values []time.Duration, value time.Duration) []time.Duration {
	values = append(values, value)
	if len(values) > metricWindow {
		copy(values, values[len(values)-metricWindow:])
		values = values[:metricWindow]
	}
	return values
}

func durationStats(values []time.Duration) Stats {
	if len(values) == 0 {
		return Stats{}
	}
	ordered := append([]time.Duration(nil), values...)
	sort.Slice(ordered, func(i, k int) bool { return ordered[i] < ordered[k] })
	var total time.Duration
	for _, value := range ordered {
		total += value
	}
	p50 := ordered[(len(ordered)-1)/2]
	p95 := ordered[(len(ordered)*95+99)/100-1]
	return Stats{Count: uint64(len(ordered)), P50MS: millis(p50), P95MS: millis(p95), MaxMS: millis(ordered[len(ordered)-1]), Average: millis(total / time.Duration(len(ordered)))}
}

func millis(value time.Duration) float64 { return float64(value.Microseconds()) / 1000 }

func syncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err = directory.Sync(); errors.Is(err, os.ErrInvalid) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	return err
}
