package txindex

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"
)

const (
	admissionJournalMagic        = "UAJL"
	admissionJournalVersion      = uint16(1)
	admissionJournalRecordType   = uint16(1)
	admissionJournalHeaderBytes  = 24
	admissionJournalTrailerBytes = 4
	admissionJournalMaxPayload   = 16 << 20
)

var (
	admissionJournalChecksum  = crc32.MakeTable(crc32.Castagnoli)
	errAdmissionJournalClosed = errors.New("transaction admission journal is closed")
)

type AdmissionJournalStats struct {
	Records                 uint64  `json:"records"`
	Fsyncs                  uint64  `json:"fsyncs"`
	BytesWritten            uint64  `json:"bytes_written"`
	QueueDepth              int     `json:"queue_depth"`
	QueueBytes              int     `json:"queue_bytes"`
	MaxQueueDepth           int     `json:"max_queue_depth"`
	MaxQueueBytes           int     `json:"max_queue_bytes"`
	GroupMaxRecords         int     `json:"group_max_records"`
	RecoveredRecords        uint64  `json:"recovered_records"`
	TruncatedTailBytes      uint64  `json:"truncated_tail_bytes"`
	RecoveryMS              float64 `json:"recovery_ms"`
	FsyncTotalMS            float64 `json:"fsync_total_ms"`
	FsyncMaxMS              float64 `json:"fsync_max_ms"`
	WriteTotalMS            float64 `json:"write_total_ms"`
	AppendTotalMS           float64 `json:"append_total_ms"`
	MutexWaitTotalMS        float64 `json:"mutex_wait_total_ms"`
	BackpressureWaitTotalMS float64 `json:"backpressure_wait_total_ms"`
	ChannelWaitTotalMS      float64 `json:"channel_wait_total_ms"`
	FrameEncodeTotalMS      float64 `json:"frame_encode_total_ms"`
	Failure                 string  `json:"failure,omitempty"`
}

type admissionJournalOptions struct {
	groupRecords     int
	groupBytes       int
	maxPayloadBytes  int
	maxQueuedRecords int
	maxQueuedBytes   int
	write            func(*os.File, []byte) (int, error)
	sync             func(*os.File) error
	recoverySync     func(*os.File) error
}

func defaultAdmissionJournalOptions() admissionJournalOptions {
	return admissionJournalOptions{
		groupRecords: 128, groupBytes: 4 << 20,
		maxPayloadBytes: admissionJournalMaxPayload, maxQueuedRecords: 1024, maxQueuedBytes: 32 << 20,
		write:        func(file *os.File, raw []byte) (int, error) { return file.Write(raw) },
		sync:         func(file *os.File) error { return file.Sync() },
		recoverySync: func(file *os.File) error { return file.Sync() },
	}
}

type admissionJournalRequest struct {
	payload       []byte
	bytes         int
	done          chan error
	queuedAt      time.Time
	payloadOffset int64
}

type admissionJournal struct {
	mu          sync.Mutex
	space       *sync.Cond
	file        *os.File
	queue       chan *admissionJournalRequest
	done        chan struct{}
	options     admissionJournalOptions
	closed      bool
	failed      error
	frameBuffer []byte
	endOffset   int64
	sequence    uint64
	stats       AdmissionJournalStats
}

func openJournal(path string, replay func([]byte) error) (*admissionJournal, error) {
	return openJournalWithOptions(path, replay, defaultAdmissionJournalOptions())
}

func openJournalWithOptions(path string, replay func([]byte) error, options admissionJournalOptions) (*admissionJournal, error) {
	if options.groupRecords < 1 || options.groupBytes < 1 ||
		options.maxPayloadBytes < 1 || options.maxPayloadBytes > admissionJournalMaxPayload ||
		options.maxQueuedRecords < 1 || options.maxQueuedBytes < options.maxPayloadBytes+admissionJournalHeaderBytes+admissionJournalTrailerBytes ||
		options.write == nil || options.sync == nil || options.recoverySync == nil {
		return nil, errors.New("invalid transaction admission journal options")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	started := time.Now()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	created := err == nil
	if errors.Is(err, os.ErrExist) {
		file, err = os.OpenFile(path, os.O_RDWR, 0o600)
	}
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = file.Close()
		}
	}()
	if created {
		if err = file.Sync(); err != nil {
			return nil, err
		}
		if err = syncAdmissionJournalDirectory(filepath.Dir(path)); err != nil {
			return nil, err
		}
	}
	sequence, truncated, err := replayAdmissionJournal(file, replay, options.maxPayloadBytes)
	if err != nil {
		return nil, err
	}
	if err = options.recoverySync(file); err != nil {
		return nil, fmt.Errorf("transaction admission journal recovery sync: %w", err)
	}
	if err = syncAdmissionJournalDirectory(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("transaction admission journal recovery directory sync: %w", err)
	}
	endOffset, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, err
	}
	j := &admissionJournal{
		file: file, queue: make(chan *admissionJournalRequest, options.maxQueuedRecords),
		done: make(chan struct{}), options: options, sequence: sequence, endOffset: endOffset,
		stats: AdmissionJournalStats{RecoveredRecords: sequence, TruncatedTailBytes: truncated, RecoveryMS: durationMS(time.Since(started))},
	}
	j.space = sync.NewCond(&j.mu)
	ok = true
	go j.run()
	return j, nil
}

func (j *admissionJournal) Append(payload []byte) error {
	_, err := j.appendAt(payload, false)
	return err
}

func (j *admissionJournal) appendAt(payload []byte, owned bool) (int64, error) {
	if len(payload) > j.options.maxPayloadBytes {
		return 0, errors.New("transaction admission journal payload exceeds limit")
	}
	bytes := admissionJournalHeaderBytes + len(payload) + admissionJournalTrailerBytes
	started := time.Now()
	defer func() { j.mu.Lock(); j.stats.AppendTotalMS += durationMS(time.Since(started)); j.mu.Unlock() }()
	lockStarted := time.Now()
	j.mu.Lock()
	j.stats.MutexWaitTotalMS += durationMS(time.Since(lockStarted))
	backpressureStarted := time.Now()
	waited := false
	for !j.closed && j.failed == nil &&
		(j.stats.QueueDepth >= j.options.maxQueuedRecords || j.stats.QueueBytes+bytes > j.options.maxQueuedBytes) {
		j.space.Wait()
		waited = true
	}
	if waited {
		j.stats.BackpressureWaitTotalMS += durationMS(time.Since(backpressureStarted))
	}
	if j.failed != nil {
		err := j.failed
		j.mu.Unlock()
		return 0, err
	}
	if j.closed {
		j.mu.Unlock()
		return 0, errAdmissionJournalClosed
	}
	if !owned {
		payload = append([]byte(nil), payload...)
	}
	request := &admissionJournalRequest{payload: payload, bytes: bytes, done: make(chan error, 1), queuedAt: time.Now()}
	j.stats.QueueDepth++
	j.stats.QueueBytes += bytes
	if j.stats.QueueDepth > j.stats.MaxQueueDepth {
		j.stats.MaxQueueDepth = j.stats.QueueDepth
	}
	if j.stats.QueueBytes > j.stats.MaxQueueBytes {
		j.stats.MaxQueueBytes = j.stats.QueueBytes
	}
	j.queue <- request
	j.mu.Unlock()
	if err := <-request.done; err != nil {
		return 0, err
	}
	return request.payloadOffset, nil
}

func (j *admissionJournal) Stats() AdmissionJournalStats {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.stats
}

func (j *admissionJournal) Close() error {
	j.mu.Lock()
	j.stopLocked(nil)
	j.mu.Unlock()
	<-j.done
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.failed
}

func (j *admissionJournal) stopLocked(err error) {
	if err != nil && j.failed == nil {
		j.failed = err
		j.stats.Failure = err.Error()
	}
	if !j.closed {
		j.closed = true
		close(j.queue)
	}
	j.space.Broadcast()
}

func (j *admissionJournal) run() {
	defer func() {
		err := j.file.Close()
		j.mu.Lock()
		j.stopLocked(err)
		j.mu.Unlock()
		close(j.done)
	}()
	var next *admissionJournalRequest
	for {
		first := next
		next = nil
		if first == nil {
			var ok bool
			first, ok = <-j.queue
			if !ok {
				return
			}
		}
		group := []*admissionJournalRequest{first}
		bytes := first.bytes
	collect:
		for len(group) < j.options.groupRecords && bytes < j.options.groupBytes {
			select {
			case request, ok := <-j.queue:
				if !ok {
					break collect
				}
				if bytes+request.bytes > j.options.groupBytes {
					next = request
					break collect
				}
				group = append(group, request)
				bytes += request.bytes
			default:
				break collect
			}
		}
		j.commit(group, bytes)
	}
}

func (j *admissionJournal) commit(group []*admissionJournalRequest, bytes int) {
	j.mu.Lock()
	for _, request := range group {
		if !request.queuedAt.IsZero() {
			j.stats.ChannelWaitTotalMS += durationMS(time.Since(request.queuedAt))
		}
	}
	err := j.failed
	j.mu.Unlock()
	if err != nil {
		j.acknowledge(group, err)
		return
	}
	if uint64(len(group)) > ^uint64(0)-j.sequence {
		err = errors.New("transaction admission journal sequence exhausted")
	} else {
		encodeStarted := time.Now()
		var raw []byte
		if bytes <= j.options.groupBytes {
			if cap(j.frameBuffer) < bytes {
				j.frameBuffer = make([]byte, 0, bytes)
			}
			raw = j.frameBuffer[:0]
		} else {
			raw = make([]byte, 0, bytes)
		}
		for index, request := range group {
			raw = appendAdmissionJournalRecord(raw, j.sequence+uint64(index)+1, request.payload)
		}
		frameEncodeDuration := time.Since(encodeStarted)
		started := time.Now()
		n := 0
		n, err = j.options.write(j.file, raw)
		writeDuration := time.Since(started)
		if err == nil && n != len(raw) {
			err = io.ErrShortWrite
		}
		var fsyncDuration time.Duration
		synced := err == nil
		if synced {
			started = time.Now()
			err = j.options.sync(j.file)
			fsyncDuration = time.Since(started)
		}
		j.mu.Lock()
		j.stats.FrameEncodeTotalMS += durationMS(frameEncodeDuration)
		if n > 0 {
			j.stats.BytesWritten += uint64(n)
		}
		j.stats.WriteTotalMS += durationMS(writeDuration)
		if synced {
			j.stats.Fsyncs++
			j.stats.FsyncTotalMS += durationMS(fsyncDuration)
			if durationMS(fsyncDuration) > j.stats.FsyncMaxMS {
				j.stats.FsyncMaxMS = durationMS(fsyncDuration)
			}
		}
		if err == nil {
			for _, request := range group {
				request.payloadOffset = j.endOffset + admissionJournalHeaderBytes
				j.endOffset += int64(request.bytes)
			}
			j.sequence += uint64(len(group))
			j.stats.Records += uint64(len(group))
			if len(group) > j.stats.GroupMaxRecords {
				j.stats.GroupMaxRecords = len(group)
			}
		}
		j.mu.Unlock()
	}
	if err != nil {
		err = fmt.Errorf("transaction admission journal durable append: %w", err)
		j.mu.Lock()
		j.stopLocked(err)
		j.mu.Unlock()
	}
	j.acknowledge(group, err)
}

func (j *admissionJournal) acknowledge(group []*admissionJournalRequest, err error) {
	j.mu.Lock()
	for _, request := range group {
		j.stats.QueueDepth--
		j.stats.QueueBytes -= request.bytes
	}
	j.space.Broadcast()
	j.mu.Unlock()
	for _, request := range group {
		request.done <- err
	}
}

func appendAdmissionJournalRecord(raw []byte, sequence uint64, payload []byte) []byte {
	start := len(raw)
	size := admissionJournalHeaderBytes + len(payload) + admissionJournalTrailerBytes
	raw = slices.Grow(raw, size)[:start+size]
	header := raw[start : start+admissionJournalHeaderBytes]
	copy(header[:4], admissionJournalMagic)
	binary.BigEndian.PutUint16(header[4:6], admissionJournalVersion)
	binary.BigEndian.PutUint16(header[6:8], admissionJournalRecordType)
	binary.BigEndian.PutUint64(header[8:16], sequence)
	binary.BigEndian.PutUint32(header[16:20], uint32(len(payload)))
	binary.BigEndian.PutUint32(header[20:24], crc32.Checksum(header[:20], admissionJournalChecksum))
	copy(raw[start+admissionJournalHeaderBytes:], payload)
	binary.BigEndian.PutUint32(raw[len(raw)-admissionJournalTrailerBytes:], crc32.Checksum(payload, admissionJournalChecksum))
	return raw
}

func replayAdmissionJournal(file *os.File, replay func([]byte) error, maxPayload int) (uint64, uint64, error) {
	var sequence uint64
	var offset int64
	header := make([]byte, admissionJournalHeaderBytes)
	truncateTail := func() (uint64, uint64, error) {
		info, err := file.Stat()
		if err != nil {
			return 0, 0, err
		}
		truncated := uint64(info.Size() - offset)
		if err = file.Truncate(offset); err != nil {
			return 0, 0, err
		}
		if err = file.Sync(); err != nil {
			return 0, 0, err
		}
		return sequence, truncated, nil
	}
	for {
		n, err := io.ReadFull(file, header)
		if errors.Is(err, io.EOF) && n == 0 {
			return sequence, 0, nil
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return truncateTail()
		}
		if err != nil {
			return 0, 0, err
		}
		if string(header[:4]) != admissionJournalMagic ||
			binary.BigEndian.Uint16(header[4:6]) != admissionJournalVersion ||
			binary.BigEndian.Uint16(header[6:8]) != admissionJournalRecordType ||
			binary.BigEndian.Uint32(header[20:24]) != crc32.Checksum(header[:20], admissionJournalChecksum) {
			return 0, 0, fmt.Errorf("invalid transaction admission journal header at byte %d", offset)
		}
		current := binary.BigEndian.Uint64(header[8:16])
		if sequence == ^uint64(0) || current != sequence+1 {
			return 0, 0, fmt.Errorf("transaction admission journal sequence mismatch at byte %d", offset)
		}
		length := binary.BigEndian.Uint32(header[16:20])
		if uint64(length) > uint64(maxPayload) {
			return 0, 0, fmt.Errorf("transaction admission journal payload exceeds limit at byte %d", offset)
		}
		body := make([]byte, int(length)+admissionJournalTrailerBytes)
		_, err = io.ReadFull(file, body)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return truncateTail()
		}
		if err != nil {
			return 0, 0, err
		}
		payload := body[:int(length)]
		if binary.BigEndian.Uint32(body[int(length):]) != crc32.Checksum(payload, admissionJournalChecksum) {
			return 0, 0, fmt.Errorf("transaction admission journal checksum mismatch at byte %d", offset)
		}
		if replay != nil {
			if err = replay(payload); err != nil {
				return 0, 0, fmt.Errorf("transaction admission journal replay at byte %d: %w", offset, err)
			}
		}
		sequence = current
		offset += int64(admissionJournalHeaderBytes) + int64(len(body))
	}
}

func durationMS(duration time.Duration) float64 { return float64(duration) / float64(time.Millisecond) }

func syncAdmissionJournalDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
