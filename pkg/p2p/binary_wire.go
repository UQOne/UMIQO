package p2p

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

var frameMagic = [4]byte{'K', 'N', 'T', 'R'}

const (
	frameVersion    byte = 1
	frameHeaderSize      = 12
	maxVectorItems       = 1 << 20
	maxSmallField        = 64 << 10
)

var wireTypeCode = map[string]byte{
	"hello": 1, "peers": 2, "tx": 3, "block": 4, "get_blocks": 5,
	"blocks": 6, "proposal": 7, "vote": 8, "collector_vote": 9,
	"certificate": 10, "evidence": 11, "finalized": 12, "finalized_blocks": 13, "auth": 14,
	"batch_offer": 15, "batch_request": 16, "batch_chunk": 17, "batch_transfer_complete": 18,
	"batch_availability_ack": 19, "batch_certificate": 20, "bundle_manifest": 21,
	"bundle_ready_ack": 22, "bundle_certificate": 23, "get_batch": 24, "batch_not_found": 25,
	"batch_cert_inventory": 26, "batch_cert_need": 27,
	"node_challenge": 28, "node_proof": 29,
}

var wireCodeType = func() map[byte]string {
	out := make(map[byte]string, len(wireTypeCode))
	for name, code := range wireTypeCode {
		out[code] = name
	}
	return out
}()

type binWriter struct {
	bytes.Buffer
	err error
}

func (w *binWriter) u8(v byte) {
	if w.err == nil {
		w.err = w.WriteByte(v)
	}
}

func (w *binWriter) u32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	if w.err == nil {
		_, w.err = w.Write(b[:])
	}
}

func (w *binWriter) u64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	if w.err == nil {
		_, w.err = w.Write(b[:])
	}
}

func (w *binWriter) i64(v int64) { w.u64(uint64(v)) }
func (w *binWriter) raw(v []byte) {
	if w.err == nil {
		_, w.err = w.Write(v)
	}
}

func (w *binWriter) blob(v []byte) {
	if len(v) > maxMessageSize {
		w.err = errors.New("binary field too large")
		return
	}
	w.u32(uint32(len(v)))
	w.raw(v)
}

func (w *binWriter) text(v string) { w.blob([]byte(v)) }

type binReader struct {
	ownedFrame bool
	raw        []byte
	off        int
	err        error
}

type wireMetricSamples struct {
	encoded, decoded           uint64
	encodedBytes, decodedBytes uint64
	encode, decode, socketRead []time.Duration
}

func (t *TCP) encodeWire(msg wireMessage) ([]byte, error) {
	started := time.Now()
	raw, err := marshalWire(msg)
	duration := time.Since(started)
	if err == nil {
		t.wireMetricsMu.Lock()
		if t.wireMetrics == nil {
			t.wireMetrics = map[string]*wireMetricSamples{}
		}
		metric := t.wireMetrics[msg.Type]
		if metric == nil {
			metric = &wireMetricSamples{}
			t.wireMetrics[msg.Type] = metric
		}
		metric.encoded++
		metric.encodedBytes += uint64(len(raw))
		metric.encode = appendTransportMetric(metric.encode, duration)
		t.wireMetricsMu.Unlock()
	}
	return raw, err
}

func (t *TCP) decodeWire(reader *bufio.Reader) (wireMessage, int, error) {
	msg, size, socketRead, decodeDuration, err := readMessageFiltered(reader, t)
	if err == nil {
		t.wireMetricsMu.Lock()
		if t.wireMetrics == nil {
			t.wireMetrics = map[string]*wireMetricSamples{}
		}
		metric := t.wireMetrics[msg.Type]
		if metric == nil {
			metric = &wireMetricSamples{}
			t.wireMetrics[msg.Type] = metric
		}
		metric.decoded++
		metric.decodedBytes += uint64(size)
		metric.decode = appendTransportMetric(metric.decode, decodeDuration)
		metric.socketRead = appendTransportMetric(metric.socketRead, socketRead)
		t.wireMetricsMu.Unlock()
	}
	return msg, size, err
}

func (t *TCP) wireMetricSnapshot() map[string]WireTypeMetrics {
	t.wireMetricsMu.Lock()
	defer t.wireMetricsMu.Unlock()
	out := make(map[string]WireTypeMetrics, len(t.wireMetrics))
	for kind, metric := range t.wireMetrics {
		out[kind] = WireTypeMetrics{Encoded: metric.encoded, Decoded: metric.decoded,
			EncodedBytes: metric.encodedBytes, DecodedBytes: metric.decodedBytes,
			EncodeDuration: transportDurationStats(metric.encode), DecodeDuration: transportDurationStats(metric.decode), SocketReadWait: transportDurationStats(metric.socketRead)}
	}
	return out
}

func (r *binReader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.raw)-r.off {
		r.err = io.ErrUnexpectedEOF
		return nil
	}
	v := r.raw[r.off : r.off+n]
	r.off += n
	return v
}

func (r *binReader) u8() byte {
	v := r.take(1)
	if len(v) == 0 {
		return 0
	}
	return v[0]
}

func (r *binReader) u32() uint32 {
	v := r.take(4)
	if len(v) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

func (r *binReader) u64() uint64 {
	v := r.take(8)
	if len(v) < 8 {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}

func (r *binReader) i64() int64 { return int64(r.u64()) }
func (r *binReader) blob(limit int) []byte {
	n := r.u32()
	if r.err != nil {
		return nil
	}
	if n > uint32(limit) {
		r.err = errors.New("binary field exceeds limit")
		return nil
	}
	field := r.take(int(n))
	if len(field) == 0 {
		return nil
	}
	if r.ownedFrame {
		return field[:len(field):len(field)]
	}
	return append([]byte(nil), field...)
}

func (r *binReader) text(limit int) string { return string(r.blob(limit)) }
func (r *binReader) finish() error {
	if r.err != nil {
		return r.err
	}
	if r.off != len(r.raw) {
		return errors.New("trailing binary payload")
	}
	return nil
}

func putStrings(w *binWriter, v []string) {
	w.u32(uint32(len(v)))
	for _, s := range v {
		w.text(s)
	}
}

func getCount(r *binReader) uint32 {
	n := r.u32()
	if n > maxVectorItems {
		r.err = errors.New("binary vector too large")
		return 0
	}
	return n
}

func getStrings(r *binReader) []string {
	n := getCount(r)
	if n > 256 {
		r.err = errors.New("too many peer endpoints")
		return nil
	}
	v := make([]string, 0, n)
	for i := uint32(0); i < n; i++ {
		v = append(v, r.text(256))
	}
	return v
}
