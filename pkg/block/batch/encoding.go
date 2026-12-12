package batch

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

func encodeBody(txs []core.Transaction) ([]byte, uint64, error) {
	return encodeBodyWithPool(txs, nil)
}

func encodeBodyWithPool(txs []core.Transaction, pool *workpool.Pool) ([]byte, uint64, error) {
	if len(txs) > MaxBatchTransactions {
		return nil, 0, errors.New("batch transaction count exceeds limit")
	}
	frames := make([][]byte, len(txs))
	if err := pool.Run(len(txs), func(i int) error {
		raw, err := p2p.EncodeBinaryTransaction(txs[i])
		frames[i] = raw
		return err
	}); err != nil {
		return nil, 0, err
	}
	w := newWriter()
	var eu uint64
	for i, tx := range txs {
		w.blob(frames[i])
		eu += tx.MaxExecutionUnits
	}
	raw, err := w.done()
	return raw, eu, err
}

type writer struct {
	bytes.Buffer
	err error
}

func newWriter() *writer { return &writer{} }
func (w *writer) raw(v []byte) {
	if w.err == nil {
		_, w.err = w.Write(v)
	}
}

func (w *writer) u8(v uint8)            { w.raw([]byte{v}) }
func (w *writer) u32(v uint32)          { var b [4]byte; binary.BigEndian.PutUint32(b[:], v); w.raw(b[:]) }
func (w *writer) u64(v uint64)          { var b [8]byte; binary.BigEndian.PutUint64(b[:], v); w.raw(b[:]) }
func (w *writer) hash(v core.Hash)      { w.raw(v[:]) }
func (w *writer) blob(v []byte)         { w.u32(uint32(len(v))); w.raw(v) }
func (w *writer) done() ([]byte, error) { return append([]byte(nil), w.Bytes()...), w.err }

type reader struct {
	raw []byte
	off int
	err error
}

func newReader(raw []byte) *reader { return &reader{raw: raw} }
func (r *reader) take(n int) []byte {
	if r.err != nil || n < 0 || n > len(r.raw)-r.off {
		r.err = errors.New("truncated batch encoding")
		return nil
	}
	v := r.raw[r.off : r.off+n]
	r.off += n
	return v
}

func (r *reader) u8() uint8 {
	v := r.take(1)
	if len(v) == 0 {
		return 0
	}
	return v[0]
}

func (r *reader) u32() uint32 {
	v := r.take(4)
	if len(v) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

func (r *reader) u64() uint64 {
	v := r.take(8)
	if len(v) < 8 {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}

func (r *reader) hash() core.Hash { var h core.Hash; copy(h[:], r.take(32)); return h }
func (r *reader) blob(max int) []byte {
	n := r.u32()
	if n > uint32(max) {
		r.err = errors.New("batch field exceeds limit")
		return nil
	}
	return append([]byte(nil), r.take(int(n))...)
}

func (r *reader) done() error {
	if r.err != nil {
		return r.err
	}
	if r.off != len(r.raw) {
		return errors.New("trailing batch bytes")
	}
	return nil
}
