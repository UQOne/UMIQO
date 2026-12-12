package p2p

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
)

const (
	MaxPublicBatchTransfers = 128
	maxTransferFrameBytes   = 8 << 10
	MaxPublicBatchBytes     = 4 + MaxPublicBatchTransfers*(4+maxTransferFrameBytes)
)

func isTransferFrame(frame []byte) bool {
	return len(frame) >= 34 && len(frame) <= maxTransferFrameBytes && frame[0] == 4 && core.TxKind(frame[33]) == core.TxTransfer
}

func EncodeTransferBatch(frames [][]byte) ([]byte, error) {
	if len(frames) == 0 || len(frames) > MaxPublicBatchTransfers {
		return nil, errors.New("invalid public transfer count")
	}
	size := 4
	for i, frame := range frames {
		if !isTransferFrame(frame) {
			return nil, fmt.Errorf("invalid tx/v4 transfer frame at %d", i)
		}
		size += 4 + len(frame)
	}
	out := make([]byte, 0, size)
	out = binary.BigEndian.AppendUint32(out, uint32(len(frames)))
	for _, frame := range frames {
		out = binary.BigEndian.AppendUint32(out, uint32(len(frame)))
		out = append(out, frame...)
	}
	return out, nil
}

func DecodeTransferBatch(raw []byte) ([]core.Transaction, error) {
	if len(raw) < 4 || len(raw) > MaxPublicBatchBytes {
		return nil, errors.New("invalid public transfer batch length")
	}
	return ReadTransferBatch(bytes.NewReader(raw))
}

var batchReaders = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, 32<<10) }}

func ReadTransferBatch(input io.Reader) ([]core.Transaction, error) {
	return readTransferBatch(input, nil)
}

func readTransferBatch(input io.Reader, keys KeyResolver) ([]core.Transaction, error) {
	r := batchReaders.Get().(*bufio.Reader)
	r.Reset(input)
	defer func() { r.Reset(nil); batchReaders.Put(r) }()
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	count := binary.BigEndian.Uint32(header[:])
	if count == 0 || count > MaxPublicBatchTransfers {
		return nil, errors.New("invalid public transfer count")
	}
	txs := make([]core.Transaction, count)
	for i := range txs {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint32(header[:])
		if size < 34 || size > maxTransferFrameBytes {
			return nil, fmt.Errorf("invalid tx/v4 transfer length at %d", i)
		}
		var frame []byte
		if keys == nil {
			frame = make([]byte, int(size))
			if _, err := io.ReadFull(r, frame); err != nil {
				return nil, err
			}
		} else {
			if size != KeyReferenceFrameSize {
				return nil, fmt.Errorf("invalid key-referenced frame length at %d", i)
			}
			frame = make([]byte, int(size)+wirePublicKeySize)
			if _, err := io.ReadFull(r, frame[:wireKeyOffset]); err != nil {
				return nil, err
			}
			if _, err := io.ReadFull(r, frame[wireKeyOffset+wirePublicKeySize:]); err != nil {
				return nil, err
			}
		}
		if !isTransferFrame(frame) {
			return nil, fmt.Errorf("invalid tx/v4 transfer frame at %d", i)
		}
		decoder := binReader{raw: frame, ownedFrame: true}
		tx := getTransaction(&decoder)
		if err := decoder.finish(); err != nil {
			return nil, fmt.Errorf("transfer %d: %w", i, err)
		}
		if tx.ExecutionID != nil && frame[len(frame)-33] != 1 {
			return nil, errors.New("noncanonical execution ID marker")
		}
		if keys != nil {
			if !referenceShape(&tx) {
				return nil, errors.New("invalid key-referenced transfer shape")
			}
			if !keys([32]byte(tx.Sender[33:]), (*[wirePublicKeySize]byte)(tx.Signature[64:])) {
				return nil, ErrTransferKeyUnavailable
			}
		}
		txs[i] = tx
	}
	if _, err := r.ReadByte(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("trailing transfer batch bytes")
	}
	return txs, nil
}
