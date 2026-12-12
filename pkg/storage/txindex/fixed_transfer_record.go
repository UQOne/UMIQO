package txindex

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/mempool/admissionref"
)

const fixedRecordMagic = "UTS2"
const recordPrefixSize = 32 + 8 + 4
const fixedRecordSize = recordPrefixSize + admissionref.BodySize

var receivedBuffer64, receivedBuffer128, keyedBuffer64, keyedBuffer128 sync.Pool

func receivedBufferSize(count int, keyed bool) (int, *sync.Pool) {
	recordSize, small, large := fixedRecordSize, &receivedBuffer64, &receivedBuffer128
	if keyed {
		recordSize, small, large = keyedRecordSize, &keyedBuffer64, &keyedBuffer128
	}
	switch {
	case count == 64:
		return 8 + 64*recordSize, small
	case count == 128:
		return 8 + 128*recordSize, large
	default:
		return 8 + count*recordSize, nil
	}
}

func takeReceivedBuffer(count int, keyed bool) []byte {
	size, pool := receivedBufferSize(count, keyed)
	if pool != nil {
		if raw := pool.Get(); raw != nil {
			return raw.([]byte)[:0]
		}
	}
	return make([]byte, 0, size)
}

func releaseReceivedBuffer(raw []byte) {
	if len(raw) < 8 || (string(raw[:4]) != fixedRecordMagic && string(raw[:4]) != keyedRecordMagic) {
		return
	}
	count := int(binary.BigEndian.Uint32(raw[4:8]))
	size, pool := receivedBufferSize(count, string(raw[:4]) == keyedRecordMagic)
	if pool != nil && len(raw) == size && cap(raw) == size {
		pool.Put(raw[:0])
	}
}

func encodeReceived(records []Record) ([]byte, error) { return encodeReceivedWithKeys(records, nil) }

func encodeReceivedWithKeys(records []Record, keys *walKeyLocations) ([]byte, error) {
	var offsets []int64
	if keys != nil {
		offsets = make([]int64, len(records))
	}
	for i := range records {
		r := &records[i]
		if !admissionref.CanStoreBody(&r.Transaction) || r.Status != Received || r.FirstSeenAt.Location() != time.UTC ||
			r.ProposedHeight != nil || r.ProposedBlock != nil || r.FinalizedHeight != nil || r.FinalizedBlock != nil || r.FailureCode != "" {
			return encodeLegacyReceived(records)
		}
		if offsets != nil {
			offsets[i] = keys.lookup(&r.Transaction)
			if offsets[i] == 0 {
				offsets = nil
			}
		}
	}
	keyed := offsets != nil
	out := takeReceivedBuffer(len(records), keyed)
	if keyed {
		out = append(out, keyedRecordMagic...)
	} else {
		out = append(out, fixedRecordMagic...)
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(records)))
	for i := range records {
		r := &records[i]
		id, err := core.ParseHash(r.TxHash)
		if err != nil || id.String() != r.TxHash {
			return encodeLegacyReceived(records)
		}
		out = append(out, id[:]...)
		out = binary.BigEndian.AppendUint64(out, uint64(r.FirstSeenAt.Unix()))
		out = binary.BigEndian.AppendUint32(out, uint32(r.FirstSeenAt.Nanosecond()))
		if keyed {
			out = admissionref.AppendKeyedBody(out, &r.Transaction, offsets[i])
		} else {
			out = admissionref.AppendBody(out, &r.Transaction)
		}
	}
	return out, nil
}

func decodeFixedReceived(payload []byte, update *journalUpdate) error {
	return decodeReceivedRows(payload, update, 0, nil)
}

func decodeReceivedRows(payload []byte, update *journalUpdate, offset int64, keys *admissionref.KeyReader) error {
	rowSize := fixedRecordSize
	if keys != nil {
		rowSize = keyedRecordSize
	}
	if len(payload) < 8 {
		return errors.New("short fixed admission header")
	}
	count := uint64(binary.BigEndian.Uint32(payload[4:8]))
	payload = payload[8:]
	if count == 0 || uint64(len(payload)) != count*uint64(rowSize) {
		return errors.New("invalid fixed admission batch size")
	}
	records := make([]Record, int(count))
	for i := range records {
		raw := payload[:rowSize]
		var id core.Hash
		copy(id[:], raw[:32])
		seconds := int64(binary.BigEndian.Uint64(raw[32:40]))
		nanos := binary.BigEndian.Uint32(raw[40:44])
		if nanos >= 1_000_000_000 {
			return errors.New("invalid admission timestamp")
		}
		var tx core.Transaction
		var err error
		if keys != nil {
			tx, err = keys.Decode(raw[recordPrefixSize:], offset+8+int64(i*rowSize)+recordPrefixSize)
		} else {
			tx, err = admissionref.DecodeBody(bytes.Clone(raw[recordPrefixSize:]))
		}
		if err != nil {
			return err
		}
		records[i] = Record{TxHash: id.String(), Transaction: tx, FirstSeenAt: time.Unix(seconds, int64(nanos)).UTC(), Status: Received}
		payload = payload[rowSize:]
	}
	*update = journalUpdate{Version: 1, Records: records}
	return nil
}

func (s *Store) TransferOffsets(txs []core.Transaction) []int64 {
	ids := transactionKeys(txs)
	offsets := make([]int64, len(ids))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i, id := range ids {
		offsets[i] = s.records[id].transferOffset
		if offsets[i] == 0 {
			return nil
		}
	}
	return offsets
}
