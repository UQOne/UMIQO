package txindex

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/mempool/admissionref"
)

const transferRecordMagic = "UTS1"

func encodeLegacyReceived(records []Record) ([]byte, error) {
	update := journalUpdate{Version: 1, Records: records}
	for _, r := range records {
		tx := r.Transaction
		if tx.Kind != core.TxTransfer || tx.FormatVersion != 4 || !signing.IsHybrid(tx.Sender) || len(tx.Signature) != signing.HybridSignatureSize {
			return json.Marshal(update)
		}
	}
	update.Records = append([]Record(nil), records...)
	for i := range update.Records {
		update.Records[i].Transaction.Signature = nil
	}
	metadata, err := json.Marshal(update)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 8+len(metadata)+len(records)*signing.HybridSignatureSize)
	out = append(out, transferRecordMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(metadata)))
	out = append(out, metadata...)
	for _, r := range records {
		out = append(out, r.Transaction.Signature...)
	}
	return out, nil
}

func indexSignatureOffsets(records []Record, payload []byte, offset int64) {
	if bytes.HasPrefix(payload, []byte(keyedRecordMagic)) {
		first := offset + 8 + recordPrefixSize
		for i := range records {
			records[i].transferOffset = -(first + int64(i)*keyedRecordSize)
		}
		return
	}
	if bytes.HasPrefix(payload, []byte(fixedRecordMagic)) {
		first := offset + 8 + recordPrefixSize
		for i := range records {
			records[i].transferOffset = first + int64(i)*fixedRecordSize
			records[i].signatureOffset = records[i].transferOffset + admissionref.SignaturePosition
		}
		return
	}
	if !bytes.HasPrefix(payload, []byte(transferRecordMagic)) {
		return
	}
	first := offset + 8 + int64(binary.BigEndian.Uint32(payload[4:8]))
	for i := range records {
		records[i].signatureOffset = first + int64(i)*signing.HybridSignatureSize
	}
}

func (s *Store) SignatureOffsets(txs []core.Transaction) []int64 {
	ids := transactionKeys(txs)
	offsets := make([]int64, len(ids))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i, id := range ids {
		offsets[i] = s.records[id].signatureOffset
		if offsets[i] == 0 {
			return nil
		}
	}
	return offsets
}

func decodeJournalUpdate(payload []byte, update *journalUpdate) error {
	if bytes.HasPrefix(payload, []byte(fixedRecordMagic)) {
		return decodeFixedReceived(payload, update)
	}
	if !bytes.HasPrefix(payload, []byte(transferRecordMagic)) {
		return json.Unmarshal(payload, update)
	}
	if len(payload) < 8 {
		return errors.New("truncated binary signature record")
	}
	n := int64(binary.BigEndian.Uint32(payload[4:8]))
	if n > int64(len(payload)-8) {
		return errors.New("invalid signature record metadata length")
	}
	if err := json.Unmarshal(payload[8:8+n], update); err != nil {
		return err
	}
	tail := payload[8+n:]
	if update.Version != 1 || update.Bundle != nil || len(update.Records) == 0 || len(tail)%signing.HybridSignatureSize != 0 || len(tail)/signing.HybridSignatureSize != len(update.Records) {
		return errors.New("invalid signature record count")
	}
	for i := range update.Records {
		r := &update.Records[i]
		tx := &r.Transaction
		if r.Status != Received || tx.Kind != core.TxTransfer || tx.FormatVersion != 4 || !signing.IsHybrid(tx.Sender) || tx.Signature != nil {
			return errors.New("invalid binary admission metadata")
		}
		tx.Signature = bytes.Clone(tail[:signing.HybridSignatureSize])
		tail = tail[signing.HybridSignatureSize:]
	}
	return nil
}
