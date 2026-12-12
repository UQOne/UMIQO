package p2p

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/UQOne/UMIQO/pkg/compact"
	"github.com/UQOne/UMIQO/pkg/core"
)

func putTransaction(w *binWriter, tx core.Transaction) {
	putTransactionBody(w, tx, compact.Full)
}

func putTransactionBody(w *binWriter, tx core.Transaction, tag byte) {
	w.u8(tx.FormatVersion)
	w.raw(tx.ChainContext[:])
	w.u8(byte(tx.Kind))
	w.blob(tx.Sender)
	w.blob(tx.SenderAccountID)
	w.u64(tx.Nonce)
	w.u64(tx.Fee)
	w.u64(tx.ValidUntilHeight)
	w.u64(tx.MaxExecutionUnits)
	switch tx.Kind {
	case core.TxProtocol:
		if tx.Protocol == nil {
			w.err = errors.New("missing protocol operation")
			return
		}
		raw, err := json.Marshal(tx.Protocol)
		if err != nil || len(raw) > 2<<20 {
			w.err = errors.New("protocol operation too large")
			return
		}
		w.blob(raw)
	case core.TxShielded:
		if err := tx.Verify(); err != nil {
			w.err = err
			return
		}
		w.blob(tx.Shielded.Operation)
		if tag == compact.PackedUnified && w.err == nil {
			n := len(tx.Shielded.Proof) - compact.ProofSavings
			w.u32(uint32(n))
			w.Grow(n)
			buf := w.AvailableBuffer()[:n]
			w.err = compact.PackProof(buf, tx.Shielded.Proof)
			w.raw(buf)
		} else {
			w.blob(tx.Shielded.Proof)
		}
	case core.TxPublic:
		if tx.Public == nil {
			w.err = errors.New("missing public call")
			return
		}
		w.text(tx.Public.Contract)
		w.text(tx.Public.Method)
		w.u32(uint32(len(tx.Public.Args)))
		for _, v := range tx.Public.Args {
			w.i64(v)
		}
	case core.TxPrivate:
		if tx.Private == nil {
			w.err = errors.New("missing private envelope")
			return
		}
		w.blob(tx.Private.Ciphertext)
		w.raw(tx.Private.Commitment[:])
		w.u32(uint32(len(tx.Private.Nullifiers)))
		for _, v := range tx.Private.Nullifiers {
			w.raw(v[:])
		}
		w.blob(tx.Private.Proof)
	case core.TxTransfer:
		if tx.Transfer == nil {
			w.err = errors.New("missing transfer")
			return
		}
		w.blob(tx.Transfer.Recipient)
		w.u64(tx.Transfer.Amount)
	default:
		w.err = errors.New("invalid transaction kind")
		return
	}
	if tag == compact.KeyReference {
		w.u32(compact.ShortSignature)
		w.raw(tx.Signature[:compact.KeyStart])
		w.raw(tx.Signature[compact.KeyEnd:])
	} else {
		w.blob(tx.Signature)
	}
	if tx.ExecutionID == nil {
		w.u8(0)
	} else {
		w.u8(1)
		w.raw(tx.ExecutionID[:])
	}
}

const (
	legacyEncoding byte = 0xff
	emptySender    byte = 1 << 7
	emptyAccount   byte = 1 << 6
)

func encodingFlags(tx *core.Transaction) byte {
	var flags byte
	if tx.Sender != nil && len(tx.Sender) == 0 {
		flags |= emptySender
	}
	if tx.SenderAccountID != nil && len(tx.SenderAccountID) == 0 {
		flags |= emptyAccount
	}
	return flags
}

func getTransaction(r *binReader) core.Transaction {
	return decodeTransactionBody(r, false, legacyEncoding)
}

func decodeTransactionBody(r *binReader, blockHistory bool, tag byte) core.Transaction {
	tx := core.Transaction{FormatVersion: r.u8()}
	copy(tx.ChainContext[:], r.take(32))
	tx.Kind, tx.Sender, tx.SenderAccountID, tx.Nonce, tx.Fee = core.TxKind(r.u8()), r.blob(maxSmallField), r.blob(maxSmallField), r.u64(), r.u64()
	tx.ValidUntilHeight, tx.MaxExecutionUnits = r.u64(), r.u64()
	switch tx.Kind {
	case core.TxProtocol:
		raw := r.blob(2 << 20)
		tx.Protocol = new(core.ProtocolTransaction)
		if err := core.DecodeStrictJSON(raw, tx.Protocol); err != nil {
			r.err = err
		} else if tag != legacyEncoding {
			canonical, err := json.Marshal(tx.Protocol)
			if err != nil || !bytes.Equal(raw, canonical) {
				r.err = compact.ErrEncoding
			}
		}
	case core.TxShielded:
		tx.Shielded = &core.ShieldedPayload{Operation: r.blob(core.MaxShieldedOperationBytes)}
		if tag == compact.PackedUnified {
			raw := r.take(int(r.u32()))
			if r.err == nil {
				tx.Shielded.Proof, r.err = compact.UnpackProof(raw)
			}
		} else {
			tx.Shielded.Proof = r.blob(core.MaxShieldedProofBytes)
		}
	case core.TxPublic:
		limit := maxSmallField
		if tag != legacyEncoding {
			limit = maxMessageSize
		}
		p := &core.PublicCall{Contract: r.text(limit), Method: r.text(limit)}
		n := r.u32()
		if r.err != nil || n > maxVectorItems || uint64(n)*8 > uint64(len(r.raw)-r.off) {
			r.err = errors.New("too many call arguments")
			return tx
		}
		p.Args = make([]int64, 0, n)
		for i := uint32(0); i < n; i++ {
			p.Args = append(p.Args, r.i64())
		}
		tx.Public = p
	case core.TxPrivate:
		p := &core.PrivateEnvelope{Ciphertext: r.blob(maxMessageSize)}
		copy(p.Commitment[:], r.take(32))
		n := r.u32()
		if !blockHistory && n != 0 {
			r.err = core.ErrLegacyNullifiers
			return tx
		}
		if r.err != nil || n > maxVectorItems || uint64(n)*32 > uint64(len(r.raw)-r.off) {
			r.err = errors.New("too many nullifiers")
			return tx
		}
		p.Nullifiers = make([]core.Hash, 0, n)
		for i := uint32(0); i < n; i++ {
			var h core.Hash
			copy(h[:], r.take(32))
			p.Nullifiers = append(p.Nullifiers, h)
		}
		p.Proof = r.blob(maxMessageSize)
		tx.Private = p
	case core.TxTransfer:
		tx.Transfer = &core.NativeTransfer{Recipient: r.blob(maxSmallField), Amount: r.u64()}
	default:
		r.err = errors.New("invalid transaction kind")
	}
	if tag == compact.KeyReference {
		if r.u32() != compact.ShortSignature {
			r.err = compact.ErrEncoding
			return tx
		}
		tx.Signature = r.take(compact.ShortSignature)
	} else {
		tx.Signature = r.blob(maxSmallField)
	}
	marker := r.u8()
	if tag != legacyEncoding && marker > 1 {
		r.err = compact.ErrEncoding
		return tx
	}
	if marker != 0 {
		var h core.Hash
		copy(h[:], r.take(32))
		tx.ExecutionID = &h
	}
	return tx
}
