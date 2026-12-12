package p2p

import (
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/compact"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
)

func putBlock(w *binWriter, b core.Block) {
	h := b.Header
	w.u64(h.Height)
	w.u64(h.Epoch)
	w.raw(h.ValidatorSetHash[:])
	w.raw(h.PreviousHash[:])
	w.raw(h.TxRoot[:])
	w.raw(h.StateRoot[:])
	w.u64(h.ExecutionUnits)
	w.u8(h.CapacityVersion)
	w.blob(h.Proposer)
	w.i64(h.Timestamp.UnixNano())
	w.u32(uint32(len(b.Transactions)))
	if h.CapacityVersion == compact.Version {
		var dict compact.Dictionary
		for i := range b.Transactions {
			tx := &b.Transactions[i]
			size, tag, err := dict.Measure(tx)
			if err != nil {
				w.err = err
				return
			}
			before := w.Len()
			w.u8(tag | encodingFlags(tx))
			putTransactionBody(w, *tx, tag)
			if w.err != nil {
				return
			}
			if w.Len()-before != size {
				w.err = compact.ErrEncoding
				return
			}
			dict.Commit(tx, tag)
		}
	} else {
		for _, tx := range b.Transactions {
			putTransaction(w, tx)
		}
	}
	w.blob(b.Signature)
}

func getBlock(r *binReader) core.Block {
	var b core.Block
	h := &b.Header
	h.Height = r.u64()
	h.Epoch = r.u64()
	copy(h.ValidatorSetHash[:], r.take(32))
	copy(h.PreviousHash[:], r.take(32))
	copy(h.TxRoot[:], r.take(32))
	copy(h.StateRoot[:], r.take(32))
	h.ExecutionUnits = r.u64()
	h.CapacityVersion = r.u8()
	h.Proposer = r.blob(maxSmallField)
	h.Timestamp = time.Unix(0, r.i64()).UTC()
	n := r.u32()
	if r.err != nil || n > maxVectorItems || uint64(n)*79 > uint64(len(r.raw)-r.off) {
		r.err = errors.New("too many block transactions")
		return b
	}
	b.Transactions = make([]core.Transaction, 0, n)
	var dict compact.Dictionary
	for i := uint32(0); i < n && r.err == nil; i++ {
		if h.CapacityVersion != compact.Version {
			b.Transactions = append(b.Transactions, decodeTransactionBody(r, true, legacyEncoding))
			continue
		}
		start := r.off
		flags := r.u8()
		tag := flags &^ (emptySender | emptyAccount)
		if tag > compact.PackedUnified {
			r.err = compact.ErrEncoding
			return b
		}
		tx := decodeTransactionBody(r, false, tag)
		if r.err != nil {
			return b
		}
		if tag == compact.KeyReference {
			if r.err = dict.Restore(&tx); r.err != nil {
				return b
			}
		}
		if flags&emptySender != 0 && len(tx.Sender) == 0 {
			tx.Sender = []byte{}
		}
		if flags&emptyAccount != 0 && len(tx.SenderAccountID) == 0 {
			tx.SenderAccountID = []byte{}
		}
		size, want, err := dict.Measure(&tx)
		if err != nil || flags != want|encodingFlags(&tx) || size != r.off-start {
			r.err = compact.ErrEncoding
			return b
		}
		dict.Commit(&tx, tag)
		b.Transactions = append(b.Transactions, tx)
	}
	b.Signature = r.blob(maxSmallField)
	return b
}

func putProposal(w *binWriter, p consensus.Proposal) {
	if len(p.BatchReference) != 0 && (len(p.BatchReference) != 165 || len(p.Block.Transactions) != 0) {
		w.err = errors.New("invalid compact proposal shape")
		return
	}
	w.blob(p.BatchReference)
	putMessage(w, p.Message)
	putBlock(w, p.Block)
	if p.ValidQC == nil {
		w.u8(0)
	} else {
		w.u8(1)
		putCertificate(w, *p.ValidQC)
	}
}

func getProposal(r *binReader) consensus.Proposal {
	ref := r.blob(165)
	p := consensus.Proposal{Message: getMessage(r), Block: getBlock(r)}
	p.BatchReference = ref
	if len(ref) != 0 && (len(ref) != 165 || len(p.Block.Transactions) != 0) {
		r.err = errors.New("invalid compact proposal shape")
	}
	if r.u8() != 0 {
		c := getCertificate(r)
		p.ValidQC = &c
	}
	return p
}
