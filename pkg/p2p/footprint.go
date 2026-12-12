package p2p

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
)

func EncodeBinaryTransaction(tx core.Transaction) ([]byte, error) {
	w := &binWriter{}
	putTransaction(w, tx)
	if w.err != nil {
		return nil, w.err
	}
	return append([]byte(nil), w.Bytes()...), nil
}

func DecodeBinaryTransaction(raw []byte) (core.Transaction, error) {
	r := &binReader{raw: raw}
	tx := getTransaction(r)
	if err := r.finish(); err != nil {
		return core.Transaction{}, err
	}
	return tx, nil
}

func BinaryTransactionSize(tx core.Transaction) (int, error) {
	raw, err := EncodeBinaryTransaction(tx)
	return len(raw), err
}

func TransactionWireSize(tx core.Transaction) (int, error) {
	raw, err := marshalWire(wireMessage{Type: "tx", Transaction: &tx})
	return len(raw), err
}

func TransactionVectorSize(txs []core.Transaction) (int, error) {
	if uint64(len(txs)) > uint64(maxVectorItems) {
		return 0, errors.New("too many transactions")
	}
	w := &binWriter{}
	w.u32(uint32(len(txs)))
	for _, tx := range txs {
		putTransaction(w, tx)
	}
	if w.err != nil {
		return 0, w.err
	}
	return w.Len(), nil
}

func EncodeBinaryBlock(b core.Block) ([]byte, error) {
	w := &binWriter{}
	w.Grow(blockFrameHint(b))
	putBlock(w, b)
	if w.err != nil {
		return nil, w.err
	}
	return w.Bytes(), nil
}

func DecodeBinaryBlock(raw []byte) (core.Block, error) {
	r := &binReader{raw: raw}
	b := getBlock(r)
	if err := r.finish(); err != nil {
		return core.Block{}, err
	}
	return b, nil
}
