package core

import (
	"crypto/sha256"

	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func TransactionsRootFor(proposer []byte, txs []Transaction) Hash {
	if !signing.UsesSHA3(proposer) {
		return TransactionsRoot(txs)
	}
	h := signing.DigestFor(proposer)
	for _, tx := range txs {
		id := tx.ID()
		h.Write(id[:])
	}
	var root Hash
	copy(root[:], h.Sum(nil))
	return root
}

func TransactionsRoot(txs []Transaction) Hash {
	if root, ok := parallelTransferRoot(txs); ok {
		return root
	}
	return sequentialTransactionsRoot(txs)
}

func sequentialTransactionsRoot(txs []Transaction) Hash {
	h := sha256.New()
	for _, tx := range txs {
		id := tx.ID()
		_, _ = h.Write(id[:])
	}
	var root Hash
	copy(root[:], h.Sum(nil))
	return root
}
