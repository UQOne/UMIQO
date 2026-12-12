package admissionref

import (
	"errors"
	"fmt"
	"os"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

const maxReferences = 4096

type Lookup func([]core.Transaction) []int64

func Strip(block core.Block, lookup Lookup) (core.Block, []int64) {
	txs := block.Transactions
	if lookup == nil || len(txs) == 0 || len(txs) > maxReferences {
		return block, nil
	}
	offsets := lookup(txs)
	if len(offsets) != len(txs) {
		return block, nil
	}
	for i, tx := range txs {
		if offsets[i] <= 0 || !isHybridTransfer(tx) || len(tx.Signature) != signing.HybridSignatureSize {
			return block, nil
		}
	}
	block.Transactions = append([]core.Transaction(nil), txs...)
	for i := range block.Transactions {
		block.Transactions[i].Signature = nil
	}
	return block, offsets
}

func isHybridTransfer(tx core.Transaction) bool {
	return tx.Kind == core.TxTransfer && tx.FormatVersion == 4 && signing.IsHybrid(tx.Sender)
}

func Restore(block *core.Block, offsets []int64, path string) error {
	txs := block.Transactions
	if len(txs) == 0 || len(txs) > maxReferences || len(txs) != len(offsets) {
		return errors.New("invalid number of admission signature references")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open admission signature source: %w", err)
	}
	defer f.Close()
	for i := range txs {
		tx := &txs[i]
		if !isHybridTransfer(*tx) || len(tx.Signature) != 0 || offsets[i] <= 0 {
			return errors.New("invalid admitted transfer reference")
		}
		tx.Signature = make([]byte, signing.HybridSignatureSize)
		if _, err = f.ReadAt(tx.Signature, offsets[i]); err != nil {
			return fmt.Errorf("read admission signature %d: %w", i, err)
		}
		if err = tx.Verify(); err != nil {
			return fmt.Errorf("verify admitted transfer %d: %w", i, err)
		}
	}
	return nil
}
