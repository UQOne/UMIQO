package block

import (
	"errors"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
)

type blockReceipts struct {
	amounts []uint64
	full    []uvm.Receipt
}

func newBlockReceipts(txs []core.Transaction) *blockReceipts {
	for i := range txs {
		if txs[i].Kind != core.TxTransfer || txs[i].MaxExecutionUnits != NativeTransferExecutionUnits {
			return &blockReceipts{full: make([]uvm.Receipt, 0, len(txs))}
		}
	}
	return &blockReceipts{amounts: make([]uint64, 0, len(txs))}
}

func transferReceipt(amount, limit uint64) uvm.Receipt {
	return uvm.Receipt{Contract: core.NativeAssetUMIQ, Method: "transfer", Success: true,
		Amount: strconv.FormatUint(amount, 10), Fee: "0", ExecutionUnits: limit, ResourceLimit: limit}
}

func (r *blockReceipts) addTransfer(amount, limit uint64) {
	if r.amounts != nil {
		r.amounts = append(r.amounts, amount)
		return
	}
	r.full = append(r.full, transferReceipt(amount, limit))
}

func (r *blockReceipts) at(i int) (uvm.Receipt, bool) {
	if r == nil || i < 0 {
		return uvm.Receipt{}, false
	}
	if i < len(r.amounts) {
		return transferReceipt(r.amounts[i], NativeTransferExecutionUnits), true
	}
	if i < len(r.full) {
		return r.full[i], true
	}
	return uvm.Receipt{}, false
}

func (r *blockReceipts) all() []uvm.Receipt {
	if r == nil {
		return nil
	}
	if len(r.amounts) == 0 {
		return append([]uvm.Receipt(nil), r.full...)
	}
	out := make([]uvm.Receipt, len(r.amounts))
	for i, amount := range r.amounts {
		out[i] = transferReceipt(amount, NativeTransferExecutionUnits)
	}
	return out
}

func (r *blockReceipts) executionUnits() (uint64, error) {
	if r.amounts != nil {
		count := uint64(len(r.amounts))
		if count > ^uint64(0)/NativeTransferExecutionUnits {
			return 0, errors.New("receipt execution units overflow")
		}
		return count * NativeTransferExecutionUnits, nil
	}
	var total uint64
	for _, receipt := range r.full {
		if receipt.ExecutionUnits > ^uint64(0)-total {
			return 0, errors.New("receipt execution units overflow")
		}
		total += receipt.ExecutionUnits
	}
	return total, nil
}
