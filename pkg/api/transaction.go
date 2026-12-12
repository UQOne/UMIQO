package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/storage"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

func finalizedPayment(tx core.Transaction) *shielded.PublicPayment {
	if tx.Kind != core.TxShielded || tx.Shielded == nil {
		return nil
	}
	op, err := shielded.OperationFromTransaction(tx)
	if err != nil {
		return nil
	}
	payment, ok := op.PublicPayment()
	if !ok {
		return nil
	}
	return &payment
}

func matchesPayment(p *shielded.PublicPayment, r uvm.Receipt) bool {
	return p != nil && r.Success && !r.Duplicate && r.Contract == core.NativeAssetUMIQ && r.Method == "public_payment" && r.Amount == p.Amount
}

type transactionRecordResponse struct {
	PublicPayment *shielded.PublicPayment `json:"public_payment,omitempty"`
	txindex.Record
	Receipt *uvm.Receipt `json:"receipt,omitempty"`
}

func (s *Server) submitBatch(w http.ResponseWriter, r *http.Request) {
	var txs messageSubmissions
	if err := txs.decode(json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errTransactionCount) {
			code = http.StatusRequestEntityTooLarge
		}
		fail(w, code, err)
		return
	}
	if err := s.node.AcceptTransactionsBatch(txs); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	respond(w, http.StatusAccepted, map[string]any{"accepted": len(txs)})
}

func (s *Server) transaction(w http.ResponseWriter, r *http.Request) {
	id, err := core.ParseHash(r.PathValue("hash"))
	if err != nil {
		fail(w, 400, err)
		return
	}
	if s.node.Transactions != nil {
		record, ok, lookupErr := s.node.Transactions.Lookup(id)
		if lookupErr != nil {
			fail(w, http.StatusInternalServerError, lookupErr)
			return
		}
		if ok {
			response := transactionRecordResponse{Record: record}
			if receipt, found := s.node.TransactionReceipt(id); found {
				response.Receipt = &receipt
				if record.Status == txindex.Finalized {
					if p := finalizedPayment(record.Transaction); matchesPayment(p, receipt) {
						response.PublicPayment = p
					}
				}
			}
			respond(w, 200, response)
			return
		}
	}
	if tx, ok := s.node.Pool.Transaction(id); ok {
		respond(w, 200, map[string]any{"transaction": tx, "status": "MEMPOOL"})
		return
	}
	indexed, ok := s.node.Store.(storage.IndexedAdapter)
	if !ok {
		fail(w, 501, errors.New("transaction index unavailable"))
		return
	}
	tx, height, err := indexed.Transaction(id)
	if err != nil {
		fail(w, 404, err)
		return
	}
	response := map[string]any{"transaction": tx, "status": "FINALIZED", "block_height": height}
	if receipt, found := s.node.TransactionReceipt(id); found {
		response["receipt"] = receipt
		if p := finalizedPayment(tx); matchesPayment(p, receipt) {
			response["public_payment"] = p
		}
	}
	respond(w, 200, response)
}

func (s *Server) transactionStatus(w http.ResponseWriter, r *http.Request) {
	id, err := core.ParseHash(r.PathValue("hash"))
	if err != nil {
		fail(w, 400, err)
		return
	}
	if s.node.Transactions != nil {
		if record, ok := s.node.Transactions.Lifecycle(id); ok {
			response := map[string]any{"tx_hash": record.TxHash, "status": record.Status, "first_seen_at": record.FirstSeenAt}
			if record.ProposedHeight != nil {
				response["proposed_height"] = *record.ProposedHeight
			}
			if record.ProposedBlock != nil {
				response["proposed_block"] = *record.ProposedBlock
			}
			if record.FinalizedHeight != nil {
				response["finalized_height"] = *record.FinalizedHeight
			}
			if record.FinalizedBlock != nil {
				response["finalized_block"] = *record.FinalizedBlock
			}
			if record.Status == txindex.Rejected || record.Status == txindex.Failed || record.Status == txindex.Expired {
				response["failure_code"] = record.FailureCode
			}
			respond(w, 200, response)
			return
		}
	}
	if _, ok := s.node.Pool.Transaction(id); ok {
		respond(w, 200, map[string]any{"tx_hash": id.String(), "status": "MEMPOOL"})
		return
	}
	if indexed, ok := s.node.Store.(storage.IndexedAdapter); ok {
		if _, height, findErr := indexed.Transaction(id); findErr == nil {
			respond(w, 200, map[string]any{"tx_hash": id.String(), "status": "FINALIZED", "block_height": height})
			return
		}
	}
	fail(w, 404, errors.New("transaction not found"))
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	var tx core.Transaction
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&submission{&tx}); err != nil {
		fail(w, 400, err)
		return
	}
	if s.transferWindow > 0 && tx.Kind == core.TxTransfer && tx.FormatVersion == 4 && !s.node.ProductionPaused() {
		if err := s.waitForTransferRoom(r.Context()); err != nil {
			if r.Context().Err() == nil {
				w.Header().Set("Retry-After", "1")
				fail(w, http.StatusTooManyRequests, err)
			}
			return
		}
	}
	if err := s.node.Submit(r.Context(), tx); err != nil {
		if errors.Is(err, block.ErrPrivacyBusy) || errors.Is(err, p2p.ErrTransactionBusy) {
			w.Header().Set("Retry-After", "1")
			fail(w, http.StatusTooManyRequests, err)
			return
		}
		fail(w, 422, err)
		return
	}
	respond(w, 202, map[string]string{"tx_id": tx.ID().String()})
}
