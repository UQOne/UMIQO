package api

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/sync/semaphore"
)

const batchByteBudget = 16 * p2p.MaxPublicBatchBytes
const minBatchCharge = (batchByteBudget + 63) / 64

func reserveTransferBytes(ctx context.Context, budget *semaphore.Weighted, charge int64) error {
	if budget.TryAcquire(charge) {
		return nil
	}
	timed, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := budget.Acquire(timed, charge); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errTransferQueueBusy
	}
	return nil
}

func (s *Server) submitTransferBatch(w http.ResponseWriter, r *http.Request) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	references := media == p2p.KeyReferenceMedia
	if err != nil || (media != "application/octet-stream" && !references) {
		fail(w, http.StatusUnsupportedMediaType, errors.New("expected application/octet-stream"))
		return
	}
	if r.ContentLength > p2p.MaxPublicBatchBytes {
		fail(w, http.StatusRequestEntityTooLarge, errors.New("transfer batch too large"))
		return
	}
	select {
	case s.batchRequests <- struct{}{}:
		defer func() { <-s.batchRequests }()
	default:
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusTooManyRequests, errTransferQueueBusy)
		return
	}
	limit := int64(p2p.MaxPublicBatchBytes)
	if r.ContentLength > 0 {
		limit = r.ContentLength
	}
	charge := max(int64(minBatchCharge), limit)
	if references {
		rows := min(int64(p2p.MaxPublicBatchTransfers), limit/(p2p.KeyReferenceFrameSize+4))
		charge = max(charge, min(int64(p2p.MaxPublicBatchBytes), limit+rows*mldsa65.PublicKeySize))
	}
	held := s.batchBytes
	if err := reserveTransferBytes(r.Context(), held, charge); err != nil {
		if r.Context().Err() == nil {
			w.Header().Set("Retry-After", "1")
			fail(w, http.StatusTooManyRequests, err)
		}
		return
	}
	defer func() { held.Release(charge) }()
	body := http.MaxBytesReader(w, r.Body, limit)
	var txs []core.Transaction
	if references {
		txs, err = p2p.ReadKeyReferencedTransferBatch(body, s.node.Transactions.CopyTransferPublicKey)
	} else {
		txs, err = p2p.ReadTransferBatch(body)
	}
	if err != nil {
		_, drainErr := io.Copy(io.Discard, body)
		var tooLarge *http.MaxBytesError
		if errors.As(errors.Join(err, drainErr), &tooLarge) {
			fail(w, http.StatusRequestEntityTooLarge, tooLarge)
		} else if errors.Is(err, p2p.ErrTransferKeyUnavailable) {
			fail(w, http.StatusConflict, err)
		} else {
			fail(w, http.StatusBadRequest, err)
		}
		return
	}
	wait := func() error {
		if err := reserveTransferBytes(r.Context(), s.batchCommitBytes, charge); err != nil {
			return err
		}
		held.Release(charge)
		held = s.batchCommitBytes
		if s.transferWindow > 0 && !s.node.ProductionPaused() {
			return s.waitForTransferRoomAt(r.Context(), max(1, s.transferWindow-len(txs)+1))
		}
		return r.Context().Err()
	}
	ids, err := s.node.SubmitTransferBatchWhenReady(r.Context(), txs, wait)
	if err != nil {
		switch {
		case r.Context().Err() != nil:
			return
		case errors.Is(err, p2p.ErrTransactionBusy), errors.Is(err, errTransferQueueBusy):
			w.Header().Set("Retry-After", "1")
			fail(w, http.StatusTooManyRequests, err)
		case errors.Is(err, node.ErrBatchUnavailable):
			fail(w, http.StatusServiceUnavailable, err)
		default:
			fail(w, http.StatusUnprocessableEntity, err)
		}
		return
	}
	hashes := make([]string, len(ids))
	for i, id := range ids {
		hashes[i] = id.String()
	}
	respond(w, http.StatusAccepted, map[string]any{"tx_ids": hashes})
}
