package p2p

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
)

const transactionSuccessCacheLimit = 128 * 1024

var ErrTransactionBusy = errors.New("transaction admission capacity exhausted")

const transactionRetryLimit = 64
const transactionRetryDelay = 10 * time.Millisecond

type transactionDispatchLimits struct {
	workers, pending, bytes, perPeerPending, perPeerBytes int
}

func defaultTransactionDispatchLimits() transactionDispatchLimits {
	return transactionDispatchLimits{workers: 32, pending: 4096, bytes: 16 << 20, perPeerPending: 1024, perPeerBytes: 8 << 20}
}

type TransactionDispatchMetrics struct {
	Workers         int    `json:"workers"`
	Pending         int    `json:"pending_transactions"`
	QueueDepth      int    `json:"queue_depth"`
	Running         int    `json:"running"`
	PendingBytes    int    `json:"pending_bytes"`
	MaxPending      int    `json:"max_pending_transactions"`
	MaxPendingBytes int    `json:"max_pending_bytes"`
	Enqueued        uint64 `json:"enqueued_total"`
	Duplicates      uint64 `json:"duplicate_total"`
	Dropped         uint64 `json:"dropped_total"`
	PeerLimited     uint64 `json:"peer_limited_total"`
	Failed          uint64 `json:"failure_total"`
	Accepted        uint64 `json:"accepted_total"`
	Canceled        uint64 `json:"canceled_total"`
	RetryQueueDepth int    `json:"retry_queue_depth"`
	Retries         uint64 `json:"retry_total"`
	RetryExhausted  uint64 `json:"retry_exhausted_total"`
}

type transactionAdmission struct {
	id             core.Hash
	tx             core.Transaction
	peerID, source string
	bytes          int
	retries        int
}

type transactionPeerBudget struct{ count, bytes int }

type transactionDispatcher struct {
	owner     *TCP
	ctx       context.Context
	cancel    context.CancelFunc
	limits    transactionDispatchLimits
	mu        sync.Mutex
	wake      *sync.Cond
	closed    bool
	queue     []*transactionAdmission
	retry     []*transactionAdmission
	retryWake chan struct{}
	peers     map[string]transactionPeerBudget
	stats     TransactionDispatchMetrics
	workers   sync.WaitGroup
}

func newTransactionDispatcher(ctx context.Context, owner *TCP, limits transactionDispatchLimits) *transactionDispatcher {
	ctx, cancel := context.WithCancel(ctx)
	d := &transactionDispatcher{owner: owner, ctx: ctx, cancel: cancel, limits: limits, peers: make(map[string]transactionPeerBudget), retryWake: make(chan struct{}, 1), stats: TransactionDispatchMetrics{Workers: limits.workers}}
	d.wake = sync.NewCond(&d.mu)
	for worker := 0; worker < limits.workers; worker++ {
		d.workers.Add(1)
		go d.run()
	}
	d.workers.Add(1)
	go d.runRetries()
	return d
}

func (t *TCP) TransactionDispatchMetrics() TransactionDispatchMetrics {
	t.mu.RLock()
	d := t.transactionDispatcher
	t.mu.RUnlock()
	if d == nil {
		return TransactionDispatchMetrics{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	stats := d.stats
	stats.QueueDepth = len(d.queue)
	stats.RetryQueueDepth = len(d.retry)
	return stats
}

func (t *TCP) reserveTransaction(id core.Hash) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, known := t.seenTx[id]; known {
		return false
	}
	if _, pending := t.pendingTx[id]; pending {
		return false
	}
	if t.pendingTx == nil {
		t.pendingTx = make(map[core.Hash]struct{})
	}
	t.pendingTx[id] = struct{}{}
	return true
}

func (t *TCP) releaseTransaction(id core.Hash) {
	t.mu.Lock()
	delete(t.pendingTx, id)
	t.mu.Unlock()
}

func (t *TCP) markTransactionAccepted(id core.Hash) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, known := t.seenTx[id]; known {
		return false
	}
	if t.seenTx == nil {
		t.seenTx = make(map[core.Hash]struct{})
	}
	if len(t.seenTxOrder) < transactionSuccessCacheLimit {
		t.seenTxOrder = append(t.seenTxOrder, id)
	} else {
		delete(t.seenTx, t.seenTxOrder[t.seenTxCursor])
		t.seenTxOrder[t.seenTxCursor] = id
		t.seenTxCursor = (t.seenTxCursor + 1) % transactionSuccessCacheLimit
	}
	t.seenTx[id] = struct{}{}
	return true
}

func (t *TCP) dispatchTransaction(tx core.Transaction, peerID, source string, frameBytes int) bool {
	t.mu.RLock()
	d := t.transactionDispatcher
	t.mu.RUnlock()
	if d == nil {
		return false
	}
	return d.enqueue(tx, peerID, source, frameBytes)
}

func (d *transactionDispatcher) enqueue(tx core.Transaction, peerID, source string, frameBytes int) bool {
	id := tx.ID()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ctx.Err() != nil || frameBytes <= 0 || frameBytes > maxMessageSize || peerID == "" {
		d.stats.Dropped++
		return false
	}
	charged := frameBytes*2 + 1024
	budget := d.peers[peerID]
	if budget.count >= d.limits.perPeerPending || budget.bytes+charged > d.limits.perPeerBytes {
		d.stats.Dropped++
		d.stats.PeerLimited++
		return false
	}
	if d.stats.Pending >= d.limits.pending || d.stats.PendingBytes+charged > d.limits.bytes {
		d.stats.Dropped++
		return false
	}
	if !d.owner.reserveTransaction(id) {
		d.stats.Duplicates++
		return false
	}
	job := &transactionAdmission{id: id, tx: tx, peerID: peerID, source: source, bytes: charged}
	d.queue = append(d.queue, job)
	d.peers[peerID] = transactionPeerBudget{budget.count + 1, budget.bytes + charged}
	d.stats.Pending++
	d.stats.PendingBytes += charged
	d.stats.MaxPending = max(d.stats.MaxPending, d.stats.Pending)
	d.stats.MaxPendingBytes = max(d.stats.MaxPendingBytes, d.stats.PendingBytes)
	d.stats.Enqueued++
	d.wake.Signal()
	return true
}

func (d *transactionDispatcher) release(job *transactionAdmission) {
	d.owner.releaseTransaction(job.id)
	d.stats.Pending--
	d.stats.PendingBytes -= job.bytes
	budget := d.peers[job.peerID]
	budget.count--
	budget.bytes -= job.bytes
	if budget.count == 0 {
		delete(d.peers, job.peerID)
	} else {
		d.peers[job.peerID] = budget
	}
}

func (d *transactionDispatcher) run() {
	defer d.workers.Done()
	for {
		d.mu.Lock()
		for !d.closed && len(d.queue) == 0 {
			d.wake.Wait()
		}
		if d.closed {
			d.mu.Unlock()
			return
		}
		job := d.queue[0]
		d.queue[0] = nil
		d.queue = d.queue[1:]
		d.stats.Running++
		d.mu.Unlock()
		var err error
		if d.ctx.Err() != nil {
			err = d.ctx.Err()
		} else if d.owner.handlers.OnTransaction != nil {
			err = d.owner.handlers.OnTransaction(d.ctx, job.tx)
		}
		if errors.Is(err, ErrTransactionBusy) {
			d.mu.Lock()
			d.stats.Running--
			if !d.closed && d.ctx.Err() == nil && job.retries < transactionRetryLimit {
				job.retries++
				d.stats.Retries++
				d.retry = append(d.retry, job)
				select {
				case d.retryWake <- struct{}{}:
				default:
				}
			} else {
				d.stats.Failed++
				if job.retries >= transactionRetryLimit {
					d.stats.RetryExhausted++
				}
				d.release(job)
			}
			d.mu.Unlock()
			continue
		}
		if err == nil && d.owner.markTransactionAccepted(job.id) {
			_ = d.owner.broadcast(wireMessage{Type: "tx", Transaction: &job.tx}, job.source)
		}
		d.mu.Lock()
		d.stats.Running--
		if err != nil {
			d.stats.Failed++
		} else {
			d.stats.Accepted++
		}
		d.release(job)
		d.mu.Unlock()
	}
}

func (d *transactionDispatcher) runRetries() {
	defer d.workers.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-d.retryWake:
		}
		timer := time.NewTimer(transactionRetryDelay)
		select {
		case <-d.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		d.mu.Lock()
		if !d.closed && d.ctx.Err() == nil {
			d.queue = append(d.queue, d.retry...)
			d.retry = nil
			d.wake.Broadcast()
		}
		d.mu.Unlock()
	}
}

func (d *transactionDispatcher) close() {
	d.cancel()
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		for _, job := range d.queue {
			d.release(job)
			d.stats.Canceled++
		}
		for _, job := range d.retry {
			d.release(job)
			d.stats.Canceled++
		}
		d.queue = nil
		d.retry = nil
		d.wake.Broadcast()
	}
	d.mu.Unlock()
	d.workers.Wait()
}
