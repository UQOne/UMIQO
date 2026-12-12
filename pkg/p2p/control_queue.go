package p2p

import (
	"context"
	"errors"
	"io"
	"net"
	"sort"
	"sync/atomic"
	"time"
)

type outboundPriority uint8

const (
	priorityFinality outboundPriority = iota
	priorityQC
	priorityVote
	priorityProposal
	priorityData
	outboundPriorityCount
)

const (
	finalityQueueLimit = 512
	qcQueueLimit       = 512
	voteQueueLimit     = 2048
	proposalQueueLimit = 128
	dataQueueLimit     = 512
	transportMetricCap = 4096
)

var errPeerQueueFull = errors.New("peer outbound queue is full")

type outboundFrame struct {
	raw        []byte
	priority   outboundPriority
	enqueuedAt time.Time
	closeAfter bool
}

func (p *tcpPeer) enqueueRawAndClose(raw []byte) error {
	return p.enqueue(outboundFrame{raw: raw, priority: priorityFinality, closeAfter: true})
}

type DurationStats struct {
	Count   uint64  `json:"count"`
	P50MS   float64 `json:"p50_ms"`
	P95MS   float64 `json:"p95_ms"`
	MaxMS   float64 `json:"max_ms"`
	Average float64 `json:"average_ms"`
}

func priorityFor(msg wireMessage) outboundPriority {
	switch msg.Type {
	case "certificate":
		if msg.Certificate != nil && msg.Certificate.Phase == "PRECOMMIT" {
			return priorityFinality
		}
		return priorityQC
	case "finalized":
		return priorityFinality
	case "collector_vote", "vote", "evidence", "peers", "get_blocks", "node_challenge", "node_proof":
		return priorityVote
	case "proposal":
		return priorityProposal
	case "batch_offer", "batch_request", "batch_availability_ack", "batch_certificate", "bundle_manifest", "bundle_ready_ack", "bundle_certificate", "get_batch", "batch_not_found", "batch_cert_inventory", "batch_cert_need":
		return priorityProposal
	default:
		return priorityData
	}
}

func queueLimit(priority outboundPriority) int {
	switch priority {
	case priorityFinality:
		return finalityQueueLimit
	case priorityQC:
		return qcQueueLimit
	case priorityVote:
		return voteQueueLimit
	case priorityProposal:
		return proposalQueueLimit
	default:
		return dataQueueLimit
	}
}

func (p *tcpPeer) startWriter(ctx context.Context) {
	if tcpConn, ok := p.conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}
	go func() {
		stop := context.AfterFunc(ctx, p.close)
		defer stop()
		defer p.close()
		p.writeLoop(ctx)
	}()
}

func (p *tcpPeer) close() {
	p.closeOnce.Do(func() {
		p.queueMu.Lock()
		p.queueClosed = true
		var controlPending int64
		for priority := outboundPriority(0); priority < outboundPriorityCount; priority++ {
			if priority <= priorityVote {
				controlPending += int64(len(p.queues[priority]))
			}
			p.queues[priority] = nil
		}
		if p.owner != nil {
			atomic.AddInt64(&p.owner.controlQueueDepth, -controlPending)
		}
		p.queueMu.Unlock()
		close(p.done)
		_ = p.conn.Close()
	})
}

func (p *tcpPeer) enqueueRaw(raw []byte, priority outboundPriority) error {
	return p.enqueue(outboundFrame{raw: raw, priority: priority})
}

func (p *tcpPeer) enqueueDataWhenReady(ctx context.Context, raw []byte) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := p.enqueueRaw(raw, priorityData); !errors.Is(err, errPeerQueueFull) {
			return err
		}
		p.queueMu.Lock()
		if p.queueClosed {
			p.queueMu.Unlock()
			return net.ErrClosed
		}
		if len(p.queues[priorityData]) < queueLimit(priorityData) {
			p.queueMu.Unlock()
			continue
		}
		if p.dataSpace == nil {
			p.dataSpace = make(chan struct{})
		}
		space := p.dataSpace
		p.queueMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.done:
			return net.ErrClosed
		case <-space:
		}
	}
}

func (p *tcpPeer) enqueue(frame outboundFrame) error {
	if p.revoked.Load() && !frame.closeAfter {
		return net.ErrClosed
	}
	if p.syncOnly.Load() && (len(frame.raw) < frameHeaderSize || frame.raw[5] != wireTypeCode["get_blocks"] && frame.raw[5] != wireTypeCode["node_proof"] && frame.raw[5] != wireTypeCode["node_challenge"]) {
		return nil
	}
	priority := frame.priority
	waitStarted := time.Now()
	p.queueMu.Lock()
	mutexWait := time.Since(waitStarted)
	if p.queueClosed {
		p.queueMu.Unlock()
		return net.ErrClosed
	}
	if len(p.queues[priority]) >= queueLimit(priority) {
		p.queueMu.Unlock()
		return errPeerQueueFull
	}
	frame.enqueuedAt = time.Now()
	p.queues[priority] = append(p.queues[priority], frame)
	if p.owner != nil && priority <= priorityVote {
		p.owner.controlEnqueued()
	}
	p.queueMu.Unlock()
	if p.owner != nil {
		p.owner.recordWriterMutexWait(mutexWait)
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
	return nil
}

func (p *tcpPeer) dequeue() (outboundFrame, bool) {
	waitStarted := time.Now()
	p.queueMu.Lock()
	mutexWait := time.Since(waitStarted)
	if p.queueClosed {
		p.queueMu.Unlock()
		return outboundFrame{}, false
	}
	for priority := outboundPriority(0); priority < outboundPriorityCount; priority++ {
		queue := p.queues[priority]
		if len(queue) == 0 {
			continue
		}
		frame := queue[0]
		queue[0] = outboundFrame{}
		if len(queue) == 1 {
			p.queues[priority] = queue[:0]
		} else {
			p.queues[priority] = queue[1:]
		}
		if priority == priorityData && p.dataSpace != nil {
			close(p.dataSpace)
			p.dataSpace = nil
		}
		p.queueMu.Unlock()
		if p.owner != nil {
			p.owner.recordWriterMutexWait(mutexWait)
		}
		if p.owner != nil && priority <= priorityVote {
			p.owner.controlDequeued(time.Since(frame.enqueuedAt))
		}
		return frame, true
	}
	p.queueMu.Unlock()
	return outboundFrame{}, false
}

func (p *tcpPeer) writeLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		default:
		}
		frame, ok := p.dequeue()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-p.done:
				return
			case <-p.wake:
				continue
			}
		}
		started := time.Now()
		_ = p.conn.SetWriteDeadline(started.Add(5 * time.Second))
		written, err := writeFull(p.conn, frame.raw)
		finished := time.Now()
		if p.owner != nil {
			atomic.AddUint64(&p.owner.bytesSent, uint64(written))
			p.owner.recordFrameWrite(frame.raw, written)
			if frame.priority <= priorityVote {
				p.owner.recordControlSocketWrite(finished.Sub(started))
			}
		}
		if err != nil {
			p.close()
			return
		}
		if frame.closeAfter {
			p.close()
			return
		}
	}
}

func writeFull(writer io.Writer, raw []byte) (int, error) {
	written := 0
	for written < len(raw) {
		n, err := writer.Write(raw[written:])
		if n < 0 || n > len(raw)-written {
			return written, io.ErrShortWrite
		}
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func appendTransportMetric(values []time.Duration, value time.Duration) []time.Duration {
	values = append(values, value)
	if len(values) > transportMetricCap {
		copy(values, values[len(values)-transportMetricCap:])
		values = values[:transportMetricCap]
	}
	return values
}

func transportDurationStats(values []time.Duration) DurationStats {
	if len(values) == 0 {
		return DurationStats{}
	}
	ordered := append([]time.Duration(nil), values...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	var total time.Duration
	for _, value := range ordered {
		total += value
	}
	percentile := func(p float64) float64 {
		index := int(float64(len(ordered)-1)*p + .999999)
		return float64(ordered[index]) / float64(time.Millisecond)
	}
	return DurationStats{
		Count: uint64(len(ordered)), P50MS: percentile(.50), P95MS: percentile(.95),
		MaxMS:   float64(ordered[len(ordered)-1]) / float64(time.Millisecond),
		Average: float64(total) / float64(len(ordered)) / float64(time.Millisecond),
	}
}

func (t *TCP) controlEnqueued() {
	depth := atomic.AddInt64(&t.controlQueueDepth, 1)
	for {
		maximum := atomic.LoadInt64(&t.controlMaxQueueDepth)
		if depth <= maximum || atomic.CompareAndSwapInt64(&t.controlMaxQueueDepth, maximum, depth) {
			return
		}
	}
}

func (t *TCP) controlDequeued(wait time.Duration) {
	atomic.AddInt64(&t.controlQueueDepth, -1)
	t.controlMetricsMu.Lock()
	t.controlQueueWait = appendTransportMetric(t.controlQueueWait, wait)
	t.controlMetricsMu.Unlock()
}

func (t *TCP) recordWriterMutexWait(wait time.Duration) {
	t.controlMetricsMu.Lock()
	t.writerMutexWait = appendTransportMetric(t.writerMutexWait, wait)
	t.controlMetricsMu.Unlock()
}

func (t *TCP) recordControlSocketWrite(duration time.Duration) {
	t.controlMetricsMu.Lock()
	t.controlSocketWrite = appendTransportMetric(t.controlSocketWrite, duration)
	t.controlMetricsMu.Unlock()
}

func (t *TCP) recordFCEnqueueAll(duration time.Duration) {
	t.controlMetricsMu.Lock()
	t.fcEnqueueAll = appendTransportMetric(t.fcEnqueueAll, duration)
	t.controlMetricsMu.Unlock()
}

func (t *TCP) controlMetricSnapshot() (DurationStats, DurationStats, DurationStats, DurationStats) {
	t.controlMetricsMu.Lock()
	queue := append([]time.Duration(nil), t.controlQueueWait...)
	socket := append([]time.Duration(nil), t.controlSocketWrite...)
	mutex := append([]time.Duration(nil), t.writerMutexWait...)
	enqueue := append([]time.Duration(nil), t.fcEnqueueAll...)
	t.controlMetricsMu.Unlock()
	return transportDurationStats(queue), transportDurationStats(socket),
		transportDurationStats(mutex), transportDurationStats(enqueue)
}
