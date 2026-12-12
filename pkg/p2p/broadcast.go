package p2p

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
)

func (t *TCP) broadcast(msg wireMessage, exclude string) error {
	return t.broadcastContext(context.Background(), msg, exclude)
}

func (t *TCP) broadcastContext(ctx context.Context, msg wireMessage, exclude string) error {
	return t.broadcastToPeers(ctx, msg, exclude, false)
}

func (t *TCP) broadcastToPeers(ctx context.Context, msg wireMessage, exclude string, waitForData bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.networkDisabled.Load() {
		return nil
	}
	t.mu.RLock()
	peers := make([]*tcpPeer, 0, len(t.peers))
	for addr, p := range t.peers {
		if addr != exclude {
			peers = append(peers, p)
		}
	}
	t.mu.RUnlock()
	if len(peers) == 0 {
		return nil
	}
	raw, err := t.encodeWire(msg)
	if err != nil {
		return err
	}
	if msg.Type == "proposal" {
		digest := sha256.Sum256(raw[frameHeaderSize:])
		t.mu.Lock()
		t.proposalFrames[int(digest[0])%len(t.proposalFrames)] = digest
		t.mu.Unlock()
	}
	if msg.Type == "finalized" {
		if exclude == "" && msg.Finalized != nil {
			t.recent.remember(msg.Finalized.Block.Header.Height, raw)
		}
		id := finalizedPayloadID(raw[frameHeaderSize:])
		t.mu.Lock()
		t.seenConsensus[id] = struct{}{}
		t.mu.Unlock()
	}
	var firstErr error
	priority := priorityFor(msg)
	var full []*tcpPeer
	for _, p := range peers {
		if err := ctx.Err(); err != nil {
			return err
		}
		enqueueErr := p.enqueueRaw(raw, priority)
		if waitForData && errors.Is(enqueueErr, errPeerQueueFull) {
			full = append(full, p)
			continue
		}
		if enqueueErr != nil && firstErr == nil {
			firstErr = enqueueErr
		}
	}
	if len(full) > 0 {
		wait, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		for _, p := range full {
			if err := p.enqueueDataWhenReady(wait, raw); err != nil && firstErr == nil {
				if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
					err = errors.Join(ErrTransactionBusy, errPeerQueueFull)
				}
				firstErr = err
			}
		}
	}
	return firstErr
}

func (t *TCP) BroadcastTransaction(ctx context.Context, tx core.Transaction) error {
	id, err := tx.VerifyAndID()
	if err != nil {
		return err
	}
	t.markTransactionAccepted(id)
	return t.broadcastToPeers(ctx, wireMessage{Type: "tx", Transaction: &tx}, "", tx.Kind == core.TxTransfer && tx.FormatVersion == 4)
}

func (t *TCP) BroadcastBlock(ctx context.Context, b core.Block) error {
	if err := b.Verify(); err != nil {
		return err
	}
	id := b.Hash()
	t.mu.Lock()
	t.seenBlocks[id] = struct{}{}
	t.mu.Unlock()
	return t.broadcast(wireMessage{Type: "block", Block: &b}, "")
}

func (t *TCP) BroadcastProposal(ctx context.Context, p consensus.Proposal) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := verifyProposalTransport(p); err != nil {
		return err
	}
	id := proposalTransportID(p)
	t.mu.Lock()
	t.seenConsensus[id] = struct{}{}
	t.mu.Unlock()
	return t.broadcastContext(ctx, wireMessage{Type: "proposal", Proposal: &p}, "")
}

func (t *TCP) BroadcastVote(ctx context.Context, v consensus.Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := v.Verify(); err != nil {
		return err
	}
	id := v.ID()
	t.mu.Lock()
	t.seenConsensus[id] = struct{}{}
	t.mu.Unlock()
	return t.broadcastContext(ctx, wireMessage{Type: "vote", Vote: &v}, "")
}

func (t *TCP) SendVoteToCollectors(ctx context.Context, v consensus.Message, collectorIDs [][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.networkDisabled.Load() {
		return nil
	}
	if err := v.Verify(); err != nil {
		return err
	}
	targets := make(map[string]bool, len(collectorIDs))
	for _, id := range collectorIDs {
		targets[hex.EncodeToString(id)] = true
	}
	t.mu.RLock()
	peers := make([]*tcpPeer, 0, len(targets))
	for _, peer := range t.peers {
		if targets[peer.id] {
			peers = append(peers, peer)
		}
	}
	t.mu.RUnlock()
	missingRoute := len(peers) < len(targets)
	if missingRoute {
		atomic.AddUint64(&t.collectorMissing, 1)
	}
	var firstErr error
	for _, peer := range peers {
		if err := ctx.Err(); err != nil {
			return err
		}
		depth := atomic.AddInt64(&t.collectorQueueDepth, 1)
		for {
			maximum := atomic.LoadInt64(&t.collectorMaxQueueDepth)
			if depth <= maximum || atomic.CompareAndSwapInt64(&t.collectorMaxQueueDepth, maximum, depth) {
				break
			}
		}
		err := peer.send(wireMessage{Type: "collector_vote", Vote: &v, CollectorID: peer.id, VoteSentAtNS: time.Now().UTC().UnixNano()})
		atomic.AddInt64(&t.collectorQueueDepth, -1)
		if err == nil {
			atomic.AddUint64(&t.collectorRouted, 1)
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if missingRoute {
		if err := t.BroadcastVote(ctx, v); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (t *TCP) CollectorTransportMetrics() CollectorTransportMetrics {
	queueWait, socketWrite, mutexWait, fcEnqueue := t.controlMetricSnapshot()
	return CollectorTransportMetrics{
		RoutedVotes: atomic.LoadUint64(&t.collectorRouted), MissingRoutes: atomic.LoadUint64(&t.collectorMissing),
		QueueDepth: atomic.LoadInt64(&t.collectorQueueDepth), MaxQueueDepth: atomic.LoadInt64(&t.collectorMaxQueueDepth),
		ControlQueueDepth: atomic.LoadInt64(&t.controlQueueDepth), ControlMaxQueueDepth: atomic.LoadInt64(&t.controlMaxQueueDepth),
		ControlQueueWait: queueWait, ControlSocketWrite: socketWrite, WriterMutexWait: mutexWait, FCBuildToLastPeerEnqueue: fcEnqueue,
		Wire: t.wireMetricSnapshot(),
	}
}

func (t *TCP) BroadcastCertificate(ctx context.Context, c consensus.Certificate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	builtAt := time.Now().UTC()
	id := certificateID(c)
	t.mu.Lock()
	t.seenConsensus[id] = struct{}{}
	t.relayedCertificates[id] = struct{}{}
	t.mu.Unlock()
	err := t.broadcastContext(ctx, wireMessage{Type: "certificate", Certificate: &c, ControlBuiltAtNS: builtAt.UnixNano()}, "")
	t.recordFCEnqueueAll(time.Since(builtAt))
	return err
}

func (t *TCP) SendCertificateTo(ctx context.Context, c consensus.Certificate, validatorIDs [][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.networkDisabled.Load() {
		return nil
	}
	targets := make(map[string]bool, len(validatorIDs))
	for _, id := range validatorIDs {
		targets[hex.EncodeToString(id)] = true
	}
	msg := wireMessage{Type: "certificate", Certificate: &c, ControlBuiltAtNS: time.Now().UTC().UnixNano()}
	raw, err := t.encodeWire(msg)
	if err != nil {
		return err
	}
	t.mu.RLock()
	peers := make([]*tcpPeer, 0, len(targets))
	for _, peer := range t.peers {
		if targets[peer.id] {
			peers = append(peers, peer)
		}
	}
	t.mu.RUnlock()
	var first error
	for _, peer := range peers {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e := peer.enqueueRaw(raw, priorityFinality); e != nil && first == nil {
			first = e
		}
	}
	return first
}

func (t *TCP) RelayCertificate(_ context.Context, c consensus.Certificate) error {
	id := certificateID(c)
	t.mu.Lock()
	if _, relayed := t.relayedCertificates[id]; relayed {
		t.mu.Unlock()
		return nil
	}
	t.relayedCertificates[id] = struct{}{}
	t.mu.Unlock()
	msg := wireMessage{Type: "certificate", Certificate: &c, ControlBuiltAtNS: time.Now().UTC().UnixNano()}
	t.relayCertificate(msg, "", id)
	return nil
}

func (t *TCP) BroadcastEvidence(_ context.Context, e consensus.EquivocationEvidence) error {
	if err := e.Verify(); err != nil {
		return err
	}
	id := evidenceID(e)
	t.mu.Lock()
	t.seenConsensus[id] = struct{}{}
	t.mu.Unlock()
	return t.broadcast(wireMessage{Type: "evidence", Evidence: &e}, "")
}

func (t *TCP) BroadcastFinalized(ctx context.Context, v consensus.FinalizedBlock) error {
	return t.broadcastContext(ctx, wireMessage{Type: "finalized", Finalized: &v}, "")
}
