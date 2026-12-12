package p2p

import (
	"context"
	"errors"
	"sort"
	"time"
)

func (t *TCP) RequestFinalizedFrom(_ context.Context, height uint64) error {
	return t.requestPage(height, false)
}

func (t *TCP) requestPage(height uint64, prefetch bool) error {
	if t.networkDisabled.Load() {
		return nil
	}
	t.mu.RLock()
	addresses := make([]string, 0, len(t.peers))
	for address := range t.peers {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	t.mu.RUnlock()
	if len(addresses) == 0 {
		return errors.New("no finalized sync peers")
	}
	now := time.Now()
	t.syncMu.Lock()
	if t.syncApplying && !prefetch {
		t.syncWanted = true
		t.syncMu.Unlock()
		return nil
	}
	if t.handlers.Height != nil {
		height = max(height, t.handlers.Height()+1)
	}
	if t.syncActive != nil && now.Before(t.syncActive.Deadline) {
		t.syncMu.Unlock()
		return nil
	}
	if t.syncActive != nil {
		t.syncPenalties[t.syncActive.Peer] = now.Add(500 * time.Millisecond)
		t.syncActive = nil
	}
	selected := t.selectFinalizedSyncPeerLocked(addresses, now)
	if selected == "" {
		t.syncMu.Unlock()
		t.scheduleFinalizedSyncRetry(height, 250*time.Millisecond)
		return errors.New("all finalized sync peers are in backoff")
	}
	if t.syncLastPeer != "" && t.syncLastPeer != selected {
		t.syncPeerSwitchTotal++
	}
	t.syncLastPeer = selected
	t.syncSelection = append(t.syncSelection, selected)
	if len(t.syncSelection) > 200 {
		t.syncSelection = append([]string(nil), t.syncSelection[len(t.syncSelection)-200:]...)
	}
	t.syncRetryTotal++
	t.syncRequestID++
	t.syncGeneration++
	request := &finalizedSyncRequest{
		SessionID:  t.syncSessionID,
		RequestID:  t.syncRequestID,
		Peer:       selected,
		From:       height,
		To:         height + 31,
		Generation: t.syncGeneration,
		Deadline:   now.Add(750 * time.Millisecond),
	}
	t.syncActive = request
	t.syncMu.Unlock()
	t.expireFinalizedSyncRequest(request)
	t.mu.RLock()
	peer := t.peers[selected]
	t.mu.RUnlock()
	if peer == nil {
		return errors.New("selected finalized sync peer disconnected")
	}
	return peer.send(wireMessage{
		Type:           "get_blocks",
		FromHeight:     request.From,
		ToHeight:       request.To,
		SyncSessionID:  request.SessionID,
		SyncRequestID:  request.RequestID,
		SyncGeneration: request.Generation,
	})
}

func (t *TCP) expireFinalizedSyncRequest(request *finalizedSyncRequest) {
	delay := time.Until(request.Deadline)
	if delay < 0 {
		delay = 0
	}
	time.AfterFunc(delay, func() {
		t.syncMu.Lock()
		if t.syncActive == nil || t.syncActive.RequestID != request.RequestID || t.syncActive.SessionID != request.SessionID {
			t.syncMu.Unlock()
			return
		}
		t.syncPenalties[request.Peer] = time.Now().Add(500 * time.Millisecond)
		t.syncEmptyTotal++
		t.syncActive = nil
		t.syncMu.Unlock()
		t.scheduleFinalizedSyncRetry(request.From, 25*time.Millisecond)
	})
}

func (t *TCP) scheduleFinalizedSyncRetry(from uint64, delay time.Duration) {
	time.AfterFunc(delay, func() { _ = t.RequestFinalizedFrom(context.Background(), from) })
}

func (t *TCP) consumeFinalizedSyncResponse(peer string, msg wireMessage) bool {
	t.syncMu.Lock()
	defer t.syncMu.Unlock()
	active := t.syncActive
	if active == nil || active.Peer != peer || active.SessionID != msg.SyncSessionID || active.RequestID != msg.SyncRequestID || active.Generation != msg.SyncGeneration || active.From != msg.FromHeight {
		t.syncLateTotal++
		return false
	}
	t.syncActive = nil
	t.syncApplying = len(msg.FinalizedBlocks) > 0
	return true
}

func (t *TCP) handleSyncPage(ctx context.Context, peer string, msg wireMessage) {
	t.syncPageMu.Lock()
	defer t.syncPageMu.Unlock()
	if !t.consumeFinalizedSyncResponse(peer, msg) {
		return
	}
	if len(msg.FinalizedBlocks) == 0 {
		if msg.ToHeight >= msg.FromHeight {
			t.ReportFinalizedPeerResult(peer, false)
			t.scheduleFinalizedSyncRetry(msg.FromHeight, 25*time.Millisecond)
		}
		return
	}
	if t.handlers.Height != nil {
		local := t.handlers.Height()
		next := msg.FromHeight + uint64(len(msg.FinalizedBlocks))
		if len(msg.FinalizedBlocks) <= 32 && msg.FromHeight == local+1 && next > msg.FromHeight &&
			msg.ToHeight >= next &&
			msg.FinalizedBlocks[len(msg.FinalizedBlocks)-1].Block.Header.Height == next-1 {
			_ = t.requestPage(next, true)
		}
	}
	err := t.handlers.OnFinalizedRange(ctx, peer, msg.FromHeight, msg.FinalizedBlocks)
	t.completeSyncPage(ctx, peer, msg, err)
}

func (t *TCP) completeSyncPage(ctx context.Context, peer string, msg wireMessage, err error) {
	t.syncMu.Lock()
	wanted := t.syncWanted
	t.syncWanted = false
	t.syncApplying = false
	if err != nil {
		t.syncActive = nil
	}
	t.syncMu.Unlock()
	if err != nil {
		t.ReportFinalizedPeerResult(peer, true)
		t.scheduleFinalizedSyncRetry(msg.FromHeight, 25*time.Millisecond)
		return
	}
	if t.handlers.Height == nil {
		if t.handlers.OnFinalizedTarget != nil {
			t.handlers.OnFinalizedTarget(ctx, msg.ToHeight)
		}
		return
	}
	local := t.handlers.Height()
	if wanted || (msg.FromHeight > 0 && local >= msg.FromHeight && msg.ToHeight > local) {
		_ = t.RequestFinalizedFrom(ctx, local+1)
	}
}

func (t *TCP) reportSyncTransportFailure(peer string) {
	t.syncMu.Lock()
	if t.syncActive == nil || t.syncActive.Peer != peer {
		t.syncMu.Unlock()
		return
	}
	from := t.syncActive.From
	t.syncPenalties[peer] = time.Now().Add(500 * time.Millisecond)
	t.syncEmptyTotal++
	t.syncActive = nil
	t.syncMu.Unlock()
	t.scheduleFinalizedSyncRetry(from, 25*time.Millisecond)
}

func (t *TCP) reportSyncInvalidTransportFailure(peer string) {
	t.syncMu.Lock()
	if t.syncActive == nil || t.syncActive.Peer != peer {
		t.syncMu.Unlock()
		return
	}
	from := t.syncActive.From
	t.syncPenalties[peer] = time.Now().Add(5 * time.Second)
	t.syncInvalidTotal++
	t.syncActive = nil
	t.syncMu.Unlock()
	t.scheduleFinalizedSyncRetry(from, 25*time.Millisecond)
}

func (t *TCP) selectFinalizedSyncPeerLocked(addresses []string, now time.Time) string {
	if t.syncPreferred != "" {
		preferred := t.syncPreferred
		if until := t.syncPenalties[preferred]; !until.After(now) {
			for index, candidate := range addresses {
				if candidate == preferred {
					t.syncPreferred = ""
					t.syncNext = (index + 1) % len(addresses)
					return candidate
				}
			}
		}
		return ""
	}
	for offset := 0; offset < len(addresses); offset++ {
		index := (t.syncNext + offset) % len(addresses)
		candidate := addresses[index]
		if until := t.syncPenalties[candidate]; until.After(now) {
			continue
		}
		t.syncNext = (index + 1) % len(addresses)
		return candidate
	}
	return ""
}

func (t *TCP) ReportFinalizedPeerResult(peer string, invalid bool) {
	t.syncMu.Lock()
	defer t.syncMu.Unlock()
	backoff := 500 * time.Millisecond
	if invalid {
		backoff = 5 * time.Second
		t.syncInvalidTotal++
	} else {
		t.syncEmptyTotal++
	}
	t.syncPenalties[peer] = time.Now().Add(backoff)
	if t.syncActive != nil && t.syncActive.Peer == peer {
		t.syncActive = nil
	}
}

func (t *TCP) FinalizedSyncMetrics() FinalizedSyncMetrics {
	t.syncMu.Lock()
	defer t.syncMu.Unlock()
	metrics := FinalizedSyncMetrics{
		PeerSwitchTotal:       t.syncPeerSwitchTotal,
		RetryTotal:            t.syncRetryTotal,
		InvalidResponseTotal:  t.syncInvalidTotal,
		EmptyResponseTotal:    t.syncEmptyTotal,
		LateResponseTotal:     t.syncLateTotal,
		LastRequestID:         t.syncRequestID,
		PeerSelectionSequence: append([]string(nil), t.syncSelection...),
	}
	if t.syncActive != nil {
		metrics.ActiveRequestID = t.syncActive.RequestID
		metrics.ActivePeer = t.syncActive.Peer
	}
	return metrics
}

func (t *TCP) SetFinalizedSyncPreferredPeer(peer string) {
	t.syncMu.Lock()
	t.syncPreferred = peer
	t.syncActive = nil
	t.syncMu.Unlock()
}

func (t *TCP) serveFinalizedRange(peer *tcpPeer, request wireMessage) {
	available := uint64(0)
	if t.handlers.Height != nil {
		available = t.handlers.Height()
	}
	response := wireMessage{
		Type:           "finalized_blocks",
		FromHeight:     request.FromHeight,
		ToHeight:       available,
		SyncSessionID:  request.SyncSessionID,
		SyncRequestID:  request.SyncRequestID,
		SyncGeneration: request.SyncGeneration,
	}
	if raw := t.recent.page(response); raw != nil {
		_ = peer.enqueueRaw(raw, priorityFor(response))
		return
	}
	response.FinalizedBlocks = t.handlers.FinalizedFrom(request.FromHeight, 32)
	var err error
	response, err = boundFinalizedRange(response)
	if err != nil {
		return
	}
	_ = peer.send(response)
}
