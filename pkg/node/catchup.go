package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/UQOne/UMIQO/pkg/state"
)

const (
	maxCatchupEntries        = 256
	maxCatchupHeightDistance = 1024
	maxPendingFutureFCs      = 64
	maxFutureHintBytes       = 64 << 10
	maxFutureHintsPerWindow  = 16
	maxFutureHintsPerPeer    = 4
	futureHintWindow         = time.Second
	futureHintTTL            = 3 * time.Second
	catchupRequestInterval   = 250 * time.Millisecond
)

type FutureFinalityHint struct {
	Source      string
	Certificate consensus.Certificate
	ReceivedAt  time.Time
	ExpiresAt   time.Time
	Bytes       int
}
type hintPeerWindow struct {
	Started time.Time
	Count   int
}

func (n *Node) penalizeFutureHintSource(source string) {
	if source == "" || source == "local-or-unknown" {
		return
	}
	if syncer, ok := n.Network.(p2p.FinalizedSyncNetwork); ok {
		syncer.ReportFinalizedPeerResult(source, true)
	}
}

func (n *Node) expireFutureProbe(generation uint64, now time.Time) {
	n.mu.Lock()
	if !n.syncProbeActive || n.syncProbeGeneration != generation || now.Before(n.syncProbeDeadline) {
		n.mu.Unlock()
		return
	}
	source := n.syncProbeSource
	for key, hint := range n.futureHints {
		if hint.Source == source || !now.Before(hint.ExpiresAt) {
			delete(n.futureHints, key)
			n.futureHintBytes -= hint.Bytes
		}
	}
	n.syncProbeActive = false
	n.syncProbeSource = ""
	n.syncProbeHeight = 0
	n.syncProbeDeadline = time.Time{}
	n.mu.Unlock()
	n.penalizeFutureHintSource(source)
}

func (n *Node) scheduleFutureProbeExpiry(generation uint64) {
	go func() {
		timer := time.NewTimer(futureHintTTL)
		defer timer.Stop()
		<-timer.C
		n.expireFutureProbe(generation, time.Now().UTC())
	}()
}

func (n *Node) probeFutureFinality(ctx context.Context, source string, certificate consensus.Certificate) error {
	local := n.Store.Height()
	if certificate.Height <= local+1 {
		return errors.New("future hint is not ahead")
	}
	if certificate.Height-local > maxCatchupHeightDistance {
		n.futureHintRejectedTotal.Add(1)
		go n.penalizeFutureHintSource(source)
		return errors.New("future hint exceeds catch-up distance")
	}
	raw, _ := json.Marshal(certificate)
	now := time.Now().UTC()
	key := fmt.Sprintf("%s/%d/%s", source, certificate.Height, certificate.BlockHash)
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, h := range n.futureHints {
		if now.After(h.ExpiresAt) {
			delete(n.futureHints, k)
			n.futureHintBytes -= h.Bytes
		}
	}
	if n.futureHintWindowStarted.IsZero() || now.Sub(n.futureHintWindowStarted) >= futureHintWindow {
		n.futureHintWindowStarted = now
		n.futureHintWindowCount = 0
	}
	peerWindow := n.futureHintPeerWindows[source]
	if peerWindow.Started.IsZero() || now.Sub(peerWindow.Started) >= futureHintWindow {
		peerWindow = hintPeerWindow{Started: now}
	}
	if peerWindow.Count >= maxFutureHintsPerPeer {
		n.futureHintRejectedTotal.Add(1)
		go n.penalizeFutureHintSource(source)
		return errors.New("future hint peer budget exhausted")
	}
	if _, exists := n.futureHints[key]; exists {
		return nil
	}
	if n.futureHintWindowCount >= maxFutureHintsPerWindow || len(n.futureHints) >= maxPendingFutureFCs || n.futureHintBytes+len(raw) > maxFutureHintBytes {
		n.futureHintRejectedTotal.Add(1)
		go n.penalizeFutureHintSource(source)
		return errors.New("future hint budget exhausted")
	}
	n.futureHints[key] = FutureFinalityHint{Source: source, Certificate: certificate, ReceivedAt: now, ExpiresAt: now.Add(futureHintTTL), Bytes: len(raw)}
	n.futureHintBytes += len(raw)
	n.futureHintWindowCount++
	peerWindow.Count++
	n.futureHintPeerWindows[source] = peerWindow
	n.futureHintAcceptedTotal.Add(1)
	if !n.syncProbeActive || certificate.Height < n.syncProbeHeight {
		n.syncProbeActive = true
		n.syncProbeSource = source
		n.syncProbeHeight = certificate.Height
		n.syncProbeDeadline = now.Add(futureHintTTL)
		n.syncProbeGeneration++
		generation := n.syncProbeGeneration
		n.scheduleFutureProbeExpiry(generation)
	}
	shouldRequest := time.Since(n.catchupLastRequestAt) >= catchupRequestInterval
	if shouldRequest {
		n.catchupLastRequestAt = now
	}
	if shouldRequest {
		go n.requestFinalizedRange(ctx, local+1)
	}
	return nil
}

func (n *Node) ObserveFinalizedCatchupTarget(ctx context.Context, target uint64) {
	n.mu.Lock()
	local := n.Store.Height()
	shouldRequest := target > local && target-local <= maxCatchupHeightDistance && time.Since(n.catchupLastRequestAt) >= catchupRequestInterval
	if shouldRequest {
		n.catchupLastRequestAt = time.Now().UTC()
	}
	n.mu.Unlock()
	if shouldRequest {
		n.requestFinalizedRange(ctx, local+1)
	}
}

func (n *Node) HandleFinalizedRange(ctx context.Context, _ string, from uint64, entries []consensus.FinalizedBlock) error {
	if len(entries) == 0 {
		return errors.New("empty finalized range")
	}
	if len(entries) > 32 {
		return errors.New("finalized range exceeds 32 entries")
	}
	local := n.Store.Height()
	if from > local+1 {
		return fmt.Errorf("finalized range starts at %d, expected at most %d", from, local+1)
	}
	start := 0
	for start < len(entries) && entries[start].Block.Header.Height <= local {
		existing, ok := n.Finality.HashAt(entries[start].Block.Header.Height)
		if !ok || existing != entries[start].Block.Hash() {
			return errors.New("finalized range conflicts with canonical prefix")
		}
		start++
	}
	entries = entries[start:]
	if len(entries) == 0 {
		return nil
	}
	from = entries[0].Block.Header.Height
	if from != local+1 {
		return fmt.Errorf("finalized range missing height %d", local+1)
	}
	expected := from
	var parentHash [32]byte
	if from > 1 && n.Store.Height() >= from-1 {
		parent, err := n.Store.Block(from - 1)
		if err != nil {
			return err
		}
		parentHash = parent.Hash()
	}
	for index, entry := range entries {
		height := entry.Block.Header.Height
		if height != expected || entry.Certificate.Height != height {
			return fmt.Errorf("non-contiguous finalized range at index %d", index)
		}
		if entry.Block.Hash() != entry.Certificate.BlockHash {
			return fmt.Errorf("finalized range block hash mismatch at height %d", height)
		}
		if index > 0 || (from > 1 && n.Store.Height() >= from-1) {
			if entry.Block.Header.PreviousHash != parentHash {
				return fmt.Errorf("finalized range parent mismatch at height %d", height)
			}
		}
		if entry.Certificate.ChainContext != n.ChainContext || entry.Certificate.NetworkID != n.NetworkID || entry.Certificate.Epoch != n.epoch(height) || entry.Certificate.Phase != consensus.MessagePrecommit {
			return fmt.Errorf("finalized range domain mismatch at height %d", height)
		}
		parentHash = entry.Block.Hash()
		expected++
	}
	entries = append([]consensus.FinalizedBlock(nil), entries...)
	blocks := make([]core.Block, len(entries))
	for i := range entries {
		blocks[i] = entries[i].Block
		if n.AdmissionWorkers != nil && len(blocks[i].Transactions) >= 16 {
			blocks[i].Transactions = append([]core.Transaction(nil), blocks[i].Transactions...)
			entries[i].Block = blocks[i]
		}
	}
	certificates := make(map[core.Hash]consensus.Certificate, len(entries))
	for _, entry := range entries {
		certificates[entry.Block.Hash()] = entry.Certificate
	}
	if err := n.Engine.ValidateRangeWithValidatorSet(blocks, func(block core.Block, record state.ValidatorSetRecord) error {
		certificate := certificates[block.Hash()]
		committee := make([]consensus.ValidatorRecord, 0, len(record.Validators))
		for _, validator := range record.Validators {
			committee = append(committee, consensus.ValidatorRecord{ID: validator.ConsensusKey, Stake: validator.VotingWeight, ServiceScore: 10_000, Active: true})
		}
		if block.Header.Epoch != record.Epoch || block.Header.ValidatorSetHash != record.ValidatorSetHash {
			return errors.New("range block validator set header mismatch")
		}
		if err := certificate.Verify(committee); err != nil {
			return fmt.Errorf("invalid finalized certificate at height %d: %w", block.Header.Height, err)
		}
		if n.AdmissionWorkers != nil && len(block.Transactions) >= 16 && len(block.Transactions) <= 128000 {
			return n.AdmissionWorkers.RunContext(ctx, len(block.Transactions), func(i int) error {
				tx := &block.Transactions[i]
				if tx.Kind != core.TxTransfer || tx.FormatVersion != 4 {
					return nil
				}
				_, err := tx.VerifyAndRememberID()
				return err
			})
		}
		return nil
	}); err != nil {
		return fmt.Errorf("invalid finalized range state: %w", err)
	}
	last := entries[len(entries)-1]
	if last.Block.Header.Height-n.Store.Height() > maxCatchupHeightDistance {
		return errors.New("catch-up target exceeds maximum height distance")
	}
	n.enterCatchup(ctx, last.Block.Header.Height, &last.Certificate, true)
	n.mu.Lock()
	if len(n.catchupPending)+len(entries) > maxCatchupEntries {
		n.mu.Unlock()
		return errors.New("catch-up pending buffer full")
	}
	for _, entry := range entries {
		height := entry.Block.Header.Height
		if existing, ok := n.catchupPending[height]; ok && existing.Block.Hash() != entry.Block.Hash() {
			n.mu.Unlock()
			return errors.New("conflicting pending finalized entry")
		}
		n.catchupPending[height] = entry
	}
	n.mu.Unlock()
	return n.drainCatchup(ctx)
}

func (n *Node) enterCatchup(ctx context.Context, target uint64, certificate *consensus.Certificate, blockKnown bool) {
	n.mu.Lock()
	local := n.Store.Height()
	if n.finalizingHeight != 0 && n.finalizingHeight <= local {
		n.finalizingHeight = 0
		n.finalizingHash = [32]byte{}
	}
	if target <= local {
		n.mu.Unlock()
		return
	}
	if n.catchupMode == "LIVE" {
		n.futureHints = map[string]FutureFinalityHint{}
		n.futureHintBytes = 0
		n.syncProbeActive = false
		n.syncProbeSource = ""
		n.syncProbeHeight = 0
		n.syncProbeDeadline = time.Time{}
		n.syncProbeGeneration++
		n.catchupMode = "CATCHUP_REQUIRED"
		n.activeRoundHeight = 0
		n.consensusStep = "CATCHING_UP"
		n.pacemakerGeneration++
	}
	if target > n.catchupTargetHeight {
		n.catchupTargetHeight = target
	}
	if certificate != nil && target-local <= maxCatchupHeightDistance {
		if len(n.pendingCertificates) >= maxPendingFutureFCs {
			certificate = nil
		}
	}
	if certificate != nil {
		n.pendingCertificates[certificate.BlockHash] = *certificate
	}
	n.catchupMode = "FETCHING"
	shouldRequest := time.Since(n.catchupLastRequestAt) >= catchupRequestInterval
	if shouldRequest {
		n.catchupLastRequestAt = time.Now().UTC()
	}
	n.mu.Unlock()
	if !blockKnown && shouldRequest {
		n.requestFinalizedRange(ctx, local+1)
	}
}

func (n *Node) requestFinalizedRange(ctx context.Context, from uint64) {
	if syncer, ok := n.Network.(p2p.FinalizedSyncNetwork); ok {
		_ = syncer.RequestFinalizedFrom(ctx, from)
	}
}

func (n *Node) scheduleCatchupRequest() {
	n.mu.Lock()
	if n.catchupRetryScheduled {
		n.mu.Unlock()
		return
	}
	n.catchupRetryScheduled = true
	n.mu.Unlock()
	go func() {
		timer := time.NewTimer(catchupRequestInterval)
		defer timer.Stop()
		<-timer.C
		n.mu.Lock()
		n.catchupRetryScheduled = false
		active := n.catchupMode != "LIVE"
		n.mu.Unlock()
		if active {
			n.requestFinalizedRange(context.Background(), n.Store.Height()+1)
			n.scheduleCatchupRequest()
		}
	}()
}

func (n *Node) failCatchupEntry(ctx context.Context, entry consensus.FinalizedBlock, err error) error {
	n.finalizeMu.Lock()
	height := entry.Block.Header.Height
	if height <= n.Store.Height() {
		canonical, lookupErr := n.Store.Block(height)
		n.finalizeMu.Unlock()
		if lookupErr != nil {
			return lookupErr
		}
		if canonical.Hash() != entry.Block.Hash() {
			return errors.New("conflicting finalized catch-up entry")
		}
		return n.drainCatchup(ctx)
	}
	n.mu.Lock()
	n.catchupMode = "FETCHING"
	n.catchupStallTotal++
	n.catchupLastFailure = err.Error()
	n.mu.Unlock()
	n.finalizeMu.Unlock()
	n.scheduleCatchupRequest()
	return err
}

func (n *Node) acceptCatchupEntry(ctx context.Context, entry consensus.FinalizedBlock) error {
	height := entry.Block.Header.Height
	local := n.Store.Height()
	if height <= local {
		existing, ok := n.Finality.HashAt(height)
		if !ok || existing != entry.Block.Hash() {
			return errors.New("conflicting finalized catch-up entry")
		}
		return nil
	}
	if height-local > maxCatchupHeightDistance {
		return errors.New("catch-up target exceeds maximum height distance")
	}
	n.enterCatchup(ctx, height, &entry.Certificate, true)
	n.mu.Lock()
	if existing, ok := n.catchupPending[height]; ok && existing.Block.Hash() != entry.Block.Hash() {
		n.mu.Unlock()
		return errors.New("conflicting pending finalized entry")
	}
	if len(n.catchupPending) >= maxCatchupEntries {
		n.mu.Unlock()
		return errors.New("catch-up pending buffer full")
	}
	n.catchupPending[height] = entry
	n.mu.Unlock()
	return n.drainCatchup(ctx)
}

func (n *Node) drainCatchup(ctx context.Context) error {
	for {
		next := n.Store.Height() + 1
		n.mu.Lock()
		if n.finalizingHeight != 0 && n.finalizingHeight < next {
			n.finalizingHeight = 0
			n.finalizingHash = [32]byte{}
		}
		entry, ok := n.catchupPending[next]
		if ok {
			delete(n.catchupPending, next)
			n.catchupMode = "APPLYING"
		}
		target := n.catchupTargetHeight
		n.mu.Unlock()
		if !ok {
			if next > target {
				n.finishCatchup()
				return nil
			}
			n.mu.Lock()
			n.catchupMode = "FETCHING"
			n.catchupStallTotal++
			n.mu.Unlock()
			n.requestFinalizedRange(ctx, next)
			n.scheduleCatchupRequest()
			return nil
		}
		if err := n.Engine.Validate(entry.Block); err != nil {
			return n.failCatchupEntry(ctx, entry, err)
		}
		n.mu.Lock()
		n.candidates[entry.Block.Hash()] = entry.Block
		n.mu.Unlock()
		if err := n.HandleCertificate(ctx, entry.Certificate); err != nil {
			return n.failCatchupEntry(ctx, entry, err)
		}
		n.mu.Lock()
		n.catchupLastProgressAt = time.Now().UTC()
		n.catchupLastFailure = ""
		stillBehind := n.Store.Height() < n.catchupTargetHeight
		if stillBehind {
			n.catchupMode = "APPLYING"
			n.consensusStep = "CATCHING_UP"
			n.pacemakerGeneration++
		}
		n.mu.Unlock()
		if !stillBehind {
			n.finishCatchup()
			return nil
		}
	}
}

func (n *Node) finishCatchup() {
	n.finalizeMu.Lock()
	defer n.finalizeMu.Unlock()
	n.finishCatchupLocked()
}

func (n *Node) finishCatchupLocked() {
	n.mu.Lock()
	height := n.Store.Height()
	if n.catchupMode == "LIVE" || height < n.catchupTargetHeight {
		n.mu.Unlock()
		return
	}
	n.catchupMode = "REJOIN_PENDING"
	n.mu.Unlock()
	n.mu.Lock()
	height = n.Store.Height()
	if n.catchupMode == "LIVE" || height < n.catchupTargetHeight {
		n.mu.Unlock()
		return
	}
	n.round = 0
	n.activeRoundHeight = 0
	n.activeRound = 0
	n.consensusStep = "PROPOSE"
	n.pacemakerGeneration++
	n.catchupTargetHeight = height
	n.catchupLastFailure = ""
	n.catchupMode = "LIVE"
	for pendingHeight := range n.catchupPending {
		if pendingHeight <= height {
			delete(n.catchupPending, pendingHeight)
		}
	}
	for hash, certificate := range n.pendingCertificates {
		if certificate.Height <= height {
			delete(n.pendingCertificates, hash)
		}
	}
	n.mu.Unlock()
	n.recordConsensusEvent(height+1, 0, core.Hash{}, "CATCHUP_LIVE_PRODUCTION_WAKE")
	n.signalProduction()
	select {
	case n.consensusProgress <- struct{}{}:
	default:
	}
}
