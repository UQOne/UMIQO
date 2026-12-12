package node

import (
	"context"
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

var ErrConsensusReactorNotRunning = errors.New("consensus reactor is not running")
var ErrConsensusReactorQueueFull = errors.New("consensus reactor queue is full")

type reactorPriority uint8

const (
	reactorFinality reactorPriority = iota
	reactorControl
	reactorData
)

type consensusReactorEvent struct {
	ctx        context.Context
	priority   reactorPriority
	enqueuedAt time.Time
	height     uint64
	round      uint32
	hash       core.Hash
	phase      string
	onDequeue  func(time.Time)
	run        func(context.Context) error
}

const consensusReactorWorkers = 4

func (n *Node) StartConsensusReactor(ctx context.Context) error {
	if !n.reactorStarted.CompareAndSwap(false, true) {
		return errors.New("consensus reactor already started")
	}
	for worker := 0; worker < consensusReactorWorkers; worker++ {
		go n.runConsensusWorker(ctx)
	}
	go n.runConsensusReactor(ctx)
	return nil
}

func (n *Node) runConsensusReactor(ctx context.Context) {
	for {
		if event, ok := n.pollFinalityEvent(); ok {
			n.executeReactorEvent(event)
			continue
		}
		select {
		case <-ctx.Done():
			n.reactorStarted.Store(false)
			return
		case event := <-n.reactorFinality:
			n.executeReactorEvent(event)
		case event := <-n.reactorControl:
			if finality, ok := n.pollFinalityEvent(); ok {
				n.requeueReactorEvent(event)
				n.executeReactorEvent(finality)
			} else {
				n.dispatchReactorWork(event)
			}
		case event := <-n.reactorData:
			if finality, ok := n.pollFinalityEvent(); ok {
				n.requeueReactorEvent(event)
				n.executeReactorEvent(finality)
			} else {
				n.dispatchReactorWork(event)
			}
		}
	}
}

func (n *Node) dispatchReactorWork(event consensusReactorEvent) {
	select {
	case n.reactorWork <- event:
	default:
		n.reactorQueueDepth.Add(-1)
		n.reactorErrors.Add(1)
	}
}

func (n *Node) runConsensusWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-n.reactorWork:
			n.executeReactorEvent(event)
		}
	}
}

func (n *Node) pollFinalityEvent() (consensusReactorEvent, bool) {
	select {
	case event := <-n.reactorFinality:
		return event, true
	default:
		return consensusReactorEvent{}, false
	}
}

func (n *Node) executeReactorEvent(event consensusReactorEvent) {
	n.reactorQueueDepth.Add(-1)
	dequeuedAt := time.Now().UTC()
	if event.onDequeue != nil {
		event.onDequeue(dequeuedAt)
	}
	if err := event.run(event.ctx); err != nil {
		n.reactorHandlerRejected.Add(1)
	}
}

func (n *Node) requeueReactorEvent(event consensusReactorEvent) {
	var target chan consensusReactorEvent
	switch event.priority {
	case reactorControl:
		target = n.reactorControl
	default:
		target = n.reactorData
	}
	select {
	case target <- event:
	default:
		n.reactorQueueDepth.Add(-1)
		n.reactorErrors.Add(1)
	}
}

func (n *Node) enqueueReactor(event consensusReactorEvent) error {
	if !n.reactorStarted.Load() {
		return ErrConsensusReactorNotRunning
	}
	event.enqueuedAt = time.Now().UTC()
	var target chan consensusReactorEvent
	switch event.priority {
	case reactorFinality:
		target = n.reactorFinality
	case reactorControl:
		target = n.reactorControl
	default:
		target = n.reactorData
	}
	select {
	case target <- event:
		depth := n.reactorQueueDepth.Add(1)
		for {
			maximum := n.reactorMaxQueueDepth.Load()
			if depth <= maximum || n.reactorMaxQueueDepth.CompareAndSwap(maximum, depth) {
				break
			}
		}
		return nil
	default:
		return ErrConsensusReactorQueueFull
	}
}

func (n *Node) EnqueueProposal(ctx context.Context, proposal consensus.Proposal) error {
	return n.enqueueReactor(consensusReactorEvent{ctx: ctx, priority: reactorData, height: proposal.Message.Height, round: proposal.Message.Round, phase: "PROPOSAL", run: func(ctx context.Context) error { return n.HandleProposal(ctx, proposal) }})
}

func (n *Node) EnqueueVote(ctx context.Context, vote consensus.Message) error {
	return n.enqueueReactor(consensusReactorEvent{ctx: ctx, priority: reactorControl, height: vote.Height, round: vote.Round, phase: string(vote.Type), run: func(ctx context.Context) error { return n.HandleVote(ctx, vote) }})
}

func (n *Node) EnqueueCollectorVote(ctx context.Context, vote consensus.Message, sentAt time.Time) error {
	return n.enqueueReactor(consensusReactorEvent{ctx: ctx, priority: reactorControl, height: vote.Height, round: vote.Round, phase: string(vote.Type), run: func(ctx context.Context) error { return n.HandleCollectorVote(ctx, vote, sentAt) }})
}

func (n *Node) EnqueueCertificateTimed(ctx context.Context, certificate consensus.Certificate, timing p2p.ControlMessageTiming) error {
	priority, phase := reactorControl, "QC"
	if certificate.Phase == consensus.MessagePrecommit {
		priority, phase = reactorFinality, "FC"
	}
	return n.enqueueReactor(consensusReactorEvent{ctx: ctx, priority: priority, height: certificate.Height, round: certificate.Round, hash: certificate.BlockHash, phase: phase,
		onDequeue: func(at time.Time) {
			timing.ReactorDequeuedAt = at
			if phase == "FC" {
				n.recordConsensusEventAt(certificate.Height, certificate.Round, certificate.BlockHash, "FC_REACTOR_DEQUEUED_AT", at)
			}
		},
		run: func(ctx context.Context) error { return n.HandleCertificateTimed(ctx, certificate, timing) }})
}

func (n *Node) EnqueueEvidence(ctx context.Context, evidence consensus.EquivocationEvidence) error {
	return n.enqueueReactor(consensusReactorEvent{ctx: ctx, priority: reactorControl, height: evidence.First.Height, round: evidence.First.Round, phase: "EVIDENCE", run: func(ctx context.Context) error { return n.HandleEvidence(ctx, evidence) }})
}

func (n *Node) EnqueueFinalized(ctx context.Context, finalized consensus.FinalizedBlock) error {
	return n.enqueueReactor(consensusReactorEvent{ctx: ctx, priority: reactorFinality, height: finalized.Block.Header.Height, round: finalized.Certificate.Round, phase: "FINALIZED", run: func(ctx context.Context) error { return n.HandleFinalized(ctx, finalized) }})
}
func (n *Node) EnqueueFinalizedFrom(ctx context.Context, source string, finalized consensus.FinalizedBlock) error {
	return n.enqueueReactor(consensusReactorEvent{ctx: ctx, priority: reactorFinality, height: finalized.Block.Header.Height, round: finalized.Certificate.Round, phase: "FINALIZED", run: func(ctx context.Context) error { return n.HandleFinalizedFrom(ctx, source, finalized) }})
}

func (n *Node) EnqueueFinalizedRange(ctx context.Context, peer string, from uint64, entries []consensus.FinalizedBlock) error {
	result := make(chan error, 1)
	err := n.enqueueReactor(consensusReactorEvent{ctx: ctx, priority: reactorFinality, height: from, phase: "FINALIZED_RANGE", run: func(ctx context.Context) error {
		handleErr := n.HandleFinalizedRange(ctx, peer, from, entries)
		result <- handleErr
		return handleErr
	}})
	if err != nil {
		return err
	}
	select {
	case err = <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
