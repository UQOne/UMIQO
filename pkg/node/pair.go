package node

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func (n *Node) PromotePairFollower(ctx context.Context, key signing.PrivateKey, guard *consensus.VoteGuard, proposals *consensus.ProposalStore, before func(uint64, core.Hash) error) (*Node, error) {
	if n.Key != nil || !n.ProductionPaused() || !signing.ValidKey(key) || !signing.IsHybrid(signing.Public(key)) || before == nil || guard == nil || proposals == nil {
		return nil, errors.New("invalid promotion")
	}
	for n.reactorStarted.Load() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
	if n.IsCatchingUp() || n.Finality == nil || n.Store.Height() == 0 || n.Finality.Height() != n.Store.Height() {
		return nil, errors.New("follower has pending finality")
	}
	id := signing.Public(key)
	committee, e := n.committeeForHeight(n.Store.Height() + 1)
	if e != nil || len(committee) != 2 || committee[0].Stake != 1 || committee[1].Stake != 1 || (!bytes.Equal(committee[0].ID, id) && !bytes.Equal(committee[1].ID, id)) {
		return nil, errors.New("not a member of the current pair")
	}
	if e = n.validateJournals(guard, proposals); e != nil {
		return nil, e
	}
	v := New(n.Pool, n.Engine, n.Store, nil, n.Consensus, key)
	v.ChainContext, v.MaxTxTTLBlocks = n.ChainContext, n.MaxTxTTLBlocks
	v.Transactions, v.BatchStore, v.AdmissionWorkers = n.Transactions, n.BatchStore, n.AdmissionWorkers
	v.BeforeConsensusPrune = before
	if e = v.restoreConsensus(n.NetworkID, n.EpochLength, n.Finality, guard, proposals, n.EvidenceStore, n.committee, n.epochState); e != nil {
		return nil, e
	}
	return v, nil
}

func (n *Node) RecoverPairConnections(ctx context.Context, max int) {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	wasReady := false
	var h uint64
	var token PacemakerToken
	var retry, timeOut time.Time
	attempts, rounds := 0, 0
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			ready := n.ValidatorPeerCount() >= 1 && !n.IsCatchingUp()
			if ready && !wasReady {
				h = n.Store.Height() + 1
				attempts, rounds = 0, 0
				retry = now
				token = n.PacemakerToken()
				timeOut = now.Add(350 * time.Millisecond)
			}
			wasReady = ready
			if !ready || n.Store.Height()+1 != h {
				continue
			}
			if attempts < 3 && !now.Before(retry) {
				n.rebroadcastDurableConsensus(ctx, h)
				if attempts == 0 && token.Round == 0 {
					n.signalProduction()
				}
				retry = now.Add(100 * time.Millisecond)
				attempts++
			}
			current := n.PacemakerToken()
			if current != token {
				token = current
				timeOut = now.Add(350 * time.Millisecond)
			}
			if rounds < 4 && token.Height == h && !now.Before(timeOut) {
				_, _ = n.ProduceFromPacemaker(ctx, max, token)
				rounds++
				timeOut = now.Add(350 * time.Millisecond)
			}
		}
	}
}

func (n *Node) RelayPairBacklog(ctx context.Context) {
	ticker := time.NewTicker(125 * time.Millisecond)
	defer ticker.Stop()
	var first core.Hash
	var lastPeers int
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		peers := n.ValidatorPeerCount()
		if peers == 0 || n.IsCatchingUp() || n.Pool.Len() == 0 {
			lastPeers = peers
			first = core.Hash{}
			continue
		}
		height := n.Store.Height() + 1
		pending := n.Pool.ProposalSnapshot(height).AppendTo(nil, 256)
		if len(pending) == 0 {
			continue
		}
		id := pending[0].ID()
		repair := id == first || peers > lastPeers
		first, lastPeers = id, peers
		if !repair {
			continue
		}
		relay, done := context.WithTimeout(ctx, 100*time.Millisecond)
		for _, tx := range pending {
			if tx.Kind != core.TxTransfer || tx.FormatVersion != 4 || tx.ValidUntilHeight < height {
				continue
			}
			if relay.Err() != nil {
				break
			}
			if err := n.Network.BroadcastTransaction(relay, tx); err != nil {
				break
			}
		}
		done()
	}
}
