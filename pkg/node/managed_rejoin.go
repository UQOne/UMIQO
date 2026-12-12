package node

import (
	"context"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
)

func (n *Node) WaitForCertifiedRejoin(ctx context.Context, start uint64, peers int) {
	t := time.NewTicker(35 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n.mu.Lock()
		pending := time.Now().Before(n.consensusReadyAt)
		n.mu.Unlock()
		if !pending {
			return
		}
		if n.ValidatorPeerCount() < peers || n.IsCatchingUp() {
			continue
		}
		entry, ok := n.LastFinalized()
		if !ok {
			continue
		}
		c := entry.Certificate
		if c.Height <= start || c.Height != n.Store.Height() || entry.Block.Header.Height != c.Height || c.ChainContext != n.ChainContext || c.NetworkID != n.NetworkID || c.Phase != consensus.MessagePrecommit || c.BlockHash != entry.Block.Hash() {
			continue
		}
		committee, e := n.committeeForHeight(c.Height)
		if e != nil || c.Verify(committee) != nil {
			continue
		}
		n.mu.Lock()
		if n.catchupMode == "LIVE" && n.finalizingHeight == 0 {
			n.consensusReadyAt = time.Time{}
			n.mu.Unlock()
			n.signalProduction()
			return
		}
		n.mu.Unlock()
	}
}

func (n *Node) ReadyForTraffic() bool {
	if n.ProductionPaused() || n.Store.Height() == 0 {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.catchupMode == "LIVE" && !time.Now().Before(n.consensusReadyAt)
}
