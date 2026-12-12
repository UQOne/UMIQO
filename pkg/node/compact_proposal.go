package node

import (
	"context"
	"errors"
	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/p2p/dataplane"
)

func (n *Node) proposalForWire(p consensus.Proposal) consensus.Proposal {
	if n.BatchStore == nil || len(p.Block.Transactions) == 0 {
		return p
	}
	ref, err := n.BatchStore.GetProposalReference(p.Block.Header.TxRoot)
	if err != nil {
		return p
	}
	set, epoch, err := n.batchContext(ref.DataSlot)
	if err != nil {
		return p
	}
	if ready, ok := n.readyBundles.get(ref); ok {
		if compact, e := dataplane.CompactAdmittedProposal(p, ref, ready, n.ChainContext, epoch, set); e == nil {
			out := compact.Proposal
			out.BatchReference = ref.Encode()
			n.recordConsensusEvent(p.Message.Height, p.Message.Round, p.Message.BlockHash, "COMPACT_ADMISSION_CACHE_HIT")
			return out
		}
	}
	compact, err := dataplane.CompactStoredProposal(p, ref, n.BatchStore, n.ChainContext, epoch, set)
	if err != nil {
		return p
	}
	out := compact.Proposal
	out.BatchReference = ref.Encode()
	return out
}

func (n *Node) broadcastProposal(ctx context.Context, p consensus.Proposal) error {
	network, err := n.consensusNetwork()
	if err != nil {
		return err
	}
	if !n.hasBroadcastRecipients() {
		return ctx.Err()
	}
	out := n.proposalForWire(p)
	if len(out.BatchReference) != 0 {
		n.recordConsensusEvent(p.Message.Height, p.Message.Round, p.Message.BlockHash, "COMPACT_PROPOSAL_SENT")
	}
	return network.BroadcastProposal(ctx, out)
}

func (n *Node) expandCompactProposal(p consensus.Proposal) (consensus.Proposal, error) {
	if len(p.Block.Transactions) != 0 {
		return consensus.Proposal{}, errors.New("compact proposal includes inline transactions")
	}
	if err := p.Message.Verify(); err != nil {
		return consensus.Proposal{}, err
	}
	ref, err := batch.DecodeProposalReference(p.BatchReference)
	if err != nil {
		return consensus.Proposal{}, err
	}
	set, epoch, err := n.batchContext(ref.DataSlot)
	if err != nil {
		return consensus.Proposal{}, err
	}
	p.BatchReference = nil
	return dataplane.ExpandStoredProposal(dataplane.CompactProposal{Proposal: p, Reference: ref}, n.BatchStore, n.ChainContext, epoch, set)
}
