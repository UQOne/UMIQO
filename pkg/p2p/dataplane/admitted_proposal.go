package dataplane

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
)

func CompactAdmittedProposal(p consensus.Proposal, ref batch.ProposalReference, v VerifiedAdmission, chain core.Hash, epoch uint64, set batch.ValidatorSet) (CompactProposal, error) {
	if err := v.CheckContext(chain, epoch, set.Hash); err != nil {
		return CompactProposal{}, err
	}
	if ref != v.reference || p.Block.Header.TxRoot != v.root ||
		p.Message.Type != consensus.MessageProposal || p.Message.ChainContext != chain ||
		p.Message.ValidatorSetHash != consensus.ValidatorSetHash(set.Validators) ||
		p.Message.Epoch != epoch || p.Block.Header.Epoch != epoch ||
		p.Message.Height != p.Block.Header.Height || ref.DataSlot > p.Message.Height {
		return CompactProposal{}, errors.New("admitted proposal binding mismatch")
	}
	if v.count != ref.TotalTransactions {
		return CompactProposal{}, errors.New("partial admitted bundle")
	}
	if err := p.Verify(); err != nil {
		return CompactProposal{}, err
	}
	p.Block.Transactions = nil
	return CompactProposal{Proposal: p, Reference: ref}, nil
}
