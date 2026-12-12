package dataplane

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type CompactProposal struct {
	Proposal  consensus.Proposal      `json:"proposal"`
	Reference batch.ProposalReference `json:"reference"`
}

func ExpandStoredProposal(compact CompactProposal, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet) (consensus.Proposal, error) {
	proof, err := readProof(compact.Reference, store)
	if err != nil {
		return consensus.Proposal{}, err
	}
	return ExpandProposal(compact, proof, store, chain, epoch, set)
}

func CompactStoredProposal(p consensus.Proposal, ref batch.ProposalReference, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet) (CompactProposal, error) {
	proof, err := readProof(ref, store)
	if err != nil {
		return CompactProposal{}, err
	}
	return CompactProposalForBundle(p, proof, store, chain, epoch, set)
}

func ExpandProposal(compact CompactProposal, proof BundleProof, source BatchReader, chain core.Hash, epoch uint64, set batch.ValidatorSet) (consensus.Proposal, error) {
	p := compact.Proposal
	fail := func() (consensus.Proposal, error) {
		return consensus.Proposal{}, errors.New("invalid compact proposal binding")
	}
	if len(p.Block.Transactions) != 0 || compact.Reference != proof.Reference ||
		p.Message.Type != consensus.MessageProposal || p.Message.ChainContext != chain ||
		p.Message.ValidatorSetHash != consensus.ValidatorSetHash(set.Validators) ||
		p.Message.Epoch != epoch || p.Block.Header.Epoch != epoch ||
		p.Message.Height != p.Block.Header.Height || compact.Reference.DataSlot > p.Message.Height ||
		p.Message.BlockHash != p.Block.Hash() {
		return fail()
	}
	if err := p.Message.Verify(); err != nil {
		return consensus.Proposal{}, err
	}
	hash := p.Block.Hash()
	if !signing.ValidAuthority(p.Block.Header.Proposer) ||
		!signing.Verify(p.Block.Header.Proposer, hash[:], p.Block.Signature) {
		return fail()
	}
	txs, err := ResolveBundle(proof, source, chain, epoch, set)
	if err != nil {
		return consensus.Proposal{}, err
	}
	p.Block.Transactions = txs
	if err := p.Verify(); err != nil {
		return consensus.Proposal{}, err
	}
	return p, nil
}

func CompactProposalForBundle(p consensus.Proposal, proof BundleProof, source BatchReader, chain core.Hash, epoch uint64, set batch.ValidatorSet) (CompactProposal, error) {
	if err := p.Verify(); err != nil {
		return CompactProposal{}, err
	}
	compact := CompactProposal{Proposal: p, Reference: proof.Reference}
	compact.Proposal.Block.Transactions = nil
	if _, err := ExpandProposal(compact, proof, source, chain, epoch, set); err != nil {
		return CompactProposal{}, err
	}
	return compact, nil
}
