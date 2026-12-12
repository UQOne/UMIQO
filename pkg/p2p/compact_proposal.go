package p2p

import (
	"crypto/sha256"
	"errors"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func verifyProposalTransport(p consensus.Proposal) error {
	if len(p.BatchReference) == 0 {
		return p.Verify()
	}
	if len(p.BatchReference) != 165 || len(p.Block.Transactions) != 0 || p.Message.Type != consensus.MessageProposal || p.Message.Height != p.Block.Header.Height || p.Message.BlockHash != p.Block.Hash() {
		return errors.New("invalid compact envelope")
	}
	if err := p.Message.Verify(); err != nil {
		return err
	}
	h := p.Block.Hash()
	if !signing.ValidAuthority(p.Block.Header.Proposer) || !signing.VerifyConsensusDigest(p.Block.Header.Proposer, h, p.Block.Signature) {
		return errors.New("invalid compact header signature")
	}
	return nil
}

func proposalTransportID(p consensus.Proposal) core.Hash {
	id := p.Message.ID()
	if len(p.BatchReference) == 0 {
		return id
	}
	raw := append([]byte("UMIQO_COMPACT_PROPOSAL_TRANSPORT_V1"), id[:]...)
	return sha256.Sum256(append(raw, p.BatchReference...))
}
