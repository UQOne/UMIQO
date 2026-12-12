package consensus

import (
	"slices"

	"github.com/UQOne/UMIQO/pkg/core"
)

func clonePreparedBlock(block core.Block) core.Block {
	block.Header.Proposer = slices.Clone(block.Header.Proposer)
	block.Signature = slices.Clone(block.Signature)
	block.Transactions = slices.Clone(block.Transactions)
	for i := range block.Transactions {
		block.Transactions[i] = block.Transactions[i].ClonePrivacyPayload()
		tx := &block.Transactions[i]
		tx.Sender = slices.Clone(tx.Sender)
		tx.SenderAccountID = slices.Clone(tx.SenderAccountID)
		tx.Signature = slices.Clone(tx.Signature)
		if tx.Public != nil {
			value := *tx.Public
			value.Args = slices.Clone(value.Args)
			tx.Public = &value
		}
		if tx.Private != nil {
			value := *tx.Private
			value.Ciphertext = slices.Clone(value.Ciphertext)
			value.Proof = slices.Clone(value.Proof)
			value.Nullifiers = slices.Clone(value.Nullifiers)
			tx.Private = &value
		}
		if tx.Transfer != nil {
			value := *tx.Transfer
			value.Recipient = slices.Clone(value.Recipient)
			tx.Transfer = &value
		}
		if tx.Protocol != nil {
			value := *tx.Protocol
			if value.ValidatorSet != nil {
				transition := *value.ValidatorSet
				transition.Changes = slices.Clone(transition.Changes)
				for j := range transition.Changes {
					transition.Changes[j].ConsensusKey = slices.Clone(transition.Changes[j].ConsensusKey)
				}
				value.ValidatorSet = &transition
			}
			tx.Protocol = &value
		}
		if tx.ExecutionID != nil {
			value := *tx.ExecutionID
			tx.ExecutionID = &value
		}
	}
	return block
}

func clonePreparedMessage(message Message) Message {
	message.ValidatorID = slices.Clone(message.ValidatorID)
	message.Signature = slices.Clone(message.Signature)
	return message
}

func clonePreparedProposal(proposal Proposal) Proposal {
	proposal.Block = clonePreparedBlock(proposal.Block)
	proposal.Message = clonePreparedMessage(proposal.Message)
	proposal.BatchReference = slices.Clone(proposal.BatchReference)
	if proposal.ValidQC != nil {
		value := *proposal.ValidQC
		value.SignerBitmap = slices.Clone(value.SignerBitmap)
		value.Votes = slices.Clone(value.Votes)
		for i := range value.Votes {
			value.Votes[i] = clonePreparedMessage(value.Votes[i])
		}
		proposal.ValidQC = &value
	}
	return proposal
}
