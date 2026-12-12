package core

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type BlockHeader struct {
	Height           uint64    `json:"height"`
	Epoch            uint64    `json:"epoch,omitempty"`
	ValidatorSetHash Hash      `json:"validator_set_hash,omitempty"`
	PreviousHash     Hash      `json:"previous_hash"`
	TxRoot           Hash      `json:"tx_root"`
	StateRoot        Hash      `json:"state_root"`
	ExecutionUnits   uint64    `json:"execution_units"`
	CapacityVersion  uint8     `json:"capacity_version,omitempty"`
	Proposer         []byte    `json:"proposer"`
	Timestamp        time.Time `json:"timestamp"`
}

type Block struct {
	Header       BlockHeader   `json:"header"`
	Transactions []Transaction `json:"transactions"`
	Signature    []byte        `json:"signature"`
}

func (b Block) Hash() Hash {
	raw, _ := json.Marshal(b.Header)
	return signing.SumFor(b.Header.Proposer, append([]byte("UMIQO_BLOCK_PROPOSAL_V2\x00consensus/v2\x00BLOCK\x00"), raw...))
}

func (b Block) Verify() error {
	if !signing.ValidShape(b.Header.Proposer, b.Signature) {
		return errors.New("invalid proposer or block signature")
	}
	if TransactionsRootFor(b.Header.Proposer, b.Transactions) != b.Header.TxRoot {
		return errors.New("transaction root mismatch")
	}
	h := b.Hash()
	if !signing.VerifyConsensusDigest(b.Header.Proposer, h, b.Signature) {
		return errors.New("invalid block signature")
	}
	return nil
}
