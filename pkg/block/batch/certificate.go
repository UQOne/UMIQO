package batch

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type AvailabilityAck struct {
	ChainContext           core.Hash `json:"chain_context"`
	Epoch                  uint64    `json:"epoch"`
	DataSlot               uint64    `json:"data_slot"`
	BatchHash              core.Hash `json:"batch_hash"`
	TransactionsRoot       core.Hash `json:"transactions_root"`
	TransactionCount       uint32    `json:"transaction_count"`
	EncodedBytes           uint32    `json:"encoded_bytes"`
	ReservedExecutionUnits uint64    `json:"reserved_execution_units"`
	ValidatorID            []byte    `json:"validator_id"`
	Signature              []byte    `json:"signature"`
}

type Certificate struct {
	ChainContext           core.Hash         `json:"chain_context"`
	Epoch                  uint64            `json:"epoch"`
	DataSlot               uint64            `json:"data_slot"`
	BatchHash              core.Hash         `json:"batch_hash"`
	TransactionsRoot       core.Hash         `json:"transactions_root"`
	TransactionCount       uint32            `json:"transaction_count"`
	EncodedBytes           uint32            `json:"encoded_bytes"`
	ReservedExecutionUnits uint64            `json:"reserved_execution_units"`
	ValidatorSetHash       core.Hash         `json:"validator_set_hash"`
	SignerBitmap           []byte            `json:"signer_bitmap"`
	Acknowledgements       []AvailabilityAck `json:"acknowledgements"`
}

func NewAck(b Batch, key signing.PrivateKey) (AvailabilityAck, error) {
	if !signing.ValidKey(key) {
		return AvailabilityAck{}, errors.New("invalid validator key")
	}
	a := AvailabilityAck{
		ChainContext:           b.Header.ChainContext,
		Epoch:                  b.Header.Epoch,
		DataSlot:               b.Header.DataSlot,
		BatchHash:              b.Hash(),
		TransactionsRoot:       b.Header.TransactionsRoot,
		TransactionCount:       b.Header.TransactionCount,
		EncodedBytes:           b.Header.EncodedBytes,
		ReservedExecutionUnits: b.Header.ReservedExecutionUnits,
		ValidatorID:            append([]byte(nil), signing.Public(key)...),
	}
	digest := ackDigest(a)
	sig, err := signing.Sign(key, digest[:])
	if err != nil {
		return AvailabilityAck{}, err
	}
	a.Signature = sig
	return a, nil
}

func ackDigest(a AvailabilityAck) core.Hash {
	return hashDomain("UMIQO_BATCH_AVAILABILITY_ACK_V1", ackFields(a))
}

func (a AvailabilityAck) Verify() error {
	d := ackDigest(a)
	if !signing.ValidAuthority(a.ValidatorID) || !signing.Verify(a.ValidatorID, d[:], a.Signature) {
		return errors.New("invalid availability acknowledgement")
	}
	return nil
}

func BuildCertificate(b Batch, acks []AvailabilityAck, set ValidatorSet) (Certificate, error) {
	acks = append([]AvailabilityAck(nil), acks...)
	sort.Slice(acks, func(i, j int) bool { return bytes.Compare(acks[i].ValidatorID, acks[j].ValidatorID) < 0 })
	c := Certificate{
		ChainContext:           b.Header.ChainContext,
		Epoch:                  b.Header.Epoch,
		DataSlot:               b.Header.DataSlot,
		BatchHash:              b.Hash(),
		TransactionsRoot:       b.Header.TransactionsRoot,
		TransactionCount:       b.Header.TransactionCount,
		EncodedBytes:           b.Header.EncodedBytes,
		ReservedExecutionUnits: b.Header.ReservedExecutionUnits,
		ValidatorSetHash:       set.Hash,
		Acknowledgements:       append([]AvailabilityAck(nil), acks...),
	}
	if err := c.Verify(set); err != nil {
		return Certificate{}, err
	}
	c.SignerBitmap = signerBitmap(set, ackIDs(c.Acknowledgements))
	return c, nil
}

func (c Certificate) Verify(set ValidatorSet) error {
	if c.ValidatorSetHash != set.Hash {
		return errors.New("batch certificate validator set mismatch")
	}
	weights := validatorWeights(set)
	seen := map[string]bool{}
	var signed uint64
	for _, ack := range c.Acknowledgements {
		if ack.ChainContext != c.ChainContext || ack.Epoch != c.Epoch || ack.DataSlot != c.DataSlot || ack.BatchHash != c.BatchHash || ack.TransactionsRoot != c.TransactionsRoot || ack.TransactionCount != c.TransactionCount || ack.EncodedBytes != c.EncodedBytes || ack.ReservedExecutionUnits != c.ReservedExecutionUnits {
			return errors.New("acknowledgement does not match certificate")
		}
		if err := ack.Verify(); err != nil {
			return err
		}
		id := string(ack.ValidatorID)
		weight, ok := weights[id]
		if !ok || seen[id] {
			return errors.New("unknown or duplicate batch signer")
		}
		seen[id] = true
		signed += weight
	}
	if signed < set.Quorum {
		return fmt.Errorf("insufficient batch availability weight: %d/%d", signed, set.Quorum)
	}
	if len(c.SignerBitmap) > 0 && !bytes.Equal(c.SignerBitmap, signerBitmap(set, ackIDs(c.Acknowledgements))) {
		return errors.New("batch signer bitmap mismatch")
	}
	return nil
}

func (c Certificate) ID() core.Hash {
	return hashDomain("UMIQO_BATCH_CERTIFICATE_V1", certificateFields(c))
}

func ackFields(a AvailabilityAck) []byte {
	w := newWriter()
	w.hash(a.ChainContext)
	w.u64(a.Epoch)
	w.u64(a.DataSlot)
	w.hash(a.BatchHash)
	w.hash(a.TransactionsRoot)
	w.u32(a.TransactionCount)
	w.u32(a.EncodedBytes)
	w.u64(a.ReservedExecutionUnits)
	w.blob(a.ValidatorID)
	raw, _ := w.done()
	return raw
}

func certificateFields(c Certificate) []byte {
	w := newWriter()
	w.hash(c.ChainContext)
	w.u64(c.Epoch)
	w.u64(c.DataSlot)
	w.hash(c.BatchHash)
	w.hash(c.TransactionsRoot)
	w.u32(c.TransactionCount)
	w.u32(c.EncodedBytes)
	w.u64(c.ReservedExecutionUnits)
	w.hash(c.ValidatorSetHash)
	w.blob(c.SignerBitmap)
	w.u32(uint32(len(c.Acknowledgements)))
	for _, ack := range c.Acknowledgements {
		w.blob(ack.ValidatorID)
		w.blob(ack.Signature)
	}
	raw, _ := w.done()
	return raw
}

func validatorWeights(set ValidatorSet) map[string]uint64 {
	out := map[string]uint64{}
	for _, v := range set.Validators {
		out[string(v.ID)] = v.Stake
	}
	return out
}

func ackIDs(acks []AvailabilityAck) [][]byte {
	out := make([][]byte, len(acks))
	for i := range acks {
		out[i] = acks[i].ValidatorID
	}
	return out
}

func signerBitmap(set ValidatorSet, ids [][]byte) []byte {
	signed := map[string]bool{}
	for _, id := range ids {
		signed[string(id)] = true
	}
	bitmap := make([]byte, (len(set.Validators)+7)/8)
	for i, v := range set.Validators {
		if signed[string(v.ID)] {
			bitmap[i/8] |= 1 << uint(i%8)
		}
	}
	return bitmap
}
