package batch

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

const (
	Version                 = uint8(1)
	Protocol                = "batch/v1"
	MaxBatchTransactions    = 1_000
	MaxBatchBytes           = 256 << 10
	MaxBatchExecutionUnits  = 100_000
	MaxBundleBatches        = 128
	MaxBundleTransactions   = 128_000
	MaxBundleBytes          = 32 << 20
	MaxBundleExecutionUnits = 12_800_000
)

type Header struct {
	Version                uint8     `json:"version"`
	ChainContext           core.Hash `json:"chain_context"`
	Epoch                  uint64    `json:"epoch"`
	DataSlot               uint64    `json:"data_slot"`
	AuthorValidatorID      []byte    `json:"author_validator_id"`
	Sequence               uint64    `json:"sequence"`
	TransactionCount       uint32    `json:"transaction_count"`
	EncodedBytes           uint32    `json:"encoded_bytes"`
	ReservedExecutionUnits uint64    `json:"reserved_execution_units"`
	TransactionsRoot       core.Hash `json:"transactions_root"`
	BodyHash               core.Hash `json:"body_hash"`
}

type Batch struct {
	Header       Header             `json:"header"`
	Transactions []core.Transaction `json:"transactions"`
}

type ProposalReference struct {
	Version             uint8     `json:"version"`
	ChainContext        core.Hash `json:"chain_context"`
	Epoch               uint64    `json:"epoch"`
	DataSlot            uint64    `json:"data_slot"`
	ManifestHash        core.Hash `json:"manifest_hash"`
	BundleCertificateID core.Hash `json:"bundle_certificate_id"`
	OrderedBatchesRoot  core.Hash `json:"ordered_batches_root"`
	TotalTransactions   uint32    `json:"total_transactions"`
	TotalEncodedBytes   uint64    `json:"total_encoded_bytes"`
	TotalExecutionUnits uint64    `json:"total_execution_units"`
}

type ValidatorSet struct {
	Validators []consensus.ValidatorRecord
	Hash       core.Hash
	Total      uint64
	Quorum     uint64
}

func NewValidatorSet(validators []consensus.ValidatorRecord) (ValidatorSet, error) {
	canonical := consensus.CanonicalValidatorSet(validators)
	var total uint64
	seen := map[string]bool{}
	for _, validator := range canonical {
		if !validator.Active || !signing.ValidAuthority(validator.ID) || validator.Stake == 0 || seen[string(validator.ID)] {
			return ValidatorSet{}, errors.New("invalid batch validator set")
		}
		seen[string(validator.ID)] = true
		total += validator.Stake
	}
	if total == 0 {
		return ValidatorSet{}, errors.New("empty batch validator set")
	}
	return ValidatorSet{
		Validators: canonical,
		Hash:       consensus.ValidatorSetHash(canonical),
		Total:      total,
		Quorum:     consensus.QuorumThreshold(total),
	}, nil
}

func Build(chain core.Hash, epoch, slot, sequence uint64, author []byte, txs []core.Transaction) (Batch, error) {
	v, err := BuildOwnedWithPool(chain, epoch, slot, sequence, author, txs, nil)
	if err != nil {
		return Batch{}, err
	}
	return v.Batch()
}

func (b Batch) Validate(chain core.Hash, epoch, slot uint64) error {
	return b.ValidateWithPool(chain, epoch, slot, nil)
}

func (b Batch) ValidateWithPool(chain core.Hash, epoch, slot uint64, pool *workpool.Pool) error {
	for _, tx := range b.Transactions {
		if tx.Kind == core.TxShielded {
			return errors.New("privacy/v1 is not supported in certified batches")
		}
	}
	if b.Header.Version != Version || b.Header.ChainContext != chain {
		return errors.New("batch version or chain context mismatch")
	}
	if b.Header.Epoch != epoch || b.Header.DataSlot != slot {
		return errors.New("batch epoch or data slot mismatch")
	}
	if !signing.ValidAuthority(b.Header.AuthorValidatorID) || len(b.Transactions) == 0 || len(b.Transactions) > MaxBatchTransactions {
		return errors.New("invalid batch author or transaction count")
	}
	type artifact struct {
		raw       []byte
		id        core.Hash
		verifyErr error
	}
	artifacts := make([]artifact, len(b.Transactions))
	err := pool.Run(len(b.Transactions), func(i int) error {
		tx := b.Transactions[i]
		raw, err := p2p.EncodeBinaryTransaction(tx)
		if err != nil {
			return err
		}
		artifacts[i] = artifact{raw: raw, id: tx.ID(), verifyErr: tx.Verify()}
		return nil
	})
	if err != nil {
		return err
	}
	w := newWriter()
	root := sha256.New()
	var eu uint64
	for i, a := range artifacts {
		w.blob(a.raw)
		root.Write(a.id[:])
		if b.Transactions[i].MaxExecutionUnits > MaxBatchExecutionUnits-eu {
			return errors.New("batch totals or limits mismatch")
		}
		eu += b.Transactions[i].MaxExecutionUnits
	}
	body, err := w.done()
	if err != nil {
		return err
	}
	if len(body) > MaxBatchBytes || eu > MaxBatchExecutionUnits || b.Header.TransactionCount != uint32(len(b.Transactions)) || b.Header.EncodedBytes != uint32(len(body)) || b.Header.ReservedExecutionUnits != eu {
		return errors.New("batch totals or limits mismatch")
	}
	var txRoot core.Hash
	copy(txRoot[:], root.Sum(nil))
	if b.Header.TransactionsRoot != txRoot || b.Header.BodyHash != hashDomain("UMIQO_BATCH_BODY_V1", body) {
		return errors.New("batch body hash or transactions root mismatch")
	}
	seen := map[core.Hash]bool{}
	for _, a := range artifacts {
		if err = a.verifyErr; err != nil {
			return fmt.Errorf("invalid transaction: %w", err)
		}
		id := a.id
		if seen[id] {
			return errors.New("duplicate transaction in batch")
		}
		seen[id] = true
	}
	return nil
}

func (b Batch) Encode() ([]byte, error) {
	return b.EncodeWithPool(nil)
}

func (b Batch) EncodeWithPool(pool *workpool.Pool) ([]byte, error) {
	body, _, err := encodeBodyWithPool(b.Transactions, pool)
	if err != nil {
		return nil, err
	}
	w := newWriter()
	w.u8(b.Header.Version)
	w.hash(b.Header.ChainContext)
	w.u64(b.Header.Epoch)
	w.u64(b.Header.DataSlot)
	w.blob(b.Header.AuthorValidatorID)
	w.u64(b.Header.Sequence)
	w.u32(b.Header.TransactionCount)
	w.u32(b.Header.EncodedBytes)
	w.u64(b.Header.ReservedExecutionUnits)
	w.hash(b.Header.TransactionsRoot)
	w.hash(b.Header.BodyHash)
	w.raw(body)
	return w.done()
}

func Decode(raw []byte) (Batch, error) {
	return DecodeWithPool(raw, nil)
}

func DecodeWithPool(raw []byte, pool *workpool.Pool) (Batch, error) {
	r := newReader(raw)
	b := Batch{}
	b.Header.Version = r.u8()
	b.Header.ChainContext = r.hash()
	b.Header.Epoch = r.u64()
	b.Header.DataSlot = r.u64()
	b.Header.AuthorValidatorID = r.blob(signing.HybridPublicSize)
	b.Header.Sequence = r.u64()
	b.Header.TransactionCount = r.u32()
	b.Header.EncodedBytes = r.u32()
	b.Header.ReservedExecutionUnits = r.u64()
	b.Header.TransactionsRoot = r.hash()
	b.Header.BodyHash = r.hash()
	if b.Header.TransactionCount > MaxBatchTransactions || b.Header.EncodedBytes > MaxBatchBytes {
		return Batch{}, errors.New("batch header exceeds limits")
	}
	body := r.take(int(b.Header.EncodedBytes))
	if err := r.done(); err != nil {
		return Batch{}, err
	}
	b.Transactions = make([]core.Transaction, b.Header.TransactionCount)
	frames := make([][]byte, b.Header.TransactionCount)
	br := newReader(body)
	for i := uint32(0); i < b.Header.TransactionCount; i++ {
		frames[i] = br.blob(MaxBatchBytes)
	}
	if err := br.done(); err != nil {
		return Batch{}, err
	}
	if err := pool.Run(len(frames), func(i int) error {
		tx, err := p2p.DecodeBinaryTransaction(frames[i])
		b.Transactions[i] = tx
		return err
	}); err != nil {
		return Batch{}, err
	}
	return b, nil
}

func (b Batch) Hash() core.Hash { raw, _ := b.Encode(); return hashDomain("UMIQO_BATCH_V1", raw) }

func NewProposalReference(m Manifest, c BundleCertificate) ProposalReference {
	return ProposalReference{
		Version:             Version,
		ChainContext:        m.ChainContext,
		Epoch:               m.Epoch,
		DataSlot:            m.DataSlot,
		ManifestHash:        m.Hash(),
		BundleCertificateID: c.ID(),
		OrderedBatchesRoot:  m.OrderedBatchesRoot,
		TotalTransactions:   m.TotalTransactions,
		TotalEncodedBytes:   m.TotalEncodedBytes,
		TotalExecutionUnits: m.TotalReservedEU,
	}
}

func (p ProposalReference) Encode() []byte {
	w := newWriter()
	w.u8(p.Version)
	w.hash(p.ChainContext)
	w.u64(p.Epoch)
	w.u64(p.DataSlot)
	w.hash(p.ManifestHash)
	w.hash(p.BundleCertificateID)
	w.hash(p.OrderedBatchesRoot)
	w.u32(p.TotalTransactions)
	w.u64(p.TotalEncodedBytes)
	w.u64(p.TotalExecutionUnits)
	raw, _ := w.done()
	return raw
}

func hashDomain(domain string, raw []byte) core.Hash {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(raw)
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}

func orderedRoot(hashes []core.Hash) core.Hash {
	w := newWriter()
	for _, h := range hashes {
		w.hash(h)
	}
	raw, _ := w.done()
	return hashDomain("UMIQO_ORDERED_BATCHES_ROOT_V1", raw)
}
