package batch

import (
	"bytes"
	"errors"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
)

type Manifest struct {
	Version             uint8       `json:"version"`
	ChainContext        core.Hash   `json:"chain_context"`
	Epoch               uint64      `json:"epoch"`
	DataSlot            uint64      `json:"data_slot"`
	OrderedBatchHashes  []core.Hash `json:"ordered_batch_hashes"`
	BatchCertificateIDs []core.Hash `json:"batch_certificate_ids"`
	TotalBatches        uint32      `json:"total_batches"`
	TotalTransactions   uint32      `json:"total_transactions"`
	TotalEncodedBytes   uint64      `json:"total_encoded_bytes"`
	TotalReservedEU     uint64      `json:"total_reserved_eu"`
	OrderedBatchesRoot  core.Hash   `json:"ordered_batches_root"`
}

type ManifestAck struct {
	ManifestHash core.Hash `json:"manifest_hash"`
	ValidatorID  []byte    `json:"validator_id"`
	Signature    []byte    `json:"signature"`
}

type BundleCertificate struct {
	ManifestHash     core.Hash     `json:"manifest_hash"`
	ValidatorSetHash core.Hash     `json:"validator_set_hash"`
	SignerBitmap     []byte        `json:"signer_bitmap"`
	Acknowledgements []ManifestAck `json:"acknowledgements"`
}

func BuildManifest(chain core.Hash, epoch, slot uint64, batches []Batch, certs []Certificate) (Manifest, error) {
	return BuildManifestWithPool(chain, epoch, slot, batches, certs, nil)
}

func BuildManifestWithPool(chain core.Hash, epoch, slot uint64, batches []Batch, certs []Certificate, pool *workpool.Pool) (Manifest, error) {
	if len(batches) == 0 || len(batches) != len(certs) || len(batches) > MaxBundleBatches {
		return Manifest{}, errors.New("invalid bundle batch count")
	}
	m := Manifest{Version: Version, ChainContext: chain, Epoch: epoch, DataSlot: slot, TotalBatches: uint32(len(batches))}
	seenTx := map[core.Hash]bool{}
	for i, b := range batches {
		if err := b.ValidateWithPool(chain, epoch, slot, pool); err != nil {
			return Manifest{}, err
		}
		if certs[i].BatchHash != b.Hash() || certs[i].ChainContext != chain || certs[i].Epoch != epoch || certs[i].DataSlot != slot {
			return Manifest{}, errors.New("batch certificate order mismatch")
		}
		m.OrderedBatchHashes = append(m.OrderedBatchHashes, b.Hash())
		m.BatchCertificateIDs = append(m.BatchCertificateIDs, certs[i].ID())
		m.TotalTransactions += b.Header.TransactionCount
		m.TotalEncodedBytes += uint64(b.Header.EncodedBytes)
		m.TotalReservedEU += b.Header.ReservedExecutionUnits
		for _, tx := range b.Transactions {
			id := tx.ID()
			if seenTx[id] {
				return Manifest{}, errors.New("duplicate transaction across batches")
			}
			seenTx[id] = true
		}
	}
	if m.TotalTransactions > MaxBundleTransactions || m.TotalEncodedBytes > MaxBundleBytes || m.TotalReservedEU > MaxBundleExecutionUnits {
		return Manifest{}, errors.New("bundle limits exceeded")
	}
	m.OrderedBatchesRoot = orderedRoot(m.OrderedBatchHashes)
	return m, nil
}

func (m Manifest) Validate(batches map[core.Hash]Batch, certs map[core.Hash]Certificate, set ValidatorSet) error {
	return m.ValidateWithPool(batches, certs, set, nil)
}

func (m Manifest) ValidateWithPool(batches map[core.Hash]Batch, certs map[core.Hash]Certificate, set ValidatorSet, pool *workpool.Pool) error {
	if m.Version != Version || m.TotalBatches != uint32(len(m.OrderedBatchHashes)) || len(m.OrderedBatchHashes) != len(m.BatchCertificateIDs) {
		return errors.New("invalid bundle manifest shape")
	}
	ordered := make([]Batch, 0, len(m.OrderedBatchHashes))
	orderedCerts := make([]Certificate, 0, len(m.BatchCertificateIDs))
	for i, hash := range m.OrderedBatchHashes {
		b, ok := batches[hash]
		if !ok || b.Hash() != hash {
			return errors.New("manifest batch is missing")
		}
		c, ok := certs[m.BatchCertificateIDs[i]]
		if !ok || c.ID() != m.BatchCertificateIDs[i] || c.BatchHash != hash {
			return errors.New("manifest certificate is missing")
		}
		if err := c.Verify(set); err != nil {
			return err
		}
		ordered = append(ordered, b)
		orderedCerts = append(orderedCerts, c)
	}
	rebuilt, err := BuildManifestWithPool(m.ChainContext, m.Epoch, m.DataSlot, ordered, orderedCerts, pool)
	if err != nil {
		return err
	}
	if rebuilt.Hash() != m.Hash() {
		return errors.New("manifest totals or root mismatch")
	}
	return nil
}

func (m Manifest) Encode() []byte {
	w := newWriter()
	w.u8(m.Version)
	w.hash(m.ChainContext)
	w.u64(m.Epoch)
	w.u64(m.DataSlot)
	w.u32(uint32(len(m.OrderedBatchHashes)))
	for _, h := range m.OrderedBatchHashes {
		w.hash(h)
	}
	w.u32(uint32(len(m.BatchCertificateIDs)))
	for _, h := range m.BatchCertificateIDs {
		w.hash(h)
	}
	w.u32(m.TotalBatches)
	w.u32(m.TotalTransactions)
	w.u64(m.TotalEncodedBytes)
	w.u64(m.TotalReservedEU)
	w.hash(m.OrderedBatchesRoot)
	raw, _ := w.done()
	return raw
}

func (m Manifest) Hash() core.Hash { return hashDomain("UMIQO_BUNDLE_MANIFEST_V1", m.Encode()) }

func NewManifestAck(m Manifest, key signing.PrivateKey) (ManifestAck, error) {
	a := ManifestAck{ManifestHash: m.Hash(), ValidatorID: append([]byte(nil), signing.Public(key)...)}
	d := hashDomain("UMIQO_BUNDLE_AVAILABILITY_ACK_V1", append(a.ManifestHash[:], a.ValidatorID...))
	sig, err := signing.Sign(key, d[:])
	if err != nil {
		return ManifestAck{}, err
	}
	a.Signature = sig
	return a, nil
}

func (a ManifestAck) Verify(manifestHash core.Hash) error {
	d := hashDomain("UMIQO_BUNDLE_AVAILABILITY_ACK_V1", append(a.ManifestHash[:], a.ValidatorID...))
	if a.ManifestHash != manifestHash || !signing.ValidAuthority(a.ValidatorID) || !signing.Verify(a.ValidatorID, d[:], a.Signature) {
		return errors.New("invalid bundle acknowledgement")
	}
	return nil
}

func BuildBundleCertificate(m Manifest, acks []ManifestAck, set ValidatorSet) (BundleCertificate, error) {
	acks = append([]ManifestAck(nil), acks...)
	sort.Slice(acks, func(i, j int) bool { return bytes.Compare(acks[i].ValidatorID, acks[j].ValidatorID) < 0 })
	c := BundleCertificate{ManifestHash: m.Hash(), ValidatorSetHash: set.Hash, Acknowledgements: append([]ManifestAck(nil), acks...)}
	if err := c.Verify(set); err != nil {
		return BundleCertificate{}, err
	}
	c.SignerBitmap = signerBitmap(set, manifestAckIDs(c.Acknowledgements))
	return c, nil
}

func (c BundleCertificate) Verify(set ValidatorSet) error {
	if c.ValidatorSetHash != set.Hash {
		return errors.New("bundle validator set mismatch")
	}
	weights := validatorWeights(set)
	seen := map[string]bool{}
	var signed uint64
	for _, ack := range c.Acknowledgements {
		d := hashDomain("UMIQO_BUNDLE_AVAILABILITY_ACK_V1", append(ack.ManifestHash[:], ack.ValidatorID...))
		if ack.ManifestHash != c.ManifestHash || !signing.ValidAuthority(ack.ValidatorID) || !signing.Verify(ack.ValidatorID, d[:], ack.Signature) {
			return errors.New("invalid bundle acknowledgement")
		}
		id := string(ack.ValidatorID)
		weight, ok := weights[id]
		if !ok || seen[id] {
			return errors.New("unknown or duplicate bundle signer")
		}
		seen[id] = true
		signed += weight
	}
	if signed < set.Quorum {
		return errors.New("insufficient common bundle availability weight")
	}
	if len(c.SignerBitmap) > 0 && !bytes.Equal(c.SignerBitmap, signerBitmap(set, manifestAckIDs(c.Acknowledgements))) {
		return errors.New("bundle signer bitmap mismatch")
	}
	return nil
}

func (c BundleCertificate) ID() core.Hash {
	w := newWriter()
	w.hash(c.ManifestHash)
	w.hash(c.ValidatorSetHash)
	w.blob(c.SignerBitmap)
	w.u32(uint32(len(c.Acknowledgements)))
	for _, ack := range c.Acknowledgements {
		w.blob(ack.ValidatorID)
		w.blob(ack.Signature)
	}
	raw, _ := w.done()
	return hashDomain("UMIQO_BUNDLE_AVAILABILITY_CERTIFICATE_V1", raw)
}

func manifestAckIDs(acks []ManifestAck) [][]byte {
	out := make([][]byte, len(acks))
	for i := range acks {
		out[i] = acks[i].ValidatorID
	}
	return out
}
