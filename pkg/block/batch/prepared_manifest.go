package batch

import (
	"bytes"
	"errors"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
)

func BuildManifestValidated(chain core.Hash, epoch, slot uint64, batches []Validated, certs []Certificate) (Manifest, error) {
	if len(batches) == 0 || len(batches) != len(certs) || len(batches) > MaxBundleBatches {
		return Manifest{}, errors.New("invalid bundle batch count")
	}
	m := Manifest{Version: Version, ChainContext: chain, Epoch: epoch, DataSlot: slot, TotalBatches: uint32(len(batches)), OrderedBatchHashes: make([]core.Hash, 0, len(batches)), BatchCertificateIDs: make([]core.Hash, 0, len(batches))}
	seen := make(map[core.Hash]bool)
	for i, value := range batches {
		h, c := value.header, certs[i]
		if !value.Initialized() || h.ChainContext != chain || h.Epoch != epoch || h.DataSlot != slot {
			return Manifest{}, errors.New("validated batch context mismatch")
		}
		if c.BatchHash != value.hash || c.ChainContext != chain || c.Epoch != epoch || c.DataSlot != slot || c.TransactionsRoot != h.TransactionsRoot || c.TransactionCount != h.TransactionCount || c.EncodedBytes != h.EncodedBytes || c.ReservedExecutionUnits != h.ReservedExecutionUnits {
			return Manifest{}, errors.New("batch certificate order mismatch")
		}
		m.OrderedBatchHashes = append(m.OrderedBatchHashes, value.hash)
		m.BatchCertificateIDs = append(m.BatchCertificateIDs, c.ID())
		m.TotalTransactions += h.TransactionCount
		m.TotalEncodedBytes += uint64(h.EncodedBytes)
		m.TotalReservedEU += h.ReservedExecutionUnits
		for _, id := range value.ids {
			if seen[id] {
				return Manifest{}, errors.New("duplicate transaction across batches")
			}
			seen[id] = true
		}
	}
	if m.TotalTransactions > MaxBundleTransactions || m.TotalEncodedBytes > MaxBundleBytes || m.TotalReservedEU > MaxBundleExecutionUnits {
		return Manifest{}, errors.New("bundle limits exceeded")
	}
	m.OrderedBatchesRoot = orderedRoot(m.OrderedBatchHashes)
	return m, nil
}

func ValidateManifestValidated(m Manifest, batches []Validated, certs []Certificate, set ValidatorSet) error {
	if m.Version != Version || m.TotalBatches != uint32(len(m.OrderedBatchHashes)) || len(m.OrderedBatchHashes) != len(m.BatchCertificateIDs) || len(batches) != len(m.OrderedBatchHashes) || len(certs) != len(batches) {
		return errors.New("invalid bundle manifest shape")
	}
	for i, value := range batches {
		if !value.Initialized() || value.hash != m.OrderedBatchHashes[i] {
			return errors.New("manifest batch is missing")
		}
		if certs[i].ID() != m.BatchCertificateIDs[i] || certs[i].BatchHash != value.hash {
			return errors.New("manifest certificate is missing")
		}
		if err := certs[i].Verify(set); err != nil {
			return err
		}
	}
	rebuilt, err := BuildManifestValidated(m.ChainContext, m.Epoch, m.DataSlot, batches, certs)
	if err != nil {
		return err
	}
	if rebuilt.Hash() != m.Hash() {
		return errors.New("manifest totals or root mismatch")
	}
	return nil
}

func (m Manifest) ValidateValidated(batches map[core.Hash]Validated, certs map[core.Hash]Certificate, set ValidatorSet) error {
	if len(m.OrderedBatchHashes) > MaxBundleBatches || len(m.OrderedBatchHashes) != len(m.BatchCertificateIDs) {
		return errors.New("invalid bundle manifest shape")
	}
	values := make([]Validated, len(m.OrderedBatchHashes))
	orderedCerts := make([]Certificate, len(values))
	for i, hash := range m.OrderedBatchHashes {
		values[i] = batches[hash]
		orderedCerts[i] = certs[m.BatchCertificateIDs[i]]
	}
	return ValidateManifestValidated(m, values, orderedCerts, set)
}

func BuildValidatedCertificate(value Validated, acks []AvailabilityAck, set ValidatorSet) (Certificate, error) {
	if !value.Initialized() {
		return Certificate{}, errors.New("uninitialized validated batch")
	}
	acks = append([]AvailabilityAck(nil), acks...)
	sort.Slice(acks, func(i, j int) bool { return bytes.Compare(acks[i].ValidatorID, acks[j].ValidatorID) < 0 })
	h := value.header
	c := Certificate{ChainContext: h.ChainContext, Epoch: h.Epoch, DataSlot: h.DataSlot, BatchHash: value.hash, TransactionsRoot: h.TransactionsRoot, TransactionCount: h.TransactionCount, EncodedBytes: h.EncodedBytes, ReservedExecutionUnits: h.ReservedExecutionUnits, ValidatorSetHash: set.Hash, Acknowledgements: acks}
	if err := c.Verify(set); err != nil {
		return Certificate{}, err
	}
	c.SignerBitmap = signerBitmap(set, ackIDs(acks))
	return c, nil
}
