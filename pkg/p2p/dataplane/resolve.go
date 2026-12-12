package dataplane

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
)

type BundleProof struct {
	Reference         batch.ProposalReference `json:"reference"`
	Manifest          batch.Manifest          `json:"manifest"`
	Certificate       batch.BundleCertificate `json:"certificate"`
	BatchCertificates []batch.Certificate     `json:"batch_certificates"`
}

type BatchReader interface {
	GetBatch(core.Hash) (batch.Batch, error)
}

func ResolveBundle(proof BundleProof, source BatchReader, chain core.Hash, epoch uint64, set batch.ValidatorSet) ([]core.Transaction, error) {
	return ResolveBundleWithPool(proof, source, chain, epoch, set, nil)
}

func ResolveBundleWithPool(proof BundleProof, source BatchReader, chain core.Hash, epoch uint64, set batch.ValidatorSet, pool *workpool.Pool) ([]core.Transaction, error) {
	v, err := resolveAdmissionArtifactWithPool(proof, source, chain, epoch, set, pool)
	if err != nil {
		return nil, err
	}
	return v.TransactionsWithPool(pool)
}

type ValidatedBatchReader interface {
	GetValidatedBatch(core.Hash) (batch.Validated, error)
}

func resolveAdmissionArtifactWithPool(proof BundleProof, source BatchReader, chain core.Hash, epoch uint64, set batch.ValidatorSet, pool *workpool.Pool) (VerifiedAdmission, error) {
	m := proof.Manifest
	if source == nil || m.ChainContext != chain || m.Epoch != epoch || m.DataSlot == 0 ||
		len(m.OrderedBatchHashes) == 0 || len(m.OrderedBatchHashes) > batch.MaxBundleBatches ||
		len(proof.BatchCertificates) != len(m.OrderedBatchHashes) ||
		len(m.BatchCertificateIDs) != len(m.OrderedBatchHashes) ||
		m.TotalTransactions > batch.MaxBundleTransactions || m.TotalEncodedBytes > batch.MaxBundleBytes || m.TotalReservedEU > batch.MaxBundleExecutionUnits {
		return VerifiedAdmission{}, errors.New("invalid certified bundle context or bounds")
	}
	if proof.Reference != batch.NewProposalReference(m, proof.Certificate) || proof.Certificate.ManifestHash != m.Hash() {
		return VerifiedAdmission{}, errors.New("certified bundle reference mismatch")
	}
	if err := proof.Certificate.Verify(set); err != nil {
		return VerifiedAdmission{}, err
	}
	values := make([]batch.Validated, len(m.OrderedBatchHashes))
	for i, cert := range proof.BatchCertificates {
		if cert.ID() != m.BatchCertificateIDs[i] {
			return VerifiedAdmission{}, errors.New("batch certificate order mismatch")
		}
	}
	for i, hash := range m.OrderedBatchHashes {
		var value batch.Validated
		var err error
		if cached, ok := source.(ValidatedBatchReader); ok {
			value, err = cached.GetValidatedBatch(hash)
		} else {
			var decoded batch.Batch
			decoded, err = source.GetBatch(hash)
			if err == nil {
				value, err = batch.ValidateOwnedWithPool(decoded, chain, epoch, m.DataSlot, pool)
			}
		}
		if err != nil {
			return VerifiedAdmission{}, fmt.Errorf("bundle data unavailable: %w", err)
		}
		if value.Hash() != hash {
			return VerifiedAdmission{}, errors.New("manifest batch is missing")
		}
		if !value.TransactionsMatchChain(chain) {
			return VerifiedAdmission{}, errors.New("bundle contains a foreign-chain transaction")
		}
		values[i] = value
	}
	if err := batch.ValidateManifestValidated(m, values, proof.BatchCertificates, set); err != nil {
		return VerifiedAdmission{}, err
	}
	raw := make([]byte, 4, 4+int(m.TotalEncodedBytes))
	binary.BigEndian.PutUint32(raw, m.TotalTransactions)
	ids := make([]core.Hash, 0, m.TotalTransactions)
	root := sha256.New()
	for _, value := range values {
		raw = value.AppendBodyTo(raw)
		start := len(ids)
		ids = value.AppendTransactionIDs(ids)
		for _, id := range ids[start:] {
			root.Write(id[:])
		}
	}
	var txRoot core.Hash
	copy(txRoot[:], root.Sum(nil))
	return VerifiedAdmission{payload: string(raw), ids: ids, chain: chain, epoch: epoch, setHash: set.Hash, reference: proof.Reference, root: txRoot, count: m.TotalTransactions}, nil
}
