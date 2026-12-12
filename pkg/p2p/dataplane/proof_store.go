package dataplane

import (
	"errors"
	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
)

type ProofStore interface {
	BatchReader
	PutCertificate(batch.Certificate) (core.Hash, error)
	PutManifest(batch.Manifest) (core.Hash, error)
	PutBundleCertificate(batch.BundleCertificate) (core.Hash, error)
	GetCertificate(core.Hash) (batch.Certificate, error)
	GetManifest(core.Hash) (batch.Manifest, error)
	GetBundleCertificate(core.Hash) (batch.BundleCertificate, error)
	PutProposalReference(core.Hash, batch.ProposalReference) error
}

func PersistProof(proof BundleProof, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet) error {
	_, err := ResolveAndPersistProof(proof, store, chain, epoch, set)
	return err
}

func ResolveAndPersistProof(proof BundleProof, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet) ([]core.Transaction, error) {
	return resolveAndPersistProofWithPool(proof, store, chain, epoch, set, nil)
}

func resolveAndPersistProofWithPool(proof BundleProof, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet, pool *workpool.Pool) ([]core.Transaction, error) {
	v, err := ResolveAndPersistAdmissionWithPool(proof, store, chain, epoch, set, pool)
	if err != nil {
		return nil, err
	}
	return v.TransactionsWithPool(pool)
}

func persistResolvedProof(proof BundleProof, store ProofStore, root core.Hash) error {
	for _, cert := range proof.BatchCertificates {
		if _, err := store.PutCertificate(cert); err != nil {
			return err
		}
	}
	if _, err := store.PutManifest(proof.Manifest); err != nil {
		return err
	}
	if _, err := store.PutBundleCertificate(proof.Certificate); err != nil {
		return err
	}
	if err := store.PutProposalReference(root, proof.Reference); err != nil {
		return err
	}
	return nil
}

func LoadProof(ref batch.ProposalReference, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet) (BundleProof, error) {
	p, err := readProof(ref, store)
	if err != nil {
		return BundleProof{}, err
	}
	if _, err := ResolveBundle(p, store, chain, epoch, set); err != nil {
		return BundleProof{}, err
	}
	return p, nil
}

func RecoverAdmission(ref batch.ProposalReference, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet, pool *workpool.Pool) (VerifiedAdmission, error) {
	p, err := readProof(ref, store)
	if err != nil {
		return VerifiedAdmission{}, err
	}
	return resolveAdmissionArtifactWithPool(p, store, chain, epoch, set, pool)
}

func LoadVerifiedAdmission(ref batch.ProposalReference, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet) (VerifiedAdmission, error) {
	return RecoverAdmission(ref, store, chain, epoch, set, nil)
}

func readProof(ref batch.ProposalReference, store ProofStore) (BundleProof, error) {
	fail := func(err error) (BundleProof, error) { return BundleProof{}, err }
	c, err := store.GetBundleCertificate(ref.BundleCertificateID)
	if err != nil {
		return fail(err)
	}
	m, err := store.GetManifest(ref.ManifestHash)
	if err != nil {
		return fail(err)
	}
	if len(m.BatchCertificateIDs) > batch.MaxBundleBatches {
		return fail(errors.New("stored proof exceeds batch limit"))
	}
	p := BundleProof{Reference: ref, Manifest: m, Certificate: c}
	for _, id := range m.BatchCertificateIDs {
		cert, err := store.GetCertificate(id)
		if err != nil {
			return fail(err)
		}
		p.BatchCertificates = append(p.BatchCertificates, cert)
	}
	return p, nil
}
