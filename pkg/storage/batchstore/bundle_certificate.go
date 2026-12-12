package batchstore

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
)

const maxStoredBundleCertificate = 4 << 20

func (s *Store) PutProposalReference(root core.Hash, ref batch.ProposalReference) error {
	return s.writeProofObject(filepath.Join(s.root, "proposal-references", root.String()+".ref"), ref.Encode())
}

func (s *Store) GetProposalReference(root core.Hash) (batch.ProposalReference, error) {
	f, err := os.Open(filepath.Join(s.root, "proposal-references", root.String()+".ref"))
	if err != nil {
		return batch.ProposalReference{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 166))
	if err != nil {
		return batch.ProposalReference{}, err
	}
	return batch.DecodeProposalReference(raw)
}

func (s *Store) PutBundleCertificate(value batch.BundleCertificate) (core.Hash, error) {
	id := value.ID()
	raw, err := json.Marshal(value)
	if err != nil {
		return core.Hash{}, err
	}
	if len(raw) > maxStoredBundleCertificate {
		return core.Hash{}, errors.New("bundle certificate exceeds storage limit")
	}
	return id, s.writeProofObject(filepath.Join(s.root, "bundle-certificates", id.String()+".json"), raw)
}

func (s *Store) GetBundleCertificate(id core.Hash) (batch.BundleCertificate, error) {
	var value batch.BundleCertificate
	f, err := os.Open(filepath.Join(s.root, "bundle-certificates", id.String()+".json"))
	if err != nil {
		return value, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxStoredBundleCertificate+1))
	if err != nil {
		return value, err
	}
	if len(raw) > maxStoredBundleCertificate {
		return value, errors.New("stored bundle certificate exceeds limit")
	}
	if err = json.Unmarshal(raw, &value); err != nil {
		return batch.BundleCertificate{}, err
	}
	if value.ID() != id {
		return batch.BundleCertificate{}, errors.New("stored bundle certificate identity mismatch")
	}
	return value, nil
}
