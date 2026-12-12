package batchstore

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
)

type retainedManifest struct {
	ref    batch.ProposalReference
	hashes []core.Hash
}

func (s *Store) pinManifestLocked(m batch.Manifest) error {
	if m.Version != batch.Version || len(m.OrderedBatchHashes) == 0 || len(m.OrderedBatchHashes) > batch.MaxBundleBatches || m.TotalBatches != uint32(len(m.OrderedBatchHashes)) || len(m.BatchCertificateIDs) != len(m.OrderedBatchHashes) {
		return errors.New("invalid retained manifest shape")
	}
	if s.admissionPins == nil {
		s.admissionPins = make(map[core.Hash]bool)
	}
	if s.retainedManifests == nil {
		s.retainedManifests = make(map[core.Hash]retainedManifest)
	}
	ref := batch.NewProposalReference(m, batch.BundleCertificate{})
	ref.BundleCertificateID = core.Hash{}
	s.retainedManifests[ref.ManifestHash] = retainedManifest{ref: ref, hashes: append([]core.Hash(nil), m.OrderedBatchHashes...)}
	for _, hash := range m.OrderedBatchHashes {
		s.admissionPins[hash] = true
	}
	return nil
}

func (s *Store) loadAdmissionRetention() {
	entries, err := os.ReadDir(filepath.Join(s.root, "manifests"))
	if err != nil {
		s.retentionFailure = err
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		m, err := readRetentionManifest(filepath.Join(s.root, "manifests", entry.Name()))
		if err == nil && entry.Name() != m.Hash().String()+".json" {
			err = errors.New("retained manifest identity mismatch")
		}
		if err == nil {
			err = s.pinManifestLocked(m)
		}
		if err != nil {
			s.retentionFailure = err
		}
	}
}

func readRetentionManifest(path string) (batch.Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return batch.Manifest{}, err
	}
	defer f.Close()
	const limit = 256 << 10
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return batch.Manifest{}, err
	}
	if len(raw) > limit {
		return batch.Manifest{}, errors.New("retained manifest exceeds limit")
	}
	var m batch.Manifest
	err = json.Unmarshal(raw, &m)
	return m, err
}

func (s *Store) RetainAdmission(ref batch.ProposalReference) error {
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	retained, ok := s.retainedManifests[ref.ManifestHash]
	ref.BundleCertificateID = core.Hash{}
	if !ok || retained.ref != ref {
		return errors.New("retained admission manifest mismatch")
	}
	for _, hash := range retained.hashes {
		if _, ok := s.batches[hash]; !ok {
			return errors.New("retained admission body missing")
		}
	}
	return nil
}
