package batchstore

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"

	"github.com/UQOne/UMIQO/pkg/block/batch"
)

func (s *Store) putCertificatesFiles(values []batch.Certificate) error {
	if len(values) > batch.MaxBundleBatches {
		return errors.New("too many certificates")
	}
	type pending struct {
		path   string
		raw    []byte
		digest [32]byte
	}
	s.objectMu.Lock()
	defer s.objectMu.Unlock()
	items := make([]pending, 0, len(values))
	seen := make(map[string][32]byte)
	for _, value := range values {
		path := filepath.Join(s.root, "certificates", value.ID().String()+".json")
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(raw)
		if old, ok := s.objectDigests[path]; ok && old == digest {
			s.mu.Lock()
			s.metrics.ProofWriteCacheHits++
			s.mu.Unlock()
			continue
		}
		if previous, ok := seen[path]; ok {
			if previous != digest {
				return errors.New("conflicting certificate encoding")
			}
			continue
		}
		seen[path] = digest
		items = append(items, pending{path, raw, digest})
	}
	errs := make([]error, len(items))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for worker := 0; worker < 2 && worker < len(items); worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				errs[i] = atomicWrite(items[i].path, items[i].raw)
			}
		}()
	}
	for i := range items {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	var first error
	for i, item := range items {
		if errs[i] != nil {
			if first == nil {
				first = errs[i]
			}
			continue
		}
		if s.objectDigests == nil || len(s.objectDigests) >= 256 {
			s.objectDigests = make(map[string][32]byte)
		}
		s.objectDigests[item.path] = item.digest
		s.mu.Lock()
		s.metrics.ProofWrites++
		s.metrics.ProofBytesWritten += uint64(len(item.raw))
		s.mu.Unlock()
	}
	return first
}

func (s *Store) writeProofObject(path string, raw []byte) error {
	digest := sha256.Sum256(raw)
	s.objectMu.Lock()
	defer s.objectMu.Unlock()
	if previous, ok := s.objectDigests[path]; ok && previous == digest {
		s.mu.Lock()
		s.metrics.ProofWriteCacheHits++
		s.mu.Unlock()
		return nil
	}
	if err := atomicWrite(path, raw); err != nil {
		return err
	}
	if s.objectDigests == nil || len(s.objectDigests) >= 256 {
		s.objectDigests = make(map[string][32]byte)
	}
	s.objectDigests[path] = digest
	s.mu.Lock()
	s.metrics.ProofWrites++
	s.metrics.ProofBytesWritten += uint64(len(raw))
	s.mu.Unlock()
	return nil
}
