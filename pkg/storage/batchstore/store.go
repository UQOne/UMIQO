package batchstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/storage/journal"
)

type Metrics struct {
	BodyGroups            uint64          `json:"body_groups"`
	BodyGroupBatches      uint64          `json:"body_group_batches"`
	BodyGroupBytes        uint64          `json:"body_group_bytes"`
	BodyGroupWaitMS       float64         `json:"body_group_wait_ms"`
	BodyGroupCommitMS     float64         `json:"body_group_commit_ms"`
	BatchWriteMS          float64         `json:"batch_store_write_ms"`
	BatchFsyncMS          float64         `json:"batch_store_fsync_ms"`
	CertificateJournal    journal.Metrics `json:"certificate_journal"`
	ProofBytesWritten     uint64          `json:"proof_bytes_written"`
	ProofWrites           uint64          `json:"proof_writes"`
	ProofWriteCacheHits   uint64          `json:"proof_write_cache_hits"`
	BatchWrites           uint64          `json:"batch_writes"`
	BytesWritten          uint64          `json:"bytes_written"`
	DurableWriteMS        float64         `json:"batch_durable_write_ms"`
	RecoveryMS            float64         `json:"recovery_ms"`
	RecoveredBatches      uint64          `json:"recovered_batches"`
	RemovedPartials       uint64          `json:"removed_partial_files"`
	ValidatedCacheHits    uint64          `json:"validated_cache_hits"`
	ValidatedCacheMisses  uint64          `json:"validated_cache_misses"`
	ValidatedCacheBytes   int             `json:"validated_cache_bytes"`
	ValidatedCacheEntries int             `json:"validated_cache_entries"`
}

type metadata struct {
	PinnedUntil map[string]uint64 `json:"pinned_until"`
	Finalized   map[string]uint64 `json:"finalized"`
}

type Store struct {
	bodyGroupMu        sync.Mutex
	bodyGroupPending   []*bodyGroupRequest
	bodyGroupRunning   bool
	bodyGroupLocations map[core.Hash]bodyGroupLocation
	batchWriterMu      sync.Mutex
	certJournal        *journal.Journal
	certRecords        map[core.Hash][]byte
	retentionMu        sync.Mutex
	admissionPins      map[core.Hash]bool
	retainedManifests  map[core.Hash]retainedManifest
	retentionFailure   error
	objectMu           sync.Mutex
	objectDigests      map[string][32]byte
	mu                 sync.RWMutex
	root               string
	batches            map[core.Hash]string
	meta               metadata
	metrics            Metrics
	validated          validatedCache
}

func Open(root string) (*Store, error) {
	started := time.Now()
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{"segments", "index", "certificates", "manifests", "bundle-certificates", "proposal-references"} {
		if err = os.MkdirAll(filepath.Join(abs, dir), 0o700); err != nil {
			return nil, err
		}
	}
	s := &Store{root: abs, batches: map[core.Hash]string{}, meta: metadata{PinnedUntil: map[string]uint64{}, Finalized: map[string]uint64{}}}
	if raw, readErr := os.ReadFile(filepath.Join(abs, "index", "metadata.json")); readErr == nil {
		if err = json.Unmarshal(raw, &s.meta); err != nil {
			return nil, errors.New("invalid batch store metadata")
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	entries, err := os.ReadDir(filepath.Join(abs, "segments"))
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		path := filepath.Join(abs, "segments", entry.Name())
		if strings.HasSuffix(entry.Name(), ".tmp") {
			if os.Remove(path) == nil {
				s.metrics.RemovedPartials++
			}
			continue
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".batch") {
			continue
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, readErr
		}
		value, decodeErr := batch.Decode(raw)
		if decodeErr != nil {
			return nil, fmt.Errorf("recover batch %s: %w", entry.Name(), decodeErr)
		}
		hash := value.Hash()
		if entry.Name() != hash.String()+".batch" {
			return nil, errors.New("batch filename hash mismatch")
		}
		s.batches[hash] = path
		s.metrics.RecoveredBatches++
	}
	if err := s.recoverBodyGroups(); err != nil {
		return nil, err
	}
	if err := s.openCertificateJournal(); err != nil {
		return nil, err
	}
	s.loadAdmissionRetention()
	s.metrics.RecoveryMS = float64(time.Since(started).Microseconds()) / 1000
	return s, nil
}

func (s *Store) PutBatch(value batch.Batch) (core.Hash, error) {
	verified, err := batch.ValidateOwned(value, value.Header.ChainContext, value.Header.Epoch, value.Header.DataSlot)
	if err != nil {
		return core.Hash{}, err
	}
	return s.PutValidatedBatch(verified)
}

func (s *Store) PutValidatedBatch(value batch.Validated) (core.Hash, error) {
	raw, hash, err := value.Payload()
	if err != nil {
		return core.Hash{}, err
	}
	path := filepath.Join(s.root, "segments", hash.String()+".batch")
	s.batchWriterMu.Lock()
	defer s.batchWriterMu.Unlock()
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	s.mu.Lock()
	if _, ok := s.batches[hash]; ok {
		s.cacheValidatedLocked(value)
		s.mu.Unlock()
		return hash, nil
	}
	s.mu.Unlock()
	started := time.Now()
	var ioStats batchWriteProfile
	if err = atomicWriteProfile(path, raw, &ioStats); err != nil {
		return core.Hash{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches[hash] = path
	s.cacheValidatedLocked(value)
	s.metrics.BatchWrites++
	s.metrics.BatchWriteMS += ioStats.writeMS
	s.metrics.BatchFsyncMS += ioStats.fsyncMS
	s.metrics.BytesWritten += uint64(len(raw))
	s.metrics.DurableWriteMS += float64(time.Since(started).Microseconds()) / 1000
	return hash, nil
}

func (s *Store) HasBatch(hash core.Hash) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.batches[hash]
	return ok
}
func (s *Store) BatchCount() int { s.mu.RLock(); defer s.mu.RUnlock(); return len(s.batches) }
func (s *Store) GetBatch(hash core.Hash) (batch.Batch, error) {
	s.mu.RLock()
	path, ok := s.batches[hash]
	location, grouped := s.bodyGroupLocations[hash]
	s.mu.RUnlock()
	if !ok {
		return batch.Batch{}, os.ErrNotExist
	}
	var raw []byte
	var err error
	if grouped {
		raw, err = readBodyGroupMember(path, location)
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return batch.Batch{}, err
	}
	value, err := batch.Decode(raw)
	if err != nil || value.Hash() != hash {
		if err == nil {
			err = errors.New("stored batch hash mismatch")
		}
		return batch.Batch{}, err
	}
	return value, nil
}

func (s *Store) PutCertificate(value batch.Certificate) (core.Hash, error) {
	s.objectMu.Lock()
	_, journaled := s.certRecords[value.ID()]
	s.objectMu.Unlock()
	if journaled {
		return value.ID(), s.PutCertificates([]batch.Certificate{value})
	}
	id := value.ID()
	raw, err := json.Marshal(value)
	if err != nil {
		return core.Hash{}, err
	}
	return id, s.writeProofObject(filepath.Join(s.root, "certificates", id.String()+".json"), raw)
}
func (s *Store) GetCertificate(id core.Hash) (batch.Certificate, error) {
	s.objectMu.Lock()
	raw, found := s.certRecords[id]
	s.objectMu.Unlock()
	if found {
		var value batch.Certificate
		err := json.Unmarshal(raw, &value)
		return value, err
	}
	var value batch.Certificate
	err := readJSON(filepath.Join(s.root, "certificates", id.String()+".json"), &value)
	return value, err
}
func (s *Store) PutManifest(value batch.Manifest) (core.Hash, error) {
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	s.mu.RLock()
	for _, hash := range value.OrderedBatchHashes {
		if _, ok := s.batches[hash]; !ok {
			s.mu.RUnlock()
			return core.Hash{}, errors.New("manifest body missing before persistence")
		}
	}
	s.mu.RUnlock()
	id := value.Hash()
	raw, err := json.Marshal(value)
	if err != nil {
		return core.Hash{}, err
	}
	if err := s.writeProofObject(filepath.Join(s.root, "manifests", id.String()+".json"), raw); err != nil {
		return id, err
	}
	s.mu.Lock()
	if err := s.pinManifestLocked(value); err != nil {
		s.retentionFailure = err
	}
	s.mu.Unlock()
	return id, nil
}
func (s *Store) GetManifest(id core.Hash) (batch.Manifest, error) {
	var value batch.Manifest
	err := readJSON(filepath.Join(s.root, "manifests", id.String()+".json"), &value)
	return value, err
}

func (s *Store) PinUntilFinalized(hash core.Hash, height uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.meta.PinnedUntil[hash.String()] = height
	return s.persistMetadataLocked()
}
func (s *Store) MarkFinalized(hash core.Hash, height uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.meta.Finalized[hash.String()] = height
	delete(s.meta.PinnedUntil, hash.String())
	return s.persistMetadataLocked()
}
func (s *Store) Prune(finalizedHeight uint64) error {
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retentionFailure != nil {
		return fmt.Errorf("batch pruning disabled: %w", s.retentionFailure)
	}
	for hash, path := range s.batches {
		if _, grouped := s.bodyGroupLocations[hash]; grouped {
			continue
		}
		if s.admissionPins[hash] {
			continue
		}
		key := hash.String()
		if until, ok := s.meta.PinnedUntil[key]; ok && until >= finalizedHeight {
			continue
		}
		if height, ok := s.meta.Finalized[key]; ok && height >= finalizedHeight {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		delete(s.batches, hash)
		s.evictValidatedLocked(hash)
		delete(s.meta.Finalized, key)
	}
	return s.persistMetadataLocked()
}
func (s *Store) Metrics() Metrics {
	s.mu.RLock()
	m := s.metrics
	m.ValidatedCacheBytes, m.ValidatedCacheEntries = s.validated.bytes, len(s.validated.values)
	s.mu.RUnlock()
	if s.certJournal != nil {
		m.CertificateJournal = s.certJournal.Metrics()
	}
	return m
}
func (s *Store) persistMetadataLocked() error {
	raw, err := json.Marshal(s.meta)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.root, "index", "metadata.json"), raw)
}

func atomicWrite(path string, raw []byte) error {
	return atomicWriteProfile(path, raw, nil)
}

type batchWriteProfile struct{ writeMS, fsyncMS float64 }

func atomicWriteProfile(path string, raw []byte, stats *batchWriteProfile) error {
	tmp := path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	started := time.Now()
	_, err = file.Write(raw)
	if stats != nil {
		stats.writeMS = float64(time.Since(started)) / float64(time.Millisecond)
	}
	if err != nil {
		_ = file.Close()
		return err
	}
	started = time.Now()
	err = file.Sync()
	if stats != nil {
		stats.fsyncMS = float64(time.Since(started)) / float64(time.Millisecond)
	}
	if err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func readJSON(path string, target any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}
