package batchstore

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxBodyGroupBatches = 8
const maxBodyGroupBytes = 8*(batch.MaxBatchBytes+256) + 1024

type bodyGroupLocation struct {
	Offset int64
	Size   int
}
type bodyGroupRequest struct {
	value  batch.Validated
	queued time.Time
	done   chan error
}

func (s *Store) PutValidatedBatchGrouped(v batch.Validated) (core.Hash, error) {
	if !v.Initialized() {
		return core.Hash{}, errors.New("uninitialized batch")
	}
	request := &bodyGroupRequest{value: v, queued: time.Now(), done: make(chan error, 1)}
	s.bodyGroupMu.Lock()
	if len(s.bodyGroupPending) >= maxBodyGroupBatches {
		s.bodyGroupMu.Unlock()
		return core.Hash{}, errors.New("body group queue full")
	}
	s.bodyGroupPending = append(s.bodyGroupPending, request)
	if !s.bodyGroupRunning {
		s.bodyGroupRunning = true
		go s.runBodyGroups()
	}
	s.bodyGroupMu.Unlock()
	if err := <-request.done; err != nil {
		return core.Hash{}, err
	}
	return v.Hash(), nil
}

func (s *Store) runBodyGroups() {
	for {
		time.Sleep(2 * time.Millisecond)
		s.bodyGroupMu.Lock()
		requests := s.bodyGroupPending
		s.bodyGroupPending = nil
		s.bodyGroupMu.Unlock()
		err := s.commitBodyGroup(requests)
		for _, r := range requests {
			r.done <- err
		}
		s.bodyGroupMu.Lock()
		if len(s.bodyGroupPending) == 0 {
			s.bodyGroupRunning = false
			s.bodyGroupMu.Unlock()
			return
		}
		s.bodyGroupMu.Unlock()
	}
}

func (s *Store) commitBodyGroup(requests []*bodyGroupRequest) error {
	s.batchWriterMu.Lock()
	defer s.batchWriterMu.Unlock()
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	started := time.Now()
	raw := []byte{'U', 'B', 'G', '1', 0, 0, 0, 0}
	locations := map[core.Hash]bodyGroupLocation{}
	values := map[core.Hash]batch.Validated{}
	for _, r := range requests {
		h := r.value.Hash()
		s.mu.RLock()
		_, exists := s.batches[h]
		s.mu.RUnlock()
		if exists {
			continue
		}
		if _, exists := values[h]; exists {
			continue
		}
		payload, _, err := r.value.Payload()
		if err != nil {
			return err
		}
		if len(payload) > batch.MaxBatchBytes+256 {
			return errors.New("group member too large")
		}
		raw = binary.BigEndian.AppendUint32(raw, uint32(len(payload)))
		locations[h] = bodyGroupLocation{int64(len(raw)), len(payload)}
		raw = append(raw, payload...)
		values[h] = r.value
	}
	if len(values) == 0 {
		return nil
	}
	if len(values) > maxBodyGroupBatches || len(raw)+4 > maxBodyGroupBytes {
		return errors.New("body group exceeds bounds")
	}
	binary.BigEndian.PutUint32(raw[4:8], uint32(len(values)))
	raw = binary.BigEndian.AppendUint32(raw, crc32.ChecksumIEEE(raw))
	hash := core.Hash(sha256.Sum256(raw))
	path := filepath.Join(s.root, "body-groups", hash.String()+".group")
	var stats batchWriteProfile
	if err := atomicWriteProfile(path, raw, &stats); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bodyGroupLocations == nil {
		s.bodyGroupLocations = map[core.Hash]bodyGroupLocation{}
	}
	for h, v := range values {
		s.batches[h] = path
		s.bodyGroupLocations[h] = locations[h]
		s.cacheValidatedLocked(v)
	}
	s.metrics.BodyGroups++
	s.metrics.BodyGroupBatches += uint64(len(values))
	s.metrics.BodyGroupBytes += uint64(len(raw))
	for _, r := range requests {
		s.metrics.BodyGroupWaitMS += float64(started.Sub(r.queued)) / float64(time.Millisecond)
	}
	s.metrics.BodyGroupCommitMS += float64(time.Since(started)) / float64(time.Millisecond)
	s.metrics.BatchWrites += uint64(len(values))
	s.metrics.BytesWritten += uint64(len(raw))
	s.metrics.BatchWriteMS += stats.writeMS
	s.metrics.BatchFsyncMS += stats.fsyncMS
	s.metrics.DurableWriteMS += float64(time.Since(started)) / float64(time.Millisecond)
	return nil
}

func decodeBodyGroup(raw []byte) (map[core.Hash]bodyGroupLocation, error) {
	if len(raw) < 12 || len(raw) > maxBodyGroupBytes || string(raw[:4]) != "UBG1" {
		return nil, errors.New("invalid body group header/size")
	}
	if binary.BigEndian.Uint32(raw[len(raw)-4:]) != crc32.ChecksumIEEE(raw[:len(raw)-4]) {
		return nil, errors.New("body group checksum mismatch")
	}
	count := int(binary.BigEndian.Uint32(raw[4:8]))
	if count < 1 || count > maxBodyGroupBatches {
		return nil, errors.New("invalid body group count")
	}
	result := map[core.Hash]bodyGroupLocation{}
	offset := 8
	for i := 0; i < count; i++ {
		if offset+4 > len(raw)-4 {
			return nil, errors.New("partial body group")
		}
		size := int(binary.BigEndian.Uint32(raw[offset : offset+4]))
		offset += 4
		if size < 1 || size > batch.MaxBatchBytes+256 || size > len(raw)-4-offset {
			return nil, errors.New("invalid body group member size")
		}
		value, err := batch.Decode(raw[offset : offset+size])
		if err != nil {
			return nil, err
		}
		h := value.Hash()
		if _, ok := result[h]; ok {
			return nil, errors.New("duplicate group member")
		}
		result[h] = bodyGroupLocation{int64(offset), size}
		offset += size
	}
	if offset != len(raw)-4 {
		return nil, errors.New("trailing body group bytes")
	}
	return result, nil
}

func (s *Store) recoverBodyGroups() error {
	dir := filepath.Join(s.root, "body-groups")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	s.bodyGroupLocations = map[core.Hash]bodyGroupLocation{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if strings.HasSuffix(entry.Name(), ".tmp") {
			if err := os.Remove(path); err != nil {
				return err
			}
			s.metrics.RemovedPartials++
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".group") {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxBodyGroupBytes+1))
		f.Close()
		if err != nil {
			return err
		}
		locations, err := decodeBodyGroup(raw)
		if err != nil {
			return err
		}
		hash := core.Hash(sha256.Sum256(raw))
		if entry.Name() != hash.String()+".group" {
			return errors.New("body group filename mismatch")
		}
		for h, loc := range locations {
			s.batches[h] = path
			s.bodyGroupLocations[h] = loc
			s.metrics.RecoveredBatches++
		}
	}
	return nil
}

func readBodyGroupMember(path string, location bodyGroupLocation) ([]byte, error) {
	if location.Size < 1 || location.Size > batch.MaxBatchBytes+256 {
		return nil, errors.New("invalid body group index")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw := make([]byte, location.Size)
	_, err = f.ReadAt(raw, location.Offset)
	return raw, err
}
