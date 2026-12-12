package batchstore

import (
	"errors"
	"os"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
)

const validatedCacheMaxEntries = 128
const validatedCacheMaxBytes = 64 << 20

type validatedCache struct {
	values map[core.Hash]batch.Validated
	order  []core.Hash
	bytes  int
}

func (s *Store) cacheValidatedLocked(value batch.Validated) {
	if !value.Initialized() {
		return
	}
	if s.validated.values == nil {
		s.validated.values = make(map[core.Hash]batch.Validated)
	}
	hash := value.Hash()
	if _, ok := s.validated.values[hash]; ok {
		return
	}
	size := value.MemoryBytes()
	if size > validatedCacheMaxBytes {
		return
	}
	for len(s.validated.order) > 0 && (len(s.validated.values) >= validatedCacheMaxEntries || s.validated.bytes+size > validatedCacheMaxBytes) {
		old := s.validated.order[0]
		s.validated.order = s.validated.order[1:]
		s.validated.bytes -= s.validated.values[old].MemoryBytes()
		delete(s.validated.values, old)
	}
	s.validated.values[hash] = value
	s.validated.order = append(s.validated.order, hash)
	s.validated.bytes += size
}

func (s *Store) evictValidatedLocked(hash core.Hash) {
	if old, ok := s.validated.values[hash]; ok {
		s.validated.bytes -= old.MemoryBytes()
		delete(s.validated.values, hash)
		for i, id := range s.validated.order {
			if id == hash {
				s.validated.order = append(s.validated.order[:i], s.validated.order[i+1:]...)
				break
			}
		}
	}
}

func (s *Store) GetValidatedBatch(hash core.Hash) (batch.Validated, error) {
	s.mu.Lock()
	if _, ok := s.batches[hash]; !ok {
		s.mu.Unlock()
		return batch.Validated{}, os.ErrNotExist
	}
	if value, ok := s.validated.values[hash]; ok {
		s.metrics.ValidatedCacheHits++
		s.mu.Unlock()
		return value, nil
	}
	s.metrics.ValidatedCacheMisses++
	s.mu.Unlock()
	value, err := s.GetBatch(hash)
	if err != nil {
		return batch.Validated{}, err
	}
	v, err := batch.ValidateOwned(value, value.Header.ChainContext, value.Header.Epoch, value.Header.DataSlot)
	if err != nil {
		return batch.Validated{}, err
	}
	if v.Hash() != hash {
		return batch.Validated{}, errors.New("validated stored batch hash mismatch")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.batches[hash]; !ok {
		return batch.Validated{}, os.ErrNotExist
	}
	s.cacheValidatedLocked(v)
	return v, nil
}
