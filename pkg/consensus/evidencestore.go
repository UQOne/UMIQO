package consensus

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
)

type EvidenceStore struct {
	mu       sync.Mutex
	path     string
	evidence map[core.Hash]EquivocationEvidence
}

func OpenEvidenceStore(path string) (*EvidenceStore, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	s := &EvidenceStore{path: abs, evidence: map[core.Hash]EquivocationEvidence{}}
	raw, err := os.ReadFile(abs)
	if err == nil {
		var values []EquivocationEvidence
		if err = json.Unmarshal(raw, &values); err != nil {
			return nil, err
		}
		for _, e := range values {
			if err = e.Verify(); err != nil {
				return nil, errors.New("incompatible evidence store; consensus/v2 evidence required")
			}
			id, _ := EvidenceID(e)
			s.evidence[id] = e
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s, nil
}
func EvidenceID(e EquivocationEvidence) (core.Hash, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return core.Hash{}, err
	}
	preimage := append([]byte("UMIQO_EVIDENCE_V2\x00"), e.First.ChainContext[:]...)
	return sha256.Sum256(append(preimage, raw...)), nil
}
func (s *EvidenceStore) Put(e EquivocationEvidence) error {
	if err := e.Verify(); err != nil {
		return err
	}
	id, err := EvidenceID(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.evidence[id]; ok {
		return nil
	}
	s.evidence[id] = e
	if err = s.persist(); err != nil {
		delete(s.evidence, id)
		return err
	}
	return nil
}
func (s *EvidenceStore) All() []EquivocationEvidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]EquivocationEvidence, 0, len(s.evidence))
	for _, e := range s.evidence {
		out = append(out, e)
	}
	return out
}
func (s *EvidenceStore) persist() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	values := make([]EquivocationEvidence, 0, len(s.evidence))
	for _, e := range s.evidence {
		values = append(values, e)
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err = os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
