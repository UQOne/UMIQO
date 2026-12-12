package batchstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/storage/journal"
)

const certificateGroupType = 1
const maxCertificateGroupBytes = 4 << 20

type certificateGroup struct {
	Version      int               `json:"version"`
	Certificates []json.RawMessage `json:"certificates"`
}

func (s *Store) openCertificateJournal() error {
	path := filepath.Join(s.root, "certificates", "groups-v1.wal")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	err = f.Sync()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if runtime.GOOS != "windows" {
		d, err := os.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		err = d.Sync()
		_ = d.Close()
		if err != nil {
			return err
		}
	}
	j, records, err := journal.Open(path, 0)
	if err != nil {
		return err
	}
	s.certRecords = make(map[core.Hash][]byte)
	for _, record := range records {
		if record.Type != certificateGroupType {
			return errors.New("unknown certificate journal record")
		}
		values, err := decodeCertificateGroup(record.Payload)
		if err != nil {
			return err
		}
		for id, raw := range values {
			s.certRecords[id] = raw
		}
	}
	s.certJournal = j
	return nil
}

func decodeCertificateGroup(raw []byte) (map[core.Hash][]byte, error) {
	if len(raw) > maxCertificateGroupBytes {
		return nil, errors.New("certificate group too large")
	}
	var group certificateGroup
	if err := json.Unmarshal(raw, &group); err != nil {
		return nil, err
	}
	if group.Version != 1 || len(group.Certificates) == 0 || len(group.Certificates) > batch.MaxBundleBatches {
		return nil, errors.New("invalid certificate group version/count")
	}
	values := make(map[core.Hash][]byte, len(group.Certificates))
	for _, raw := range group.Certificates {
		var c batch.Certificate
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		id := c.ID()
		if _, duplicate := values[id]; duplicate {
			return nil, errors.New("duplicate certificate in journal group")
		}
		values[id] = append([]byte(nil), raw...)
	}
	return values, nil
}

func (s *Store) PutCertificates(values []batch.Certificate) error {
	if len(values) > batch.MaxBundleBatches {
		return errors.New("too many certificates")
	}
	s.objectMu.Lock()
	defer s.objectMu.Unlock()
	group := certificateGroup{Version: 1}
	pending := make(map[core.Hash][]byte)
	size := 0
	for _, c := range values {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		id := c.ID()
		if old, ok := pending[id]; ok {
			if !bytes.Equal(old, raw) {
				return errors.New("conflicting certificate encoding")
			}
			continue
		}
		if old, ok := s.certRecords[id]; ok && bytes.Equal(old, raw) {
			s.mu.Lock()
			s.metrics.ProofWriteCacheHits++
			s.mu.Unlock()
			continue
		}
		size += len(raw)
		if size > maxCertificateGroupBytes {
			return errors.New("certificate group too large")
		}
		pending[id] = raw
		group.Certificates = append(group.Certificates, raw)
	}
	if len(pending) == 0 {
		return nil
	}
	raw, err := json.Marshal(group)
	if err != nil {
		return err
	}
	if len(raw) > maxCertificateGroupBytes {
		return errors.New("certificate group too large")
	}
	if s.certJournal == nil {
		return errors.New("certificate journal unavailable")
	}
	if _, err = s.certJournal.Append(certificateGroupType, raw); err != nil {
		return err
	}
	for id, raw := range pending {
		s.certRecords[id] = raw
	}
	s.mu.Lock()
	s.metrics.ProofWrites += uint64(len(pending))
	s.metrics.ProofBytesWritten += uint64(len(raw))
	s.mu.Unlock()
	return nil
}
