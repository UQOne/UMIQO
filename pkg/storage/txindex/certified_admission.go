package txindex

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/p2p/dataplane"
)

type AdmissionRecordV1 struct {
	Version          uint8                   `json:"version"`
	Reference        batch.ProposalReference `json:"reference"`
	ValidatorSetHash core.Hash               `json:"validator_set_hash"`
	TargetHeight     uint64                  `json:"target_height"`
	FirstSeenAt      time.Time               `json:"first_seen_at"`
}

func (r AdmissionRecordV1) validate() error {
	p := r.Reference
	if r.Version != 1 || r.TargetHeight == 0 || p.Version != batch.Version || p.ChainContext == (core.Hash{}) || p.ManifestHash == (core.Hash{}) || p.BundleCertificateID == (core.Hash{}) || r.ValidatorSetHash == (core.Hash{}) || p.DataSlot == 0 || p.DataSlot > r.TargetHeight || p.TotalTransactions == 0 || p.TotalTransactions > batch.MaxBundleTransactions || p.TotalEncodedBytes > batch.MaxBundleBytes || p.TotalExecutionUnits > batch.MaxBundleExecutionUnits || r.FirstSeenAt.IsZero() {
		return errors.New("invalid certified admission record")
	}
	return nil
}

func checkAdmissionArtifact(r AdmissionRecordV1, v dataplane.VerifiedAdmission) error {
	if !v.Complete() || v.Reference() != r.Reference || v.ValidatorSetHash() != r.ValidatorSetHash || v.TransactionCount() != r.Reference.TotalTransactions {
		return errors.New("certified admission artifact binding mismatch")
	}
	return v.CheckContext(r.Reference.ChainContext, r.Reference.Epoch, r.ValidatorSetHash)
}

func (s *Store) bundleRecord(id string, tx core.Transaction, now time.Time) Record {
	idx, ok := s.records[id]
	r := idx.expand(id)
	if !ok {
		r = Record{TxHash: id, Transaction: tx, FirstSeenAt: now}
	}
	r.Status, r.FailureCode = Mempool, ""
	return r
}

func (s *Store) ReceivedCertifiedBundle(v dataplane.VerifiedAdmission, targetHeight uint64) error {
	return s.ReceivedCertifiedBundleMeasured(v, targetHeight, nil)
}

func (s *Store) ReceivedCertifiedBundleMeasured(v dataplane.VerifiedAdmission, targetHeight uint64, measure func(string, func() error) error) error {
	r := AdmissionRecordV1{Version: 1, Reference: v.Reference(), ValidatorSetHash: v.ValidatorSetHash(), TargetHeight: targetHeight, FirstSeenAt: time.Now().UTC()}
	if err := r.validate(); err != nil {
		return err
	}
	if err := checkAdmissionArtifact(r, v); err != nil {
		return err
	}
	txs, err := v.Transactions()
	if err != nil {
		return err
	}
	hashes := v.TransactionIDs()
	if len(hashes) != len(txs) {
		return errors.New("certified transaction ID count mismatch")
	}
	ids := make([]string, len(hashes))
	for i, id := range hashes {
		ids[i] = id.String()
	}
	err = s.updateEncoded(ids, true, func() ([]Record, error) {
		records := make([]Record, 0, len(txs))
		for i, id := range ids {
			previous := s.records[id]
			if previous.Status == Finalized {
				continue
			}
			terminal := previous.Status == Rejected || previous.Status == Expired || previous.Status == Failed
			if !previous.durable || terminal {
				records = append(records, s.bundleRecord(id, txs[i], r.FirstSeenAt))
			}
		}
		return records, nil
	}, func([]Record) ([]byte, error) {
		var raw []byte
		encode := func() error {
			var err error
			raw, err = json.Marshal(journalUpdate{Version: 2, Bundle: &r})
			return err
		}
		var err error
		if measure != nil {
			err = measure("admission_record_encode", encode)
		} else {
			err = encode()
		}
		return raw, err
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	for _, id := range ids {
		if s.records[id].Status != Finalized {
			if old, exists := s.reservationHeights[id]; !exists || targetHeight < old {
				s.reservationHeights[id] = targetHeight
			}
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *Store) SetStatusIDs(hashes []core.Hash, status Status, failure string) error {
	ids := make([]string, len(hashes))
	for i, id := range hashes {
		ids[i] = id.String()
	}
	return s.setStatus(ids, status, failure)
}
