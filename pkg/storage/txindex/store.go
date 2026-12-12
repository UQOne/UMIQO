package txindex

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/mempool/admissionref"
	"github.com/UQOne/UMIQO/pkg/p2p/dataplane"
	"github.com/UQOne/UMIQO/pkg/storage"
)

type Status string

const (
	Received  Status = "RECEIVED"
	Mempool   Status = "MEMPOOL"
	Proposed  Status = "PROPOSED"
	InBlock   Status = "IN_BLOCK"
	Finalized Status = "FINALIZED"
	Rejected  Status = "REJECTED"
	Expired   Status = "EXPIRED"
	Failed    Status = "FAILED"
)

type Record struct {
	transferOffset    int64
	signatureOffset   int64
	canonicalPosition int
	TxHash            string           `json:"tx_hash"`
	Transaction       core.Transaction `json:"transaction"`
	FirstSeenAt       time.Time        `json:"first_seen_at"`
	Status            Status           `json:"status"`
	ProposedHeight    *uint64          `json:"proposed_height,omitempty"`
	ProposedBlock     *string          `json:"proposed_block,omitempty"`
	FinalizedHeight   *uint64          `json:"finalized_height,omitempty"`
	FinalizedBlock    *string          `json:"finalized_block,omitempty"`
	FailureCode       string           `json:"failure_code,omitempty"`
}

type Store struct {
	keyLocations       walKeyLocations
	chain              storage.Adapter
	mu                 sync.RWMutex
	records            map[string]indexedRecord
	reservationHeights map[string]uint64
	pending            map[string]chan struct{}
	journal            *admissionJournal
	closed             bool
}

type journalUpdate struct {
	Version uint8              `json:"version"`
	Records []Record           `json:"records,omitempty"`
	Bundle  *AdmissionRecordV1 `json:"bundle,omitempty"`
}

func Open(path string) (*Store, error) {
	return OpenWithBundleResolver(path, nil)
}

func OpenWithBundleResolver(path string, resolve func(AdmissionRecordV1) (dataplane.VerifiedAdmission, error)) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	s := &Store{records: map[string]indexedRecord{}, reservationHeights: map[string]uint64{}, pending: map[string]chan struct{}{}}
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(raw) > 0 {
		var legacy map[string]Record
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return nil, errors.New("invalid legacy transaction lifecycle index")
		}
		for id, record := range legacy {
			s.records[id] = indexRecord(&record, true)
		}
	}
	walPath := path + ".admission.wal"
	var keyFile *os.File
	defer func() {
		if keyFile != nil {
			_ = keyFile.Close()
		}
	}()
	var keys admissionref.KeyReader
	var nextRecord int64
	s.journal, err = openJournal(walPath, func(payload []byte) error {
		offset := nextRecord + admissionJournalHeaderBytes
		nextRecord = offset + int64(len(payload)) + admissionJournalTrailerBytes
		var update journalUpdate
		if len(payload) >= 4 && string(payload[:4]) == keyedRecordMagic {
			if keyFile == nil {
				f, openErr := os.Open(walPath)
				if openErr != nil {
					return openErr
				}
				keyFile, keys.File = f, f
			}
			if err := decodeReceivedRows(payload, &update, offset, &keys); err != nil {
				return err
			}
		} else if err := decodeJournalUpdate(payload, &update); err != nil {
			return err
		}
		if update.Version == 2 {
			if update.Bundle == nil || len(update.Records) != 0 || resolve == nil {
				return errors.New("certified admission requires complete bundle resolver")
			}
			if err := update.Bundle.validate(); err != nil {
				return err
			}
			artifact, err := resolve(*update.Bundle)
			if err != nil {
				return err
			}
			if err := checkAdmissionArtifact(*update.Bundle, artifact); err != nil {
				return err
			}
			txs, err := artifact.Transactions()
			if err != nil {
				return err
			}
			ids := artifact.TransactionIDs()
			for i, tx := range txs {
				id := ids[i].String()
				record := s.bundleRecord(id, tx, update.Bundle.FirstSeenAt)
				s.install(record, true)
				if s.records[id].Status != Finalized {
					if old, exists := s.reservationHeights[id]; !exists || update.Bundle.TargetHeight < old {
						s.reservationHeights[id] = update.Bundle.TargetHeight
					}
				}
			}
			return nil
		}
		if update.Version != 1 || len(update.Records) == 0 || update.Bundle != nil {
			return errors.New("invalid admission journal update")
		}
		for _, record := range update.Records {
			if record.TxHash != record.Transaction.ID().String() || !validStatus(record.Status) {
				return errors.New("invalid admission journal record")
			}
			s.install(record, true)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) ReservationHeight(id core.Hash) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.reservationHeights[id.String()]
}

func validStatus(status Status) bool {
	switch status {
	case Received, Mempool, Proposed, InBlock, Finalized, Rejected, Expired, Failed:
		return true
	}
	return false
}

func (s *Store) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.journal.Close()
}

func (s *Store) AdmissionMetrics() AdmissionJournalStats { return s.journal.Stats() }

func (s *Store) FinalizedMask(ids []core.Hash) []bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var finalized []bool
	for i, id := range ids {
		if s.records[id.String()].Status == Finalized {
			if finalized == nil {
				finalized = make([]bool, len(ids))
			}
			finalized[i] = true
		}
	}
	return finalized
}

func (s *Store) Lifecycle(id core.Hash) (Record, bool) {
	s.mu.RLock()
	key := id.String()
	idx, ok := s.records[key]
	s.mu.RUnlock()
	if !ok {
		return Record{}, false
	}
	idx.body = nil
	record := idx.expand(key)
	record.detachBlockMetadata()
	return record, true
}

func (s *Store) Get(id core.Hash) (Record, bool) {
	record, ok, err := s.Lookup(id)
	return record, ok && err == nil
}

func (s *Store) Lookup(id core.Hash) (Record, bool, error) {
	s.mu.RLock()
	key := id.String()
	idx, ok := s.records[key]
	chain := s.chain
	s.mu.RUnlock()
	if !ok {
		return Record{}, false, nil
	}
	record := idx.expand(key)
	record.detachBlockMetadata()
	if record.canonicalPosition == 0 {
		return record, ok, nil
	}
	b, err := chain.Block(*record.FinalizedHeight)
	if err != nil {
		return Record{}, true, err
	}
	i := record.canonicalPosition - 1
	if b.Header.Height != *record.FinalizedHeight || b.Hash().String() != *record.FinalizedBlock ||
		i >= len(b.Transactions) || b.Transactions[i].ID() != id {
		return Record{}, true, errors.New("finalized transaction index disagrees with canonical block")
	}
	record.Transaction = b.Transactions[i]
	record.canonicalPosition = 0
	return record, true, nil
}

func (s *Store) install(record Record, durable bool) {
	previous, exists := s.records[record.TxHash]
	if exists {
		if durable && !previous.durable {
			previous.durable = true
			s.records[record.TxHash] = previous
		}
		if previous.Status == Finalized {
			delete(s.reservationHeights, record.TxHash)
			return
		}
		if record.Status == Received {
			return
		}
		if record.Status == Mempool && (previous.Status == Proposed || previous.Status == InBlock) {
			return
		}
	}
	s.records[record.TxHash] = indexRecord(&record, durable || previous.durable)
	if record.Status == Finalized || record.Status == Rejected || record.Status == Expired || record.Status == Failed {
		delete(s.reservationHeights, record.TxHash)
	}
}

func (s *Store) update(ids []string, durable bool, prepare func() ([]Record, error)) error {
	return s.updateEncoded(ids, durable, prepare, func(records []Record) ([]byte, error) {
		return json.Marshal(journalUpdate{Version: 1, Records: records})
	})
}

func (s *Store) updateEncoded(ids []string, durable bool, prepare func() ([]Record, error), encode func([]Record) ([]byte, error)) error {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return errors.New("transaction index closed")
		}
		var wait chan struct{}
		for _, id := range ids {
			if wait = s.pending[id]; wait != nil {
				break
			}
		}
		if wait != nil {
			s.mu.Unlock()
			<-wait
			continue
		}
		records, err := prepare()
		if err != nil || len(records) == 0 {
			s.mu.Unlock()
			return err
		}
		if !durable {
			for _, record := range records {
				previous := s.records[record.TxHash]
				if previous.Status == Rejected || previous.Status == Expired || previous.Status == Failed {
					durable = true
					break
				}
			}
		}
		if !durable {
			for _, record := range records {
				s.install(record, false)
			}
			s.mu.Unlock()
			return nil
		}
		done := make(chan struct{})
		for _, id := range ids {
			s.pending[id] = done
		}
		s.mu.Unlock()
		raw, err := encode(records)
		if err == nil {
			var offset int64
			offset, err = s.journal.appendAt(raw, true)
			if err == nil {
				indexSignatureOffsets(records, raw, offset)
				if len(raw) >= 4 && string(raw[:4]) == fixedRecordMagic {
					s.keyLocations.remember(records)
				}
			}
			releaseReceivedBuffer(raw)
		}
		s.mu.Lock()
		if err == nil {
			for _, record := range records {
				s.install(record, true)
			}
		}
		for _, id := range ids {
			delete(s.pending, id)
		}
		close(done)
		s.mu.Unlock()
		return err
	}
}

func (s *Store) Received(tx core.Transaction) error { return s.ReceivedBatch([]core.Transaction{tx}) }

func (s *Store) ReceivedBatch(txs []core.Transaction) error {
	ids := transactionKeys(txs)
	return s.updateEncoded(ids, true, func() ([]Record, error) {
		now := time.Now().UTC()
		records := make([]Record, 0, len(txs))
		seen := make(map[string]bool, len(txs))
		for i, tx := range txs {
			if current := s.records[ids[i]]; !current.durable && current.Status != Finalized && !seen[ids[i]] {
				records = append(records, Record{TxHash: ids[i], Transaction: tx, FirstSeenAt: now, Status: Received})
				seen[ids[i]] = true
			}
		}
		return records, nil
	}, func(records []Record) ([]byte, error) { return encodeReceivedWithKeys(records, &s.keyLocations) })
}

func (s *Store) SetStatus(id core.Hash, status Status, failure string) error {
	return s.setStatus([]string{id.String()}, status, failure)
}

func transactionKeys(txs []core.Transaction) []string {
	ids := make([]string, len(txs))
	for i := range txs {
		_, ids[i] = txs[i].IndexIdentity()
	}
	return ids
}

func (s *Store) SetStatusBatch(txs []core.Transaction, status Status, failure string) error {
	return s.setStatus(transactionKeys(txs), status, failure)
}

func (s *Store) RejectReceivedBatch(txs []core.Transaction, failure string) error {
	ids := transactionKeys(txs)
	return s.update(ids, true, func() ([]Record, error) {
		var rejected []Record
		for _, id := range ids {
			if current := s.records[id]; current.Status == Received {
				record := current.expand(id)
				record.Status, record.FailureCode = Rejected, failure
				rejected = append(rejected, record)
			}
		}
		return rejected, nil
	})
}

func (s *Store) setStatus(ids []string, status Status, failure string) error {
	if !validStatus(status) {
		return errors.New("invalid transaction status")
	}
	if status == Mempool && failure == "" && s.projectMempool(ids) {
		return nil
	}
	return s.update(ids, status != Mempool, func() ([]Record, error) {
		records := make([]Record, 0, len(ids))
		for _, id := range ids {
			current, exists := s.records[id]
			if !exists {
				return nil, storage.ErrNotFound
			}
			if current.Status == Finalized || (current.Status == status && current.FailureCode == failure) {
				continue
			}
			record := current.expand(id)
			record.Status, record.FailureCode = status, failure
			records = append(records, record)
		}
		return records, nil
	})
}

func (s *Store) projectMempool(ids []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	for _, id := range ids {
		idx := s.records[id]
		if s.pending[id] != nil || !idx.durable {
			return false
		}
		switch idx.Status {
		case Received, Mempool, Proposed, InBlock, Finalized:
		default:
			return false
		}
	}
	for _, id := range ids {
		idx := s.records[id]
		if idx.Status == Received || (idx.Status == Mempool && idx.FailureCode != "") {
			idx.Status, idx.FailureCode = Mempool, ""
			s.records[id] = idx
		}
	}
	return true
}

func blockRecords(b core.Block, ids []string, status Status, current map[string]indexedRecord) []Record {
	hash := b.Hash().String()
	records := make([]Record, 0, len(b.Transactions))
	height := b.Header.Height
	for i, tx := range b.Transactions {
		id := ids[i]
		idx, exists := current[id]
		record := idx.expand(id)
		if !exists {
			record = Record{TxHash: id, Transaction: tx, FirstSeenAt: time.Now().UTC()}
		}
		record.Transaction, record.canonicalPosition = tx, 0
		if status == Finalized {
			record.Status, record.FinalizedHeight, record.FinalizedBlock = Finalized, &height, &hash
			record.FailureCode = ""
		} else {
			record.Status, record.ProposedHeight, record.ProposedBlock = status, &height, &hash
		}
		records = append(records, record)
	}
	return records
}

func (s *Store) MarkBlock(b core.Block, status Status) error {
	if status != Proposed && status != InBlock && status != Finalized {
		return errors.New("invalid block transaction status")
	}
	ids := transactionKeys(b.Transactions)
	return s.update(ids, true, func() ([]Record, error) { return blockRecords(b, ids, status, s.records), nil })
}

func (s *Store) MarkBlockDerived(b core.Block, status Status) {
	s.markBlockDerived(b, transactionKeys(b.Transactions), status, false)
}

func (s *Store) MarkCanonicalBlock(b core.Block) []core.Hash {
	s.mu.RLock()
	file, ok := s.chain.(*storage.File)
	s.mu.RUnlock()
	if ok {
		canonical, hashes, keys := file.FinalizedIndex(b.Header.Height, b.Hash())
		if hashes != nil {
			s.markBlockDerived(canonical, keys, Finalized, true)
			return hashes
		}
	}
	hashes := make([]core.Hash, len(b.Transactions))
	ids := make([]string, len(hashes))
	for i := range b.Transactions {
		hashes[i], ids[i] = b.Transactions[i].IndexIdentity()
	}
	s.markBlockDerived(b, ids, Finalized, true)
	return hashes
}

func (s *Store) markBlockDerived(b core.Block, ids []string, status Status, canonical bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.projectBlock(b, ids, status, canonical, false)
}

func (s *Store) projectBlock(b core.Block, ids []string, status Status, canonical, rebuild bool) {
	s.projectIdentities(b, ids, status, canonical, rebuild, false)
}

func (s *Store) projectIdentities(b core.Block, ids []string, status Status, canonical, rebuild, transfersOnly bool) {
	height, hash := b.Header.Height, b.Hash().String()
	now := time.Now().UTC()
	for i, id := range ids {
		idx, ok := s.records[id]
		if !rebuild && (idx.Status == Finalized || (status == Proposed && idx.Status == InBlock && idx.ProposedBlock != nil && *idx.ProposedBlock == hash)) {
			continue
		}
		if !ok {
			idx.FirstSeenAt = now
		}
		idx.Status = status
		if status == Finalized {
			idx.FinalizedHeight, idx.FinalizedBlock = &height, &hash
			idx.FailureCode = ""
			delete(s.reservationHeights, id)
		} else {
			idx.ProposedHeight, idx.ProposedBlock = &height, &hash
		}
		if transfersOnly || canonical && s.chain != nil && b.Transactions[i].Kind == core.TxTransfer && b.Transactions[i].FormatVersion == 4 {
			idx.body, idx.canonicalPosition = nil, i+1
		} else {
			body := b.Transactions[i]
			idx.body, idx.canonicalPosition = &body, 0
		}
		s.records[id] = idx
	}
}

func (s *Store) Reconcile(chain storage.Adapter) ([]core.Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chain = chain
	for height := uint64(1); height <= chain.Height(); height++ {
		if file, ok := chain.(*storage.File); ok {
			if r, found := file.RecoveredTransfers(height, nil); found {
				keys := make([]string, len(r.IDs))
				for i, id := range r.IDs {
					keys[i] = id.String()
				}
				s.projectIdentities(core.Block{Header: r.Header}, keys, Finalized, true, true, true)
				continue
			}
		}
		b, err := chain.Block(height)
		if err != nil {
			return nil, err
		}
		s.projectBlock(b, transactionKeys(b.Transactions), Finalized, true, true)
	}
	var ids []string
	for id, record := range s.records {
		switch record.Status {
		case Received, Mempool, Proposed, InBlock:
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	pending := []core.Transaction{}
	for _, id := range ids {
		record := s.records[id]
		record.Status, record.ProposedHeight, record.ProposedBlock = Mempool, nil, nil
		s.records[id] = record
		pending = append(pending, *record.body)
	}
	return pending, nil
}
