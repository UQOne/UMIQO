package consensus

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/mempool/admissionref"
	"github.com/UQOne/UMIQO/pkg/storage/journal"
)

const (
	proposalJournalPut               = uint16(1)
	proposalJournalPutQC             = uint16(2)
	proposalJournalPrune             = uint16(3)
	proposalJournalPruneQCs          = uint16(4)
	proposalJournalPrepareBlock      = uint16(5)
	proposalJournalPutEnvelope       = uint16(6)
	proposalJournalAdmittedTransfers = uint16(7)
	proposalJournalTransferBodies    = uint16(8)
	proposalJournalKeyedBodies       = uint16(9)
	proposalCheckpointSpan           = uint64(64)
)

type proposalSnapshot struct {
	Proposals map[string]Proposal    `json:"proposals"`
	QCs       map[uint64]Certificate `json:"qcs"`
	Prepared  map[string]core.Block  `json:"prepared,omitempty"`
}

type proposalEnvelope struct {
	Message        Message      `json:"message"`
	ValidQC        *Certificate `json:"valid_qc,omitempty"`
	BatchReference []byte       `json:"batch_reference,omitempty"`
}

type ProposalStore struct {
	bodyOffsets      admissionref.Lookup
	mu               sync.Mutex
	admissionPath    string
	signatureOffsets func([]core.Transaction) []int64
	path             string
	qcPath           string
	proposals        map[string]Proposal
	qcs              map[uint64]Certificate
	prepared         map[string]core.Block
	wal              *journal.Journal
	pendingProposals map[string]bool
	pendingQCs       map[uint64]bool
	cond             *sync.Cond
}

func OpenProposalStore(path string) (*ProposalStore, error) {
	return OpenProposalStoreWithAdmissions(path, "", nil)
}

func OpenProposalStoreWithAdmissions(path, admissionPath string, offsets func([]core.Transaction) []int64) (*ProposalStore, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	s := &ProposalStore{path: abs, admissionPath: admissionPath, signatureOffsets: offsets, qcPath: abs + ".qcs", proposals: map[string]Proposal{}, qcs: map[uint64]Certificate{}, prepared: map[string]core.Block{}, pendingProposals: map[string]bool{}, pendingQCs: map[uint64]bool{}}
	sequence, snapshotRaw, found, err := journal.ReadSnapshot(abs)
	if err != nil {
		return nil, err
	}
	if found {
		var snapshot proposalSnapshot
		if err = json.Unmarshal(snapshotRaw, &snapshot); err != nil {
			return nil, err
		}
		if snapshot.Proposals != nil {
			s.proposals = snapshot.Proposals
		}
		if snapshot.QCs != nil {
			s.qcs = snapshot.QCs
		}
		if snapshot.Prepared != nil {
			s.prepared = snapshot.Prepared
		}
	} else {
		raw, readErr := os.ReadFile(abs)
		if readErr == nil {
			if err = json.Unmarshal(raw, &s.proposals); err != nil {
				return nil, err
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return nil, readErr
		}
		raw, readErr = os.ReadFile(s.qcPath)
		if readErr == nil {
			if err = json.Unmarshal(raw, &s.qcs); err != nil {
				return nil, err
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return nil, readErr
		}
	}
	var records []journal.Record
	s.wal, records, err = journal.Open(abs+".wal", sequence)
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if err = s.applyRecord(record); err != nil {
			return nil, err
		}
	}
	for _, proposal := range s.proposals {
		if proposal.Message.ConsensusVersion != 2 || proposal.Message.ChainContext == ([32]byte{}) || proposal.Message.ValidatorSetHash == ([32]byte{}) {
			return nil, errors.New("incompatible proposal store; proposal-store/v2 required")
		}
	}
	for _, certificate := range s.qcs {
		if certificate.ConsensusVersion != 2 || certificate.ChainContext == ([32]byte{}) || certificate.ValidatorSetHash == ([32]byte{}) {
			return nil, errors.New("incompatible certificate store; certificate-store/v2 required")
		}
	}
	s.cond = sync.NewCond(&s.mu)
	return s, nil
}
func (s *ProposalStore) Put(proposal Proposal) error {
	if err := proposal.Verify(); err != nil {
		return err
	}
	key := fmt.Sprintf("%d/%s", proposal.Message.Round, proposal.Block.Hash().String())
	s.mu.Lock()
	for s.pendingProposals[key] {
		s.cond.Wait()
	}
	if _, ok := s.proposals[key]; ok {
		s.mu.Unlock()
		return nil
	}
	s.pendingProposals[key] = true
	s.mu.Unlock()
	kind, payload, err := s.encodeProposal(proposal)
	if err != nil {
		s.finishProposal(key)
		return err
	}
	_, err = s.wal.AppendCommit(kind, payload, func(uint64) {
		s.mu.Lock()
		s.proposals[key] = proposal
		delete(s.pendingProposals, key)
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	if err != nil {
		s.finishProposal(key)
	}
	return err
}

func (s *ProposalStore) PrepareBlock(block core.Block) error {
	block = clonePreparedBlock(block)
	if err := block.Verify(); err != nil {
		return err
	}
	key := block.Hash().String()
	s.mu.Lock()
	if _, ok := s.prepared[key]; ok {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	payload, err := block.AppendJournalJSON(nil)
	if err != nil {
		return err
	}
	_, err = s.wal.AppendCommit(proposalJournalPrepareBlock, payload, func(uint64) {
		s.mu.Lock()
		s.prepared[key] = block
		s.mu.Unlock()
	})
	return err
}

func (s *ProposalStore) PutPrepared(proposal Proposal) error {
	if len(proposal.BatchReference) != 0 {
		return errors.New("prepared proposal must be expanded before persistence")
	}
	proposal.Message = clonePreparedMessage(proposal.Message)
	proposal.BatchReference = append([]byte(nil), proposal.BatchReference...)
	blockKey := proposal.Block.Hash().String()
	key := fmt.Sprintf("%d/%s", proposal.Message.Round, blockKey)
	s.mu.Lock()
	prepared, ok := s.prepared[blockKey]
	if !ok {
		s.mu.Unlock()
		return errors.New("prepared proposal block is not durable")
	}
	if prepared.Hash() != proposal.Block.Hash() || prepared.Header.TxRoot != proposal.Block.Header.TxRoot || string(prepared.Signature) != string(proposal.Block.Signature) {
		s.mu.Unlock()
		return errors.New("proposal does not match durable prepared block")
	}
	if err := proposal.Message.Verify(); err != nil {
		s.mu.Unlock()
		return err
	}
	if proposal.Message.Type != MessageProposal || proposal.Message.Height != proposal.Block.Header.Height || proposal.Message.BlockHash != proposal.Block.Hash() {
		s.mu.Unlock()
		return errors.New("prepared proposal envelope mismatch")
	}
	if proposal.ValidQC != nil || proposal.Message.ValidQCID != (core.Hash{}) {
		s.mu.Unlock()
		return errors.New("prepared fast path only supports round-zero proposal")
	}
	proposal.Block = prepared
	if _, ok := s.proposals[key]; ok {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	payload, err := json.Marshal(proposalEnvelope{Message: proposal.Message, ValidQC: proposal.ValidQC, BatchReference: proposal.BatchReference})
	if err != nil {
		return err
	}
	_, err = s.wal.AppendCommit(proposalJournalPutEnvelope, payload, func(uint64) {
		s.mu.Lock()
		s.proposals[key] = proposal
		s.mu.Unlock()
	})
	return err
}

func (s *ProposalStore) Remember(proposal Proposal) error {
	if err := proposal.Verify(); err != nil {
		return err
	}
	key := fmt.Sprintf("%d/%s", proposal.Message.Round, proposal.Block.Hash().String())
	s.mu.Lock()
	for s.pendingProposals[key] {
		s.cond.Wait()
	}
	if _, ok := s.proposals[key]; !ok {
		s.proposals[key] = proposal
	}
	s.mu.Unlock()
	return nil
}
func (s *ProposalStore) All() []Proposal {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Proposal, 0, len(s.proposals))
	for _, proposal := range s.proposals {
		if _, prepared := s.prepared[proposal.Block.Hash().String()]; prepared {
			proposal = clonePreparedProposal(proposal)
		}
		out = append(out, proposal)
	}
	return out
}
func (s *ProposalStore) RecoveryProposals(height uint64, limit int) []Proposal {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Proposal, 0)
	for _, proposal := range s.proposals {
		if proposal.Message.Height == height {
			if _, prepared := s.prepared[proposal.Block.Hash().String()]; prepared {
				proposal = clonePreparedProposal(proposal)
			}
			out = append(out, proposal)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Message.Round > out[j].Message.Round })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
func (s *ProposalStore) PutQC(certificate Certificate) error {
	if certificate.ConsensusVersion != 2 || certificate.ChainContext == ([32]byte{}) || certificate.ValidatorSetHash == ([32]byte{}) {
		return errors.New("only consensus/v2 certificates can be persisted")
	}
	if certificate.Phase != MessagePrevote {
		return errors.New("only PREVOTE QC can be persisted as a valid value")
	}
	s.mu.Lock()
	for s.pendingQCs[certificate.Height] {
		s.cond.Wait()
	}
	previous, existed := s.qcs[certificate.Height]
	if existed && previous.Round >= certificate.Round {
		s.mu.Unlock()
		return nil
	}
	s.pendingQCs[certificate.Height] = true
	s.mu.Unlock()
	payload, err := json.Marshal(certificate)
	if err != nil {
		s.finishQC(certificate.Height)
		return err
	}
	_, err = s.wal.AppendCommit(proposalJournalPutQC, payload, func(uint64) {
		s.mu.Lock()
		s.qcs[certificate.Height] = certificate
		delete(s.pendingQCs, certificate.Height)
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	if err != nil {
		s.finishQC(certificate.Height)
	}
	return err
}
func (s *ProposalStore) QC(height uint64) (Certificate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	certificate, ok := s.qcs[height]
	return certificate, ok
}
func (s *ProposalStore) RemoveFinalizedQCs(height uint64) error {
	s.mu.Lock()
	hasQCs := false
	for candidateHeight := range s.qcs {
		if candidateHeight <= height {
			hasQCs = true
			break
		}
	}
	s.mu.Unlock()
	if !hasQCs {
		return nil
	}
	payload, err := json.Marshal(height)
	if err != nil {
		return err
	}
	if _, err = s.wal.AppendCommit(proposalJournalPruneQCs, payload, func(uint64) {
		s.mu.Lock()
		for candidateHeight := range s.qcs {
			if candidateHeight <= height {
				delete(s.qcs, candidateHeight)
			}
		}
		s.mu.Unlock()
	}); err != nil {
		return err
	}
	if height%proposalCheckpointSpan == 0 {
		return s.compact()
	}
	return nil
}
func (s *ProposalStore) RemoveFinalized(height uint64) error {
	s.mu.Lock()
	hasState := false
	for _, proposal := range s.proposals {
		if proposal.Block.Header.Height <= height {
			hasState = true
			break
		}
	}
	if !hasState {
		for candidateHeight := range s.qcs {
			if candidateHeight <= height {
				hasState = true
				break
			}
		}
	}
	s.mu.Unlock()
	if !hasState {
		return nil
	}
	payload, err := json.Marshal(height)
	if err != nil {
		return err
	}
	_, err = s.wal.AppendCommit(proposalJournalPrune, payload, func(uint64) {
		s.mu.Lock()
		for key, proposal := range s.proposals {
			if proposal.Block.Header.Height <= height {
				delete(s.proposals, key)
			}
		}
		for key, block := range s.prepared {
			if block.Header.Height <= height {
				delete(s.prepared, key)
			}
		}
		for candidateHeight := range s.qcs {
			if candidateHeight <= height {
				delete(s.qcs, candidateHeight)
			}
		}
		s.mu.Unlock()
	})
	if err != nil {
		return err
	}
	if height%proposalCheckpointSpan == 0 {
		return s.compact()
	}
	return nil
}

func (s *ProposalStore) finishProposal(key string) {
	s.mu.Lock()
	delete(s.pendingProposals, key)
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *ProposalStore) finishQC(height uint64) {
	s.mu.Lock()
	delete(s.pendingQCs, height)
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *ProposalStore) applyRecord(record journal.Record) error {
	switch record.Type {
	case proposalJournalPut:
		var proposal Proposal
		if err := json.Unmarshal(record.Payload, &proposal); err != nil {
			return err
		}
		key := fmt.Sprintf("%d/%s", proposal.Message.Round, proposal.Block.Hash().String())
		s.proposals[key] = proposal
	case proposalJournalAdmittedTransfers, proposalJournalTransferBodies, proposalJournalKeyedBodies:
		var proposal Proposal
		var err error
		if record.Type != proposalJournalAdmittedTransfers {
			proposal, err = s.restoreTransferBodies(record.Payload, record.Type == proposalJournalKeyedBodies)
		} else {
			proposal, err = s.restoreAdmittedTransfers(record.Payload)
		}
		if err != nil {
			return err
		}
		key := fmt.Sprintf("%d/%s", proposal.Message.Round, proposal.Block.Hash().String())
		s.proposals[key] = proposal
	case proposalJournalPutQC:
		var certificate Certificate
		if err := json.Unmarshal(record.Payload, &certificate); err != nil {
			return err
		}
		s.qcs[certificate.Height] = certificate
	case proposalJournalPrepareBlock:
		var block core.Block
		if err := json.Unmarshal(record.Payload, &block); err != nil {
			return err
		}
		s.prepared[block.Hash().String()] = block
	case proposalJournalPutEnvelope:
		var envelope proposalEnvelope
		if err := json.Unmarshal(record.Payload, &envelope); err != nil {
			return err
		}
		block, ok := s.prepared[envelope.Message.BlockHash.String()]
		if !ok {
			return errors.New("proposal envelope references missing prepared block")
		}
		proposal := Proposal{Message: envelope.Message, Block: block, ValidQC: envelope.ValidQC, BatchReference: envelope.BatchReference}
		key := fmt.Sprintf("%d/%s", proposal.Message.Round, block.Hash().String())
		s.proposals[key] = proposal
	case proposalJournalPrune, proposalJournalPruneQCs:
		var height uint64
		if err := json.Unmarshal(record.Payload, &height); err != nil {
			return err
		}
		if record.Type == proposalJournalPrune {
			for key, proposal := range s.proposals {
				if proposal.Block.Header.Height <= height {
					delete(s.proposals, key)
				}
			}
			for key, block := range s.prepared {
				if block.Header.Height <= height {
					delete(s.prepared, key)
				}
			}
			for candidateHeight := range s.qcs {
				if candidateHeight <= height {
					delete(s.qcs, candidateHeight)
				}
			}
		} else {
			for candidateHeight := range s.qcs {
				if candidateHeight <= height {
					delete(s.qcs, candidateHeight)
				}
			}
		}
	default:
		return fmt.Errorf("unknown proposal journal record type %d", record.Type)
	}
	return nil
}

func (s *ProposalStore) compact() error {
	return s.wal.CompactWith(s.path, func(uint64) ([]byte, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return json.Marshal(proposalSnapshot{Proposals: s.proposals, QCs: s.qcs, Prepared: s.prepared})
	})
}

func (s *ProposalStore) JournalMetrics() journal.Metrics { return s.wal.Metrics() }
