package consensus

import (
	"encoding/json"

	"github.com/UQOne/UMIQO/pkg/mempool/admissionref"
)

type admittedBodyProposal struct {
	Proposal Proposal `json:"proposal"`
	Offsets  []int64  `json:"transfer_offsets"`
}

func (s *ProposalStore) SetBodyLookup(lookup admissionref.Lookup) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodyOffsets = lookup
}

func (s *ProposalStore) restoreTransferBodies(raw []byte, keyed bool) (Proposal, error) {
	var record admittedBodyProposal
	if err := json.Unmarshal(raw, &record); err != nil {
		return Proposal{}, err
	}
	restore := admissionref.RestoreBodies
	if keyed {
		restore = admissionref.RestoreKeyedBodies
	}
	if err := restore(&record.Proposal.Block, record.Offsets, s.admissionPath); err != nil {
		return Proposal{}, err
	}
	if err := record.Proposal.Verify(); err != nil {
		return Proposal{}, err
	}
	return record.Proposal, nil
}

type admittedTransferProposal struct {
	Proposal Proposal `json:"proposal"`
	Offsets  []int64  `json:"signature_offsets"`
}

func (s *ProposalStore) encodeProposal(p Proposal) (uint16, []byte, error) {
	if s.admissionPath != "" {
		s.mu.Lock()
		lookup := s.bodyOffsets
		s.mu.Unlock()
		if block, offsets := admissionref.StripBodies(p.Block, lookup); offsets != nil {
			p.Block = block
			raw, err := json.Marshal(admittedBodyProposal{p, offsets})
			if admissionref.HasKeyedOffsets(offsets) {
				return proposalJournalKeyedBodies, raw, err
			}
			return proposalJournalTransferBodies, raw, err
		}
		block, offsets := admissionref.Strip(p.Block, s.signatureOffsets)
		if offsets != nil {
			p.Block = block
			raw, err := json.Marshal(admittedTransferProposal{p, offsets})
			return proposalJournalAdmittedTransfers, raw, err
		}
	}
	raw, err := p.marshalJournal()
	return proposalJournalPut, raw, err
}

func (s *ProposalStore) restoreAdmittedTransfers(raw []byte) (Proposal, error) {
	var record admittedTransferProposal
	if err := json.Unmarshal(raw, &record); err != nil {
		return Proposal{}, err
	}
	if err := admissionref.Restore(&record.Proposal.Block, record.Offsets, s.admissionPath); err != nil {
		return Proposal{}, err
	}
	if err := record.Proposal.Verify(); err != nil {
		return Proposal{}, err
	}
	return record.Proposal, nil
}
