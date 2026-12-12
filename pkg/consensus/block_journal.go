package consensus

import "encoding/json"

func (entry FinalizedBlock) MarshalJournal() ([]byte, error) {
	raw, err := entry.Block.AppendJournalJSON([]byte(`{"block":`))
	if err != nil {
		return nil, err
	}
	cert, err := json.Marshal(entry.Certificate)
	if err != nil {
		return nil, err
	}
	raw = append(raw, `,"certificate":`...)
	raw = append(raw, cert...)
	return append(raw, '}'), nil
}

func (p Proposal) marshalJournal() ([]byte, error) {
	if len(p.BatchReference) != 0 || p.ValidQC != nil {
		return json.Marshal(p)
	}
	message, err := json.Marshal(p.Message)
	if err != nil {
		return nil, err
	}
	raw := append([]byte(`{"message":`), message...)
	raw = append(raw, `,"block":`...)
	raw, err = p.Block.AppendJournalJSON(raw)
	if err != nil {
		return nil, err
	}
	return append(raw, '}'), nil
}
