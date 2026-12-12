package finalitylog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/mempool/admissionref"
)

type journalRecord struct {
	KeyedHeader   *core.Block           `json:"admitted_header_v3,omitempty"`
	BodyHeader    *core.Block           `json:"admitted_header_v2,omitempty"`
	BodyOffsets   []int64               `json:"transfer_offsets,omitempty"`
	Block         *core.Block           `json:"block,omitempty"`
	AdmittedBlock *core.Block           `json:"admitted_block_v1,omitempty"`
	Offsets       []int64               `json:"signature_offsets,omitempty"`
	Certificate   consensus.Certificate `json:"certificate"`
}

func admissionFile(finalityPath string) string {
	return filepath.Join(filepath.Dir(finalityPath), "..", "transactions", "index.json.admission.wal")
}

func (l *Log) encode(entry Entry) ([]byte, error) {
	if block, offsets := admissionref.StripBodies(entry.Block, l.bodyOffsets); offsets != nil {
		row := journalRecord{BodyOffsets: offsets, Certificate: entry.Certificate}
		if admissionref.HasKeyedOffsets(offsets) {
			row.KeyedHeader = &block
		} else {
			row.BodyHeader = &block
		}
		return json.Marshal(row)
	}
	block, offsets := admissionref.Strip(entry.Block, l.signatureOffsets)
	if offsets == nil {
		return entry.MarshalJournal()
	}
	return json.Marshal(journalRecord{AdmittedBlock: &block, Offsets: offsets, Certificate: entry.Certificate})
}

func DecodeRecord(raw []byte, finalityPath string, strict bool) (Entry, error) {
	return DecodeRecordWithWorkers(raw, finalityPath, strict, nil)
}

func DecodeRecordWithWorkers(raw []byte, finalityPath string, strict bool, workers *workpool.Pool) (Entry, error) {
	var record journalRecord
	if strict {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&record); err != nil {
			return Entry{}, err
		}
		if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
			return Entry{}, errors.New("extra data in finalized record")
		}
	} else if err := json.Unmarshal(raw, &record); err != nil {
		return Entry{}, err
	}
	if record.KeyedHeader != nil || record.BodyHeader != nil || record.BodyOffsets != nil {
		header := record.BodyHeader
		if record.KeyedHeader != nil {
			if header != nil {
				return Entry{}, errors.New("ambiguous admission header versions")
			}
			header = record.KeyedHeader
		}
		if header == nil || record.Block != nil || record.AdmittedBlock != nil || record.Offsets != nil {
			return Entry{}, errors.New("ambiguous admission body record")
		}
		if err := admissionref.ReadVerifiedBodies(header, record.BodyOffsets, admissionFile(finalityPath), record.KeyedHeader != nil, workers); err != nil {
			return Entry{}, err
		}
		if err := header.Verify(); err != nil {
			return Entry{}, err
		}
		return Entry{Block: *header, Certificate: record.Certificate}, nil
	}
	if record.Block != nil {
		if record.AdmittedBlock != nil || record.Offsets != nil {
			return Entry{}, errors.New("ambiguous finalized block representation")
		}
		return Entry{Block: *record.Block, Certificate: record.Certificate}, nil
	}
	if record.AdmittedBlock == nil {
		if record.Offsets != nil {
			return Entry{}, errors.New("admission offsets without a finalized block")
		}
		return Entry{Certificate: record.Certificate}, nil
	}
	admissionPath := admissionFile(finalityPath)
	if err := admissionref.Restore(record.AdmittedBlock, record.Offsets, admissionPath); err != nil {
		return Entry{}, err
	}
	if err := record.AdmittedBlock.Verify(); err != nil {
		return Entry{}, fmt.Errorf("finalized block reference: %w", err)
	}
	return Entry{Block: *record.AdmittedBlock, Certificate: record.Certificate}, nil
}
