package txindex

import (
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
)

type indexedRecord struct {
	body                            *core.Transaction
	signatureOffset, transferOffset int64
	canonicalPosition               int
	FirstSeenAt                     time.Time
	Status                          Status
	ProposedHeight, FinalizedHeight *uint64
	ProposedBlock, FinalizedBlock   *string
	FailureCode                     string
	durable                         bool
}

func indexRecord(r *Record, durable bool) indexedRecord {
	idx := indexedRecord{
		signatureOffset: r.signatureOffset, transferOffset: r.transferOffset,
		canonicalPosition: r.canonicalPosition, FirstSeenAt: r.FirstSeenAt, Status: r.Status,
		ProposedHeight: r.ProposedHeight, ProposedBlock: r.ProposedBlock,
		FinalizedHeight: r.FinalizedHeight, FinalizedBlock: r.FinalizedBlock,
		FailureCode: r.FailureCode, durable: durable,
	}
	if idx.canonicalPosition == 0 {
		tx := r.Transaction
		idx.body = &tx
	}
	return idx
}

func (idx indexedRecord) expand(id string) Record {
	r := Record{
		TxHash: id, signatureOffset: idx.signatureOffset, transferOffset: idx.transferOffset,
		canonicalPosition: idx.canonicalPosition, FirstSeenAt: idx.FirstSeenAt, Status: idx.Status,
		ProposedHeight: idx.ProposedHeight, ProposedBlock: idx.ProposedBlock,
		FinalizedHeight: idx.FinalizedHeight, FinalizedBlock: idx.FinalizedBlock, FailureCode: idx.FailureCode,
	}
	if idx.body != nil {
		r.Transaction = *idx.body
	}
	return r
}

func (r *Record) detachBlockMetadata() {
	if r.ProposedHeight != nil {
		v := *r.ProposedHeight
		r.ProposedHeight = &v
	}
	if r.FinalizedHeight != nil {
		v := *r.FinalizedHeight
		r.FinalizedHeight = &v
	}
	if r.ProposedBlock != nil {
		v := *r.ProposedBlock
		r.ProposedBlock = &v
	}
	if r.FinalizedBlock != nil {
		v := *r.FinalizedBlock
		r.FinalizedBlock = &v
	}
}
