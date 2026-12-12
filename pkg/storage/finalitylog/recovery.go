package finalitylog

import (
	"slices"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
)

type RecoveredTransfers struct {
	Header      core.BlockHeader
	Certificate consensus.Certificate
	IDs         []core.Hash
}

const recoveryLimit = 64 << 20

func (l *Log) rememberTransfers(e Entry) {
	b := e.Block
	if len(b.Transactions) == 0 || l.recoveredBytes >= recoveryLimit {
		return
	}
	for i := range b.Transactions {
		if b.Transactions[i].Kind != core.TxTransfer || b.Transactions[i].FormatVersion != 4 {
			return
		}
	}
	c := e.Certificate
	size := 1024 + len(b.Header.Proposer) + len(c.NetworkID) + len(c.Phase) + len(c.SignerBitmap) + len(b.Transactions)*32
	for _, v := range c.Votes {
		size += 512 + len(v.ValidatorID) + len(v.Signature) + len(v.NetworkID) + len(v.Type)
	}
	if size > recoveryLimit-l.recoveredBytes || b.Verify() != nil {
		return
	}
	ids := make([]core.Hash, len(b.Transactions))
	for i := range b.Transactions {
		ids[i] = b.Transactions[i].ID()
	}
	if l.recovered == nil {
		l.recovered = make(map[uint64]RecoveredTransfers)
	}
	l.recovered[b.Header.Height] = RecoveredTransfers{b.Header, c, ids}
	l.recoveredBytes += size
}

func (l *Log) RecoveredAt(height uint64, offset int64, size int, checksum [32]byte) (RecoveredTransfers, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	r, ok := l.recovered[height]
	if !ok {
		return RecoveredTransfers{}, false
	}
	p := l.entries[height-1]
	if p.offset != offset || p.size != size || p.checksum != checksum || p.hash != r.Certificate.BlockHash {
		return RecoveredTransfers{}, false
	}
	r.IDs = slices.Clone(r.IDs)
	return r, true
}

func (l *Log) ReleaseRecovery() {
	l.mu.Lock()
	l.recovered = nil
	l.recoveredBytes = 0
	l.mu.Unlock()
}
