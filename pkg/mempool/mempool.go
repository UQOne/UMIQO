package mempool

import (
	"bytes"
	"cmp"
	"errors"
	"sort"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/p2p/dataplane"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

var ErrFull = errors.New("mempool full")

type Pool struct {
	mu             sync.Mutex
	limit          int
	items          map[core.Hash]*poolEntry
	earliestExpiry uint64
	spaceChanged   chan struct{}
	reservations   map[core.Hash]uint64
	privacySpent   map[shielded.Field]core.Hash
}

func New(limit int) *Pool {
	return &Pool{limit: limit, items: map[core.Hash]*poolEntry{}, reservations: map[core.Hash]uint64{}, privacySpent: map[shielded.Field]core.Hash{}}
}

func privacyNullifiers(tx core.Transaction) ([2]shielded.Field, error) {
	if shielded.IsBridgeTransaction(tx) {
		o, err := shielded.BridgeFromTransaction(tx)
		return o.Statement.Nullifiers, err
	}
	o, err := shielded.OperationFromTransaction(tx)
	return o.Statement.Nullifiers, err
}

func (p *Pool) Add(tx core.Transaction) error {
	return p.AddForHeight(tx, 0)
}

func (p *Pool) AddForHeight(tx core.Transaction, height uint64) error {
	if err := tx.CheckMessagePolicy(); err != nil {
		return err
	}
	tx = tx.ClonePrivacyPayload()
	id, err := tx.VerifyAndID()
	if err != nil {
		return err
	}
	return p.addIdentifiedBatchAt([]core.Transaction{tx}, []core.Hash{id}, height)
}

func (p *Pool) AddBatch(txs []core.Transaction) error {
	ids := make([]core.Hash, len(txs))
	for i := range txs {
		if err := txs[i].CheckMessagePolicy(); err != nil {
			return err
		}
		id, err := txs[i].VerifyAndID()
		if err != nil {
			return err
		}
		ids[i] = id
	}
	return p.addIdentifiedBatchAt(txs, ids, 0)
}

func (p *Pool) AddCertifiedBundle(value dataplane.VerifiedAdmission) error {
	return p.AddCertifiedBundleForHeight(value, 0)
}

func (p *Pool) AddCertifiedBundleForHeight(value dataplane.VerifiedAdmission, height uint64) error {
	txs, err := value.Transactions()
	if err != nil {
		return err
	}
	return p.addIdentifiedBatchAt(txs, value.TransactionIDs(), height)
}

func (p *Pool) addIdentifiedBatchAt(txs []core.Transaction, ids []core.Hash, height uint64) error {
	if len(txs) != len(ids) {
		return errors.New("mempool transaction identity mismatch")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	reserved := make(map[shielded.Field]core.Hash)
	for i, tx := range txs {
		if err := tx.CheckMessagePolicy(); err != nil {
			return err
		}
		if tx.Kind != core.TxShielded {
			continue
		}
		nullifiers, err := privacyNullifiers(tx)
		if err != nil {
			return err
		}
		for _, nf := range nullifiers {
			if nf == (shielded.Field{}) {
				continue
			}
			if owner, ok := p.privacySpent[nf]; ok && owner != ids[i] {
				return errors.New("private nullifier already reserved")
			}
			if owner, ok := reserved[nf]; ok && owner != ids[i] {
				return errors.New("conflicting private spends in batch")
			}
			reserved[nf] = ids[i]
		}
	}
	newItems := 0
	seen := make(map[core.Hash]bool, len(ids))
	for _, id := range ids {
		if _, exists := p.items[id]; !exists && !seen[id] {
			newItems++
		}
		seen[id] = true
	}
	if len(p.items)+newItems > p.limit {
		return ErrFull
	}
	for i, tx := range txs {
		if len(p.items) == 0 || tx.ValidUntilHeight < p.earliestExpiry {
			p.earliestExpiry = tx.ValidUntilHeight
		}
		p.items[ids[i]] = &poolEntry{Transaction: tx.ClonePrivacyPayload(), id: ids[i]}
		if height > 0 {
			if old, exists := p.reservations[ids[i]]; !exists || height < old {
				p.reservations[ids[i]] = height
			}
		}
	}
	for nf, id := range reserved {
		p.privacySpent[nf] = id
	}
	return nil
}

func (p *Pool) removeLocked(id core.Hash) {
	if tx, ok := p.items[id]; ok && tx.Kind == core.TxShielded {
		if nullifiers, err := privacyNullifiers(tx.Transaction); err == nil {
			for _, nf := range nullifiers {
				if p.privacySpent[nf] == id {
					delete(p.privacySpent, nf)
				}
			}
		}
	}
	if p.spaceChanged != nil && p.items[id] != nil {
		close(p.spaceChanged)
		p.spaceChanged = nil
	}
	delete(p.items, id)
	delete(p.reservations, id)
}

func (p *Pool) Take(limit int) []core.Transaction {
	p.mu.Lock()
	defer p.mu.Unlock()
	all := p.selectLocked(limit)
	for _, tx := range all {
		p.removeLocked(tx.ID())
	}
	return all
}

func (p *Pool) Select(limit int) []core.Transaction {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.selectLocked(limit)
}

func (p *Pool) SelectForHeight(height uint64, limit int) []core.Transaction {
	p.mu.Lock()
	defer p.mu.Unlock()
	all := make([]core.Transaction, 0, len(p.items))
	for id, tx := range p.items {
		if reserved, ok := p.reservations[id]; ok && reserved > height {
			continue
		}
		all = append(all, tx.ClonePrivacyPayload())
	}
	orderTransactions(all)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all
}

func (p *Pool) SelectReservedForHeight(height uint64, limit int) []core.Transaction {
	p.mu.Lock()
	defer p.mu.Unlock()
	all := make([]core.Transaction, 0)
	for id, tx := range p.items {
		if reserved, ok := p.reservations[id]; ok && reserved == height {
			all = append(all, tx.ClonePrivacyPayload())
		}
	}
	orderTransactions(all)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all
}

func (p *Pool) SelectReservedThroughHeight(height uint64, limit int) []core.Transaction {
	p.mu.Lock()
	defer p.mu.Unlock()
	all := make([]core.Transaction, 0)
	for id, tx := range p.items {
		if reserved, ok := p.reservations[id]; ok && reserved <= height {
			all = append(all, tx.ClonePrivacyPayload())
		}
	}
	orderTransactions(all)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all
}

func (p *Pool) selectLocked(limit int) []core.Transaction {
	all := make([]core.Transaction, 0, len(p.items))
	for _, tx := range p.items {
		all = append(all, tx.ClonePrivacyPayload())
	}
	orderTransactions(all)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all
}

func OrderTransactions(txs []core.Transaction) []core.Transaction {
	all := append([]core.Transaction(nil), txs...)
	orderTransactions(all)
	return all
}

func comparePriority(a, b *core.Transaction) int {
	if fee := cmp.Compare(b.Fee, a.Fee); fee != 0 {
		return fee
	}
	if sender := bytes.Compare(a.SenderAccountID, b.SenderAccountID); sender != 0 {
		return sender
	}
	return cmp.Compare(a.Nonce, b.Nonce)
}

func orderTransactions(all []core.Transaction) {
	sort.Slice(all, func(i, j int) bool {
		if priority := comparePriority(&all[i], &all[j]); priority != 0 {
			return priority < 0
		}
		left, right := all[i].ID(), all[j].ID()
		return bytes.Compare(left[:], right[:]) < 0
	})
}

func (p *Pool) RemoveIDs(ids []core.Hash) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range ids {
		p.removeLocked(id)
	}
}

func (p *Pool) Len() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.items) }

func (p *Pool) ContainsBatch(ids []core.Hash) []bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	var present []bool
	for i, id := range ids {
		if _, ok := p.items[id]; ok {
			if present == nil {
				present = make([]bool, len(ids))
			}
			present[i] = true
		}
	}
	return present
}

func (p *Pool) Transaction(id core.Hash) (core.Transaction, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tx, ok := p.items[id]
	if !ok {
		return core.Transaction{}, false
	}
	return tx.ClonePrivacyPayload(), true
}
func (p *Pool) Remove(txs []core.Transaction) {
	if len(txs) == 0 {
		return
	}
	ids := make([]core.Hash, len(txs))
	for i := range txs {
		ids[i] = txs[i].ID()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range ids {
		p.removeLocked(id)
	}
}
