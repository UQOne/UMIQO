package mempool

import (
	"bytes"
	"cmp"
	"container/heap"
	"encoding/base64"
	"math"
	"slices"

	"github.com/UQOne/UMIQO/pkg/compact"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type poolEntry struct {
	core.Transaction
	id core.Hash
}

func (p *Pool) RemoveExpired(height uint64) []core.Hash {
	p.mu.Lock()
	defer p.mu.Unlock()
	if height <= p.earliestExpiry {
		return nil
	}
	p.earliestExpiry = math.MaxUint64
	var expired []core.Hash
	for id, entry := range p.items {
		if entry.ValidUntilHeight < height {
			p.removeLocked(id)
			expired = append(expired, id)
		} else {
			p.earliestExpiry = min(p.earliestExpiry, entry.ValidUntilHeight)
		}
	}
	return expired
}

type ProposalSnapshot struct {
	entries        proposalHeap
	heapReady      bool
	ordered        bool
	ShieldedOnly   bool
	MixedKinds     bool
	MinBytes       int
	MinBinaryBytes int
	MinUnits       uint64
}

func (p *Pool) ProposalSnapshot(height uint64) *ProposalSnapshot {
	return p.proposalSnapshot(height, nil)
}

func (p *Pool) PublicChildSnapshot(parent core.Block) *ProposalSnapshot {
	spent := make(map[string]uint64)
	for _, tx := range parent.Transactions {
		if tx.Kind != core.TxTransfer {
			return nil
		}
		key := string(tx.SenderAccountID)
		spent[key] = max(spent[key], tx.Nonce)
	}
	return p.proposalSnapshot(parent.Header.Height+1, spent)
}

func (p *Pool) proposalSnapshot(height uint64, spent map[string]uint64) *ProposalSnapshot {
	p.mu.Lock()
	if spent != nil && len(p.reservations) != 0 {
		p.mu.Unlock()
		return nil
	}
	s := &ProposalSnapshot{ShieldedOnly: true, entries: make(proposalHeap, 0, len(p.items)), MinBytes: math.MaxInt, MinBinaryBytes: math.MaxInt, MinUnits: math.MaxUint64}
	for id, entry := range p.items {
		if p.reservations[id] > height {
			continue
		}
		if spent != nil {
			if entry.Kind != core.TxTransfer {
				p.mu.Unlock()
				return nil
			}
			if nonce, ok := spent[string(entry.SenderAccountID)]; ok && entry.Nonce <= nonce {
				continue
			}
			if entry.ValidUntilHeight < height {
				continue
			}
		}
		s.entries = append(s.entries, entry)
		if entry.Kind != core.TxTransfer {
			s.MixedKinds = true
		}
		jsonMin := 1 + base64.StdEncoding.EncodedLen(len(entry.Signature))
		binaryMin := 80 + len(entry.Signature)
		if entry.Kind == core.TxShielded && entry.Shielded != nil {
			payload := entry.Shielded
			jsonMin += base64.StdEncoding.EncodedLen(len(payload.Proof)) + base64.StdEncoding.EncodedLen(len(payload.Operation))
			binaryMin += 8 + len(payload.Operation) + len(payload.Proof)
			if len(payload.Proof) >= compact.ProofSavings && bytes.HasPrefix(payload.Proof, []byte(core.UnifiedProofMagic)) {
				binaryMin -= compact.ProofSavings
			}
		} else {
			s.ShieldedOnly = false
			if entry.Kind == core.TxTransfer && len(entry.Signature) == signing.HybridSignatureSize {
				binaryMin -= compact.KeySize
			}
		}
		s.MinBytes = min(s.MinBytes, jsonMin)
		s.MinBinaryBytes = min(s.MinBinaryBytes, binaryMin)
		s.MinUnits = min(s.MinUnits, entry.MaxExecutionUnits)
	}
	p.mu.Unlock()
	return s
}

func (s *ProposalSnapshot) Len() int { return len(s.entries) }

func (s *ProposalSnapshot) AppendTo(dst []core.Transaction, n int) []core.Transaction {
	count := min(n, len(s.entries))
	if count <= 0 {
		return dst
	}
	dst = slices.Grow(dst, count)
	if !s.heapReady && !s.ordered {
		if !s.MixedKinds && count >= (len(s.entries)+7)/8 && s.orderNativeSenders() {
			s.ordered = true
		} else if count >= (len(s.entries)+1)/2 {
			slices.SortFunc(s.entries, compareEntries)
			s.ordered = true
		} else {
			heap.Init(&s.entries)
			s.heapReady = true
		}
	}
	if s.ordered {
		for _, entry := range s.entries[:count] {
			dst = append(dst, entry.ClonePrivacyPayload())
		}
		clear(s.entries[:count])
		s.entries = s.entries[count:]
		return dst
	}
	for range count {
		entry := heap.Pop(&s.entries).(*poolEntry)
		dst = append(dst, entry.ClonePrivacyPayload())
	}
	return dst
}

func (s *ProposalSnapshot) orderNativeSenders() bool {
	const buckets = 256
	if len(s.entries) < 1024 || len(s.entries[0].SenderAccountID) != core.AccountIDSize {
		return false
	}
	tag, fee := s.entries[0].SenderAccountID[0], s.entries[0].Fee
	var counts [buckets]int
	largest := 0
	for _, entry := range s.entries {
		owner := entry.SenderAccountID
		if entry.Kind != core.TxTransfer || entry.Fee != fee || len(owner) != core.AccountIDSize || owner[0] != tag {
			return false
		}
		counts[owner[1]]++
		largest = max(largest, counts[owner[1]])
	}
	if largest > len(s.entries)/2 {
		return false
	}
	var next [buckets]int
	for i := 1; i < buckets; i++ {
		next[i] = next[i-1] + counts[i-1]
	}
	ordered := make(proposalHeap, len(s.entries))
	for _, entry := range s.entries {
		bucket := entry.SenderAccountID[1]
		ordered[next[bucket]] = entry
		next[bucket]++
	}
	start := 0
	for _, end := range next {
		group := ordered[start:end]
		if len(group) > 1 {
			same := true
			for _, entry := range group[1:] {
				if !bytes.Equal(group[0].SenderAccountID, entry.SenderAccountID) {
					same = false
					break
				}
			}
			if same {
				slices.SortFunc(group, func(a, b *poolEntry) int {
					if n := cmp.Compare(a.Nonce, b.Nonce); n != 0 {
						return n
					}
					return bytes.Compare(a.id[:], b.id[:])
				})
			} else {
				slices.SortFunc(group, compareEntries)
			}
		}
		start = end
	}
	s.entries = ordered
	return true
}

type proposalHeap []*poolEntry

func (h proposalHeap) Len() int { return len(h) }
func (h proposalHeap) Less(i, j int) bool {
	return compareEntries(h[i], h[j]) < 0
}

func compareEntries(a, b *poolEntry) int {
	if priority := comparePriority(&a.Transaction, &b.Transaction); priority != 0 {
		return priority
	}
	return bytes.Compare(a.id[:], b.id[:])
}
func (h proposalHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *proposalHeap) Push(x any)   { *h = append(*h, x.(*poolEntry)) }
func (h *proposalHeap) Pop() any {
	a := *h
	last := len(a) - 1
	e := a[last]
	a[last] = nil
	*h = a[:last]
	return e
}

func (p *Pool) SpaceChanged(limit int) <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.items) < limit {
		return nil
	}
	if p.spaceChanged == nil {
		p.spaceChanged = make(chan struct{})
	}
	return p.spaceChanged
}
