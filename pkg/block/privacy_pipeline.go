package block

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

var ErrPrivacyBusy = errors.New("privacy verification capacity exhausted; retry later")

const privacyCacheEntries = 512

type privacyPipeline struct {
	admission, consensus                      chan *shielded.Verifier
	tickets                                   chan struct{}
	group                                     *workpool.Pool
	mu                                        sync.Mutex
	cache                                     map[core.Hash]shielded.VerifiedOperation
	order                                     [privacyCacheEntries]core.Hash
	cursor                                    int
	checks, hits, rejected, active, maxActive atomic.Uint64
}
type PrivacyVerificationStats struct {
	WorkersPerLane int    `json:"workers_per_lane"`
	Checks         uint64 `json:"proof_checks"`
	CacheHits      uint64 `json:"cache_hits"`
	BusyRejections uint64 `json:"busy_rejections"`
	Active         uint64 `json:"active"`
	MaxActive      uint64 `json:"max_active"`
}

func newPrivacyPipeline(raw []byte, pin, chain core.Hash, workers int, circuit string) (*privacyPipeline, error) {
	if workers == 0 {
		workers = 2
	}
	if workers < 1 || workers > 8 {
		return nil, errors.New("privacy workers must be 1..8 per lane")
	}
	group, _ := workpool.New(workers)
	p := &privacyPipeline{admission: make(chan *shielded.Verifier, workers), consensus: make(chan *shielded.Verifier, workers), tickets: make(chan struct{}, 2*workers), cache: make(map[core.Hash]shielded.VerifiedOperation), group: group}
	for _, lane := range []chan *shielded.Verifier{p.admission, p.consensus} {
		for i := 0; i < workers; i++ {
			v, err := shielded.LoadPaymentVerifier(raw, pin, chain, circuit)
			if err != nil {
				return nil, err
			}
			lane <- v
		}
	}
	return p, nil
}
func (p *privacyPipeline) verify(tx core.Transaction, height uint64, admission bool) (shielded.VerifiedOperation, error) {
	id := tx.ID()
	p.mu.Lock()
	cached, ok := p.cache[id]
	p.mu.Unlock()
	if ok {
		p.hits.Add(1)
		return cached, nil
	}
	lane := p.consensus
	if admission {
		select {
		case p.tickets <- struct{}{}:
			defer func() { <-p.tickets }()
		default:
			p.rejected.Add(1)
			return shielded.VerifiedOperation{}, ErrPrivacyBusy
		}
		lane = p.admission
	}
	v := <-lane
	defer func() { lane <- v }()
	p.mu.Lock()
	cached, ok = p.cache[id]
	p.mu.Unlock()
	if ok {
		p.hits.Add(1)
		return cached, nil
	}
	active := p.active.Add(1)
	defer p.active.Add(^uint64(0))
	for {
		old := p.maxActive.Load()
		if active <= old || p.maxActive.CompareAndSwap(old, active) {
			break
		}
	}
	p.checks.Add(1)
	token, err := v.VerifyTransaction(tx, height)
	if err != nil {
		return shielded.VerifiedOperation{}, err
	}
	p.mu.Lock()
	if _, exists := p.cache[id]; !exists {
		delete(p.cache, p.order[p.cursor])
		p.order[p.cursor] = id
		p.cursor = (p.cursor + 1) % privacyCacheEntries
		p.cache[id] = token
	}
	p.mu.Unlock()
	return token, nil
}
func (e *Engine) ConfigurePrivacyWorkers(workers int) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if workers < 1 || workers > 8 || e.privacy != nil {
		return errors.New("privacy workers require 1..8 and pre-activation configuration")
	}
	e.privacyWorkers = workers
	return nil
}
func (e *Engine) PrivacyVerificationStats() PrivacyVerificationStats {
	e.mu.Lock()
	p := e.privacy
	e.mu.Unlock()
	if p == nil {
		return PrivacyVerificationStats{}
	}
	v := p.pipeline
	return PrivacyVerificationStats{WorkersPerLane: cap(v.admission), Checks: v.checks.Load(), CacheHits: v.hits.Load(), BusyRejections: v.rejected.Load(), Active: v.active.Load(), MaxActive: v.maxActive.Load()}
}

func (e *Engine) privacyProofsLocked(txs []core.Transaction, height uint64) (map[int]shielded.VerifiedOperation, error) {
	var indices []int
	for i, tx := range txs {
		if tx.Kind == core.TxTransfer && !e.acceptsNative(tx) {
			return nil, ErrUnifiedTransfer
		}
		if tx.Kind == core.TxShielded {
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		return nil, nil
	}
	if e.privacy == nil || height < e.privacy.activation {
		return nil, ErrPrivacyInactive
	}
	tokens := make([]shielded.VerifiedOperation, len(indices))
	err := e.privacy.pipeline.group.Run(len(indices), func(j int) error {
		var err error
		tokens[j], err = e.verifyPrivacyLocked(txs[indices[j]], height)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make(map[int]shielded.VerifiedOperation, len(indices))
	for j, i := range indices {
		out[i] = tokens[j]
	}
	return out, nil
}
