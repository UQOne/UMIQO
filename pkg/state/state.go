package state

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/apps"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/state/persistent"
)

var ErrNonce = errors.New("invalid account nonce")
var ErrNullifierSpent = errors.New("private nullifier already spent")
var ErrInsufficientBalance = errors.New("insufficient UMIQ balance")
var ErrBalanceOverflow = errors.New("UMIQ balance overflow")

type NativeBalanceObject struct {
	Owner   string `json:"owner"`
	AssetID string `json:"asset_id"`
	Amount  uint64 `json:"amount"`
	Version uint64 `json:"version"`
}

type GenesisAllocation struct {
	Owner  []byte
	Amount uint64
}

type Store struct {
	index               stateIndex
	staking             *stakingLedger
	apps                map[string]apps.Record
	mu                  sync.RWMutex
	values              map[string]int64
	nonces              map[string]uint64
	nullifiers          persistent.Set
	commitments         persistent.Set
	shieldedTree        *sharedPrivacyTree
	privacyAnchors      []PrivacyAnchor
	shieldedCiphertexts persistent.Vector[[]byte]
	shieldedNullifiers  persistent.Set
	shieldedPool        uint64
	accountBindings     map[string]string
	executions          map[core.Hash]struct{}
	balances            map[string]NativeBalanceObject
	totalSupply         uint64
	epoch               EpochState
	validatorSets       map[uint64]ValidatorSetRecord
	pendingTransitions  map[uint64]PendingValidatorTransition
}

type sharedPrivacyTree struct {
	shielded.Tree
	frozen atomic.Bool
}

var emptyPrivacyTree = func() *sharedPrivacyTree {
	t := new(sharedPrivacyTree)
	t.frozen.Store(true)
	return t
}()

func (s *Store) writablePrivacyTree() {
	if s.shieldedTree.frozen.Load() {
		s.shieldedTree = &sharedPrivacyTree{Tree: s.shieldedTree.Tree.Clone()}
	}
}

func New() *Store {
	return &Store{
		accountBindings:    map[string]string{},
		shieldedTree:       emptyPrivacyTree,
		values:             map[string]int64{},
		nonces:             map[string]uint64{},
		executions:         map[core.Hash]struct{}{},
		balances:           map[string]NativeBalanceObject{},
		validatorSets:      map[uint64]ValidatorSetRecord{},
		pendingTransitions: map[uint64]PendingValidatorTransition{},
	}
}

func (s *Store) Clone() *Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := New()
	c.index = s.index
	c.staking = s.staking
	c.apps = s.apps
	for k, v := range s.values {
		c.values[k] = v
	}
	for k, v := range s.nonces {
		c.nonces[k] = v
	}
	c.nullifiers = s.nullifiers
	c.commitments = s.commitments
	if !s.shieldedTree.frozen.Load() {
		s.shieldedTree.frozen.Store(true)
	}
	c.shieldedTree = s.shieldedTree
	c.privacyAnchors = append([]PrivacyAnchor(nil), s.privacyAnchors...)
	c.shieldedCiphertexts = s.shieldedCiphertexts.Clone()
	c.shieldedNullifiers = s.shieldedNullifiers
	c.shieldedPool = s.shieldedPool
	for owner, identity := range s.accountBindings {
		c.accountBindings[owner] = identity
	}
	for k := range s.executions {
		c.executions[k] = struct{}{}
	}
	for k, v := range s.balances {
		c.balances[k] = v
	}
	c.totalSupply = s.totalSupply
	c.epoch = s.epoch
	for k, v := range s.validatorSets {
		c.validatorSets[k] = cloneSet(v)
	}
	for k, v := range s.pendingTransitions {
		c.pendingTransitions[k] = v
	}
	return c
}

func (s *Store) Replace(other *Store) {
	copy := other.Clone()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accountBindings, s.values, s.nonces, s.nullifiers,
		s.commitments, s.executions, s.balances, s.totalSupply,
		s.epoch, s.validatorSets, s.pendingTransitions =
		copy.accountBindings, copy.values, copy.nonces, copy.nullifiers,
		copy.commitments, copy.executions, copy.balances, copy.totalSupply,
		copy.epoch, copy.validatorSets, copy.pendingTransitions
	s.index = copy.index
	s.apps = copy.apps
	s.staking = copy.staking
	s.shieldedNullifiers, s.shieldedPool = copy.shieldedNullifiers, copy.shieldedPool
	s.shieldedCiphertexts = copy.shieldedCiphertexts
	s.shieldedTree = copy.shieldedTree
	s.privacyAnchors = copy.privacyAnchors
}

func (s *Store) ReplacePrepared(other *Store) {
	other.mu.RLock()
	s.mu.Lock()
	s.accountBindings, s.values, s.nonces, s.nullifiers,
		s.commitments, s.executions, s.balances, s.totalSupply,
		s.epoch, s.validatorSets, s.pendingTransitions =
		other.accountBindings, other.values, other.nonces, other.nullifiers,
		other.commitments, other.executions, other.balances, other.totalSupply,
		other.epoch, other.validatorSets, other.pendingTransitions
	s.index = other.index
	s.apps = other.apps
	s.staking = other.staking
	s.shieldedNullifiers, s.shieldedPool = other.shieldedNullifiers, other.shieldedPool
	s.shieldedCiphertexts = other.shieldedCiphertexts
	s.shieldedTree = other.shieldedTree
	s.privacyAnchors = other.privacyAnchors
	s.mu.Unlock()
	other.mu.RUnlock()
}

func (s *Store) ApplyExecution(id core.Hash) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.executions[id]; ok {
		return false
	}
	s.executions[id] = struct{}{}
	s.index.put(keyExecution, id[:], nil)
	return true
}

func (s *Store) Get(key string) int64 { s.mu.RLock(); defer s.mu.RUnlock(); return s.values[key] }
func (s *Store) Set(key string, value int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[key] = value
	s.index.integer(keyValue, key, uint64(value))
}

func (s *Store) Nonce(sender []byte) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	canonical, err := canonicalAccountBytes(sender)
	if err != nil {
		return 0
	}
	return s.nonces[string(canonical)]
}

func (s *Store) ConsumeNonce(sender []byte, nonce uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	canonical, err := canonicalAccountBytes(sender)
	if err != nil {
		return err
	}
	k := string(canonical)
	if nonce != s.nonces[k] {
		return ErrNonce
	}
	s.putNonce(k, s.nonces[k]+1)
	return nil
}

func (s *Store) ApplyPrivate(envelope core.PrivateEnvelope) error {
	if len(envelope.Nullifiers) != 0 {
		return core.ErrLegacyNullifiers
	}
	return s.ApplyHistoricalPrivate(envelope)
}

func (s *Store) ApplyHistoricalPrivate(envelope core.PrivateEnvelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.nullifiers
	for _, n := range envelope.Nullifiers {
		if !next.Add(n) {
			return ErrNullifierSpent
		}
	}
	s.nullifiers = next
	s.commitments.Add(envelope.Commitment)
	if s.index.enabled {
		s.index.put(keyMessage, envelope.Commitment[:], nil)
		for _, n := range envelope.Nullifiers {
			s.index.put(keyLegacySpend, n[:], nil)
		}
	}
	return nil
}

func (s *Store) App(id string) (apps.Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.apps[id]
	return r, ok
}

func (s *Store) InstallApp(r apps.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := apps.ID(r.Address)
	if _, ok := s.apps[id]; ok {
		return errors.New("contract already deployed")
	}
	next := make(map[string]apps.Record, len(s.apps)+1)
	for k, v := range s.apps {
		next[k] = v
	}
	next[id] = r
	s.apps = next
	s.index.app(id, r.Owner, r.Digest)
	return nil
}

func (s *Store) AppRecords() []apps.Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]apps.Record, 0, len(s.apps))
	for _, r := range s.apps {
		out = append(out, r)
	}
	return out
}
