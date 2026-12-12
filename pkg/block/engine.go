package block

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/staking"
	"github.com/UQOne/UMIQO/pkg/state"
	"github.com/UQOne/UMIQO/pkg/storage"
)

type ProofVerifier interface {
	Verify(core.PrivateEnvelope) error
}

type CommitmentVerifier struct{}

func (CommitmentVerifier) Verify(e core.PrivateEnvelope) error {
	if len(e.Proof) > 0 {
		return errors.New("proof supplied but no zero-knowledge verifier is configured")
	}
	return nil
}

type Engine struct {
	unified             atomic.Bool
	direct              atomic.Bool
	logixHeight         uint64
	upgrades            StateUpgrades
	mu                  sync.Mutex
	state               *state.Store
	store               storage.Adapter
	vm                  *uvm.VM
	programs            map[string]uvm.Program
	proofs              ProofVerifier
	receipts            map[core.Hash]*blockReceipts
	limits              Limits
	persistenceErr      error
	artifacts           map[core.Hash]*ExecutionArtifact
	protocolNetwork     string
	protocolAuthority   []byte
	governance          *core.GovernancePolicy
	chainContext        core.Hash
	maxTxTTLBlocks      uint64
	preparedImports     uint64
	artifactCacheHits   uint64
	artifactCacheMisses uint64
	privacy             *privacyRuntime
	privacyWorkers      int
	staking             *stakingRuntime
}

func (e *Engine) ConfigureProtocol(network string, authority []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.protocolNetwork = network
	e.protocolAuthority = append([]byte(nil), authority...)
}

func (e *Engine) ConfigureChain(context core.Hash, maxTTL uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !core.ValidChainContext(context) {
		return core.ErrChainContext
	}
	if e.chainContext != (core.Hash{}) && (e.chainContext != context || e.maxTxTTLBlocks != maxTTL) {
		return errors.New("engine chain context and TTL already configured")
	}
	e.chainContext, e.maxTxTTLBlocks = context, maxTTL
	return nil
}

func (e *Engine) InitializeEpoch(epochLength uint64, validators []core.ProtocolValidator) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.InitializeEpoch(epochLength, validators)
}

func (e *Engine) InitializeSignatureEpoch(length uint64, validators []core.ProtocolValidator, policy *core.GovernancePolicy) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.InitializeSignatureEpoch(length, validators, policy)
}

func (e *Engine) HybridRequired() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.HybridRequired()
}

func (e *Engine) EpochState() state.EpochState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.Epoch()
}

func (e *Engine) ValidatorSet(epoch uint64) (state.ValidatorSetRecord, bool) {
	if record, ok := e.state.ValidatorSet(epoch); ok {
		return record, true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.ValidatorSet(epoch)
}

type ExecutionArtifact struct {
	Height             uint64
	BlockHash          core.Hash
	ParentStateRoot    core.Hash
	ResultingStateRoot core.Hash
	State              *state.Store
	receipts           *blockReceipts
	ExecutionUnits     uint64
	Transactions       int
}

type PreparedImportMetrics struct {
	ArtifactLookup time.Duration
	BlockWrite     time.Duration
	StateInstall   time.Duration
	ObjectsChanged int
}

type CommitPathMetrics struct {
	PreparedImports                        uint64 `json:"prepared_imports"`
	ArtifactCacheHits                      uint64 `json:"artifact_cache_hits"`
	ArtifactCacheMisses                    uint64 `json:"artifact_cache_misses"`
	NormalPathReexecutionTotal             uint64 `json:"normal_path_reexecution_total"`
	NormalPathSignatureReverificationTotal uint64 `json:"normal_path_signature_reverification_total"`
	FullStateRewriteTotal                  uint64 `json:"full_state_rewrite_total"`
	SnapshotOnCriticalPathTotal            uint64 `json:"snapshot_on_critical_path_total"`
}

func (e *Engine) CommitPathMetrics() CommitPathMetrics {
	e.mu.Lock()
	defer e.mu.Unlock()
	return CommitPathMetrics{
		PreparedImports:     e.preparedImports,
		ArtifactCacheHits:   e.artifactCacheHits,
		ArtifactCacheMisses: e.artifactCacheMisses,
	}
}

func New(s *state.Store, db storage.Adapter, vm *uvm.VM, proofs ProofVerifier) *Engine {
	if proofs == nil {
		proofs = CommitmentVerifier{}
	}
	return &Engine{
		state:     s,
		store:     db,
		vm:        vm,
		programs:  map[string]uvm.Program{},
		proofs:    proofs,
		receipts:  map[core.Hash]*blockReceipts{},
		limits:    DefaultLimits(),
		artifacts: map[core.Hash]*ExecutionArtifact{},
	}
}

func (e *Engine) SetLimits(limits Limits) error {
	if err := limits.validate(); err != nil {
		return err
	}
	e.mu.Lock()
	e.limits = limits
	e.mu.Unlock()
	return nil
}

func (e *Engine) Limits() Limits { e.mu.Lock(); defer e.mu.Unlock(); return e.limits }
func (e *Engine) Deploy(p uvm.Program) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p.Contract == "" {
		return errors.New("empty contract name")
	}
	if p.Contract == staking.Factory {
		return errors.New("reserved staking factory contract")
	}
	e.programs[p.Contract] = p
	return nil
}

func (e *Engine) Receipts(blockHash core.Hash) []uvm.Receipt {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.receipts[blockHash].all()
}

func (e *Engine) Receipt(blockHash core.Hash, index int) (uvm.Receipt, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.receipts[blockHash].at(index)
}

func (e *Engine) Nonce(sender []byte) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.Nonce(sender)
}

func (e *Engine) BalanceUMIQ(owner []byte) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.BalanceUMIQ(owner)
}

func (e *Engine) TotalSupplyUMIQ() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.TotalSupplyUMIQ()
}

func (e *Engine) FinalizedSupply(height uint64) (uint64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.store.Height() != height {
		return 0, false
	}
	return e.state.TotalSupplyUMIQ(), true
}

func (e *Engine) StateValue(key string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.Get(key)
}

func (e *Engine) PersistenceError() error { e.mu.Lock(); defer e.mu.Unlock(); return e.persistenceErr }
