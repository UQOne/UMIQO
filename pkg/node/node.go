package node

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/mempool"
	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/UQOne/UMIQO/pkg/storage"
	"github.com/UQOne/UMIQO/pkg/storage/batchstore"
	"github.com/UQOne/UMIQO/pkg/storage/finalitylog"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

var ErrNotProposer = errors.New("this node is not the selected proposer")
var ErrProductionPaused = errors.New("block production is paused")
var ErrStalePacemaker = errors.New("stale pacemaker timer")
var ErrHeightFinalizing = errors.New("height is already finalizing")
var ErrCatchingUp = errors.New("node is catching up finalized state")
var ErrProductionInFlight = errors.New("proposal production already in flight")
var ErrRoundAlreadyActive = errors.New("consensus round already active")
var ErrProposalReadinessPending = errors.New("proposal readiness window active")

type Node struct {
	readyBundles                      readyBundleCache
	prebuiltChildren                  map[core.Hash]prebuiltProposal
	prebuildInFlight                  map[core.Hash]bool
	prebuildPending                   map[core.Hash]core.Block
	prebuildMax                       atomic.Int64
	readinessHeight                   uint64
	readinessDeadline                 time.Time
	readinessTimer                    *time.Timer
	Pool                              *mempool.Pool
	Engine                            *block.Engine
	Store                             storage.Adapter
	Network                           p2p.Network
	Consensus                         *consensus.APoS
	Key                               signing.PrivateKey
	Transactions                      *txindex.Store
	BatchStore                        *batchstore.Store
	batchMu                           sync.Mutex
	BatchGroupCommit                  bool
	batchValidationMu                 sync.Mutex
	batchSlotsOnce                    sync.Once
	batchSlots                        chan struct{}
	batchTraceMu                      sync.Mutex
	batchTrace                        []batchOverlapSpan
	admissionStages                   admissionStageRecorder
	AdmissionAllocationMetrics        bool
	AdmissionWorkers                  *workpool.Pool
	mu                                sync.Mutex
	finalizeMu                        sync.Mutex
	NetworkID                         string
	ChainContext                      core.Hash
	MaxTxTTLBlocks                    uint64
	EpochLength                       uint64
	Finality                          *finalitylog.Log
	VoteGuard                         *consensus.VoteGuard
	BeforeConsensusPrune              func(uint64, core.Hash) error
	ProposalStore                     *consensus.ProposalStore
	EvidenceStore                     *consensus.EvidenceStore
	committee                         []consensus.ValidatorRecord
	epochState                        *consensus.EpochStore
	candidates                        map[core.Hash]core.Block
	proposalRounds                    map[core.Hash]uint32
	collectors                        map[string]*consensus.ProtocolCollector
	pendingCertificates               map[core.Hash]consensus.Certificate
	evidence                          map[core.Hash]consensus.EquivocationEvidence
	validQC                           map[uint64]consensus.Certificate
	round                             uint32
	roundStartedAt                    time.Time
	roundTimeout                      time.Duration
	consensusStep                     string
	pacemakerGeneration               uint64
	finalizingHeight                  uint64
	finalizingHash                    core.Hash
	activeRoundHeight                 uint64
	activeRound                       uint32
	consensusReadyAt                  time.Time
	recoveryBroadcast                 bool
	lastRecoveryRound                 uint32
	recoveryHints                     map[string]bool
	Clock                             func() time.Time
	metricsMu                         sync.Mutex
	consensusEvents                   metricHistory[ConsensusEvent]
	stateCommitSamples                metricHistory[StateCommitSample]
	blockFillSamples                  metricHistory[BlockFillSample]
	metricSeen                        map[eventKey]struct{}
	productionPaused                  atomic.Bool
	productionInFlight                atomic.Bool
	productionRetry                   atomic.Bool
	productionMaxHeight               atomic.Uint64
	emptyBlockInterval                atomic.Int64
	idleTimer                         *time.Timer
	idleHeight                        uint64
	idleDeadline                      time.Time
	finalizedSignal                   chan struct{}
	productionSignal                  chan struct{}
	consensusProgress                 chan struct{}
	durableVotesRebroadcast           atomic.Uint64
	collectorMetricsMu                sync.Mutex
	collectorHandlerWait              []time.Duration
	collectorVoteVerify               []time.Duration
	collectorQuorumBuild              []time.Duration
	collectorQCBroadcast              []time.Duration
	collectorFailovers                uint64
	collectorFinalized                uint64
	collectorFirstRound               uint64
	collectorRejected                 map[consensus.VoteRejectReason]uint64
	roundChangeReasons                map[string]uint64
	staleTimerFired                   atomic.Uint64
	staleTimerTransitions             atomic.Uint64
	roundStartedAfterFC               atomic.Uint64
	fcReceiveToVerify                 []time.Duration
	fcReceiveToPacemakerCancel        []time.Duration
	fcReactorQueueWait                []time.Duration
	reactorStarted                    atomic.Bool
	reactorFinality                   chan consensusReactorEvent
	reactorControl                    chan consensusReactorEvent
	reactorData                       chan consensusReactorEvent
	reactorWork                       chan consensusReactorEvent
	reactorQueueDepth                 atomic.Int64
	reactorMaxQueueDepth              atomic.Int64
	reactorErrors                     atomic.Uint64
	reactorHandlerRejected            atomic.Uint64
	suppressPrimaryCollectorBroadcast atomic.Bool
	catchupMode                       string
	catchupTargetHeight               uint64
	catchupPending                    map[uint64]consensus.FinalizedBlock
	catchupLastProgressAt             time.Time
	catchupLastRequestAt              time.Time
	catchupStallTotal                 uint64
	catchupPeerSwitchTotal            uint64
	catchupLastFailure                string
	catchupRetryScheduled             bool
	futureHints                       map[string]FutureFinalityHint
	futureHintBytes                   int
	futureHintWindowStarted           time.Time
	futureHintWindowCount             int
	futureHintPeerWindows             map[string]hintPeerWindow
	futureHintRejectedTotal           atomic.Uint64
	futureHintAcceptedTotal           atomic.Uint64
	syncProbeActive                   bool
	syncProbeSource                   string
	syncProbeHeight                   uint64
	syncProbeDeadline                 time.Time
	syncProbeGeneration               uint64
	roundStartedWhileCatchingUp       atomic.Uint64
	voteSentWhileCatchingUp           atomic.Uint64
	proposalSentWhileCatchingUp       atomic.Uint64
	recoveryTimeoutWithReadyBundle    atomic.Uint64
	fcReceivedWithoutBlock            atomic.Uint64
	catchupRestartTotal               atomic.Uint64
	catchupReplayTotal                atomic.Uint64
	alreadyAppliedRecordTotal         atomic.Uint64
}

func New(pool *mempool.Pool, engine *block.Engine, store storage.Adapter, network p2p.Network, apos *consensus.APoS, key signing.PrivateKey) *Node {
	return &Node{
		Pool:                  pool,
		Engine:                engine,
		Store:                 store,
		Network:               network,
		Consensus:             apos,
		Key:                   key,
		Clock:                 time.Now,
		roundTimeout:          2 * time.Second,
		consensusStep:         "PROPOSE",
		pacemakerGeneration:   1,
		candidates:            map[core.Hash]core.Block{},
		proposalRounds:        map[core.Hash]uint32{},
		prebuiltChildren:      map[core.Hash]prebuiltProposal{},
		prebuildInFlight:      map[core.Hash]bool{},
		collectors:            map[string]*consensus.ProtocolCollector{},
		pendingCertificates:   map[core.Hash]consensus.Certificate{},
		evidence:              map[core.Hash]consensus.EquivocationEvidence{},
		validQC:               map[uint64]consensus.Certificate{},
		recoveryHints:         map[string]bool{},
		finalizedSignal:       make(chan struct{}, 1),
		productionSignal:      make(chan struct{}, 1),
		consensusProgress:     make(chan struct{}, 1),
		collectorRejected:     map[consensus.VoteRejectReason]uint64{},
		roundChangeReasons:    map[string]uint64{},
		reactorFinality:       make(chan consensusReactorEvent, 512),
		reactorControl:        make(chan consensusReactorEvent, 4096),
		reactorData:           make(chan consensusReactorEvent, 512),
		reactorWork:           make(chan consensusReactorEvent, 4096),
		catchupMode:           "LIVE",
		catchupPending:        map[uint64]consensus.FinalizedBlock{},
		futureHints:           map[string]FutureFinalityHint{},
		futureHintPeerWindows: map[string]hintPeerWindow{},
	}
}

func (n *Node) FinalizedSignal() <-chan struct{}   { return n.finalizedSignal }
func (n *Node) ProductionSignal() <-chan struct{}  { return n.productionSignal }
func (n *Node) ConsensusProgress() <-chan struct{} { return n.consensusProgress }

func (n *Node) PacemakerToken() PacemakerToken {
	height := n.Store.Height() + 1
	n.mu.Lock()
	defer n.mu.Unlock()
	return PacemakerToken{Height: height, Round: n.round, Step: n.consensusStep, Generation: n.pacemakerGeneration}
}

func (n *Node) IsCatchingUp() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.catchupMode != "LIVE"
}

func (n *Node) Deploy(p uvm.Program) error     { return n.Engine.Deploy(p) }
func (n *Node) SetNetwork(network p2p.Network) { n.Network = network }
func (n *Node) SetTransactionIndex(index *txindex.Store) error {
	pending, err := index.Reconcile(n.Store)
	if err != nil {
		return err
	}
	for _, tx := range pending {
		if err := n.Engine.ValidatePrivacyAdmission(tx); err != nil {
			_ = index.SetStatus(tx.ID(), txindex.Rejected, err.Error())
			continue
		}
		err := tx.VerifyForChain(n.ChainContext, n.Store.Height()+1, n.MaxTxTTLBlocks, true)
		if err != nil {
			status := txindex.Rejected
			if errors.Is(err, core.ErrTransactionExpired) {
				status = txindex.Expired
			}
			_ = index.SetStatus(tx.ID(), status, err.Error())
			continue
		}
		if addErr := n.Pool.AddForHeight(tx, index.ReservationHeight(tx.ID())); addErr != nil {
			return addErr
		}
	}
	n.Transactions = index
	return nil
}

func (n *Node) ValidatorPeerCount() int {
	if peers, ok := n.Network.(interface{ ValidatorPeerCount() int }); ok {
		return peers.ValidatorPeerCount()
	}
	return 0
}

func (n *Node) PeerCount() int {
	if peers, ok := n.Network.(interface{ PeerCount() int }); ok {
		return peers.PeerCount()
	}
	return 0
}

func (n *Node) hasBroadcastRecipients() bool {
	if measured, ok := n.Network.(interface{ PeerCount() int }); ok {
		return measured.PeerCount() > 0
	}
	return n.Network != nil
}

func (n *Node) NetworkBytes() (uint64, uint64) {
	if measured, ok := n.Network.(p2p.MeasuredNetwork); ok {
		return measured.NetworkBytes()
	}
	return 0, 0
}

func (n *Node) SetNetworkDelay(delay time.Duration) bool {
	if injectable, ok := n.Network.(p2p.FaultInjectableNetwork); ok {
		injectable.SetInboundDelay(delay)
		return true
	}
	return false
}

func (n *Node) SetNetworkEnabled(ctx context.Context, enabled bool) bool {
	toggle, ok := n.Network.(p2p.NetworkAvailability)
	if !ok {
		return false
	}
	toggle.SetNetworkEnabled(enabled)
	if enabled {
		n.requestFinalizedRange(ctx, n.Store.Height()+1)
	}
	return true
}

func (n *Node) SetFinalizedSyncPreferredPeer(peer string) bool {
	control, ok := n.Network.(p2p.FinalizedSyncPeerControl)
	if !ok {
		return false
	}
	control.SetFinalizedSyncPreferredPeer(peer)
	return true
}

func (n *Node) SetRoundTimeout(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	n.mu.Lock()
	n.roundTimeout = timeout
	n.mu.Unlock()
}

func (n *Node) SuppressNextPrimaryCollectorBroadcast() {
	n.suppressPrimaryCollectorBroadcast.Store(true)
}
