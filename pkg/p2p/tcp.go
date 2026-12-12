package p2p

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

const ProtocolVersion = "umiqo/0.3-binary14"
const DefaultNetworkID = "umiqo-test-network"
const maxMessageSize = 8 << 20

type TCPConfig struct {
	AuthorizeNode     func([]byte) bool
	OnNodeRevoked     func()
	NodeID            string
	NetworkID         string
	GenesisHash       string
	UpgradeHash       core.Hash
	IdentityKey       signing.PrivateKey
	ListenAddr        string
	Seeds             []string
	AdvertiseAddr     string
	PeerBookPath      string
	MaxPeers          int
	AllowLAN          bool
	RequireHybrid     bool
	SyncFollower      bool
	CommitteeIDs      func() []string
	ReconnectInterval time.Duration
	InboundDelay      time.Duration
}

type TCPHandlers struct {
	ValidatorID            []byte
	OnTransaction          func(context.Context, core.Transaction) error
	OnBlock                func(context.Context, core.Block) error
	Height                 func() uint64
	BlocksFrom             func(uint64, int) []core.Block
	OnProposal             func(context.Context, consensus.Proposal) error
	OnVote                 func(context.Context, consensus.Message) error
	OnCollectorVote        func(context.Context, consensus.Message, time.Time) error
	OnCertificate          func(context.Context, consensus.Certificate) error
	OnCertificateTimed     func(context.Context, consensus.Certificate, ControlMessageTiming) error
	OnEvidence             func(context.Context, consensus.EquivocationEvidence) error
	OnFinalized            func(context.Context, consensus.FinalizedBlock) error
	OnFinalizedFrom        func(context.Context, string, consensus.FinalizedBlock) error
	OnFinalizedRange       func(context.Context, string, uint64, []consensus.FinalizedBlock) error
	OnFinalizedTarget      func(context.Context, uint64)
	FinalizedFrom          func(uint64, int) []consensus.FinalizedBlock
	OnBatchOffer           func(context.Context, string, BatchOffer) error
	OnBatchRequest         func(context.Context, string, BatchRequest) error
	OnBatchChunk           func(context.Context, string, BatchChunk) error
	OnBatchComplete        func(context.Context, string, BatchTransferComplete) error
	OnBatchBlob            func(context.Context, string, string, BatchBlob) error
	OnGetBatch             func(context.Context, string, GetBatch) error
	OnBatchNotFound        func(context.Context, string, BatchNotFound) error
	OnCertificateInventory func(context.Context, string, CertificateInventory) error
	OnCertificateNeed      func(context.Context, string, CertificateNeed) error
	OnPeerDisconnected     func(context.Context, string)
}

type wireMessage struct {
	Type                 string                          `json:"type"`
	Protocol             string                          `json:"protocol,omitempty"`
	NetworkID            string                          `json:"network_id,omitempty"`
	GenesisHash          string                          `json:"genesis_hash,omitempty"`
	UpgradeHash          core.Hash                       `json:"upgrade_hash"`
	NodeID               string                          `json:"node_id,omitempty"`
	Address              string                          `json:"address,omitempty"`
	Peers                []string                        `json:"peers,omitempty"`
	Transaction          *core.Transaction               `json:"transaction,omitempty"`
	Block                *core.Block                     `json:"block,omitempty"`
	Blocks               []core.Block                    `json:"blocks,omitempty"`
	FromHeight           uint64                          `json:"from_height,omitempty"`
	ToHeight             uint64                          `json:"to_height,omitempty"`
	SyncSessionID        string                          `json:"sync_session_id,omitempty"`
	SyncRequestID        uint64                          `json:"sync_request_id,omitempty"`
	SyncGeneration       uint64                          `json:"sync_generation,omitempty"`
	Proposal             *consensus.Proposal             `json:"proposal,omitempty"`
	Vote                 *consensus.Message              `json:"vote,omitempty"`
	CollectorID          string                          `json:"collector_id,omitempty"`
	VoteSentAtNS         int64                           `json:"vote_sent_at_ns,omitempty"`
	ControlBuiltAtNS     int64                           `json:"control_built_at_ns,omitempty"`
	Certificate          *consensus.Certificate          `json:"certificate,omitempty"`
	Evidence             *consensus.EquivocationEvidence `json:"evidence,omitempty"`
	Finalized            *consensus.FinalizedBlock       `json:"finalized,omitempty"`
	FinalizedBlocks      []consensus.FinalizedBlock      `json:"finalized_blocks,omitempty"`
	Nonce                []byte                          `json:"nonce,omitempty"`
	Signature            []byte                          `json:"signature,omitempty"`
	BatchOffer           *BatchOffer                     `json:"batch_offer,omitempty"`
	BatchRequest         *BatchRequest                   `json:"batch_request,omitempty"`
	BatchChunk           *BatchChunk                     `json:"batch_chunk,omitempty"`
	BatchComplete        *BatchTransferComplete          `json:"batch_transfer_complete,omitempty"`
	BatchBlob            *BatchBlob                      `json:"batch_blob,omitempty"`
	GetBatch             *GetBatch                       `json:"get_batch,omitempty"`
	BatchNotFound        *BatchNotFound                  `json:"batch_not_found,omitempty"`
	CertificateInventory *CertificateInventory           `json:"batch_cert_inventory,omitempty"`
	CertificateNeed      *CertificateNeed                `json:"batch_cert_need,omitempty"`
}

type tcpPeer struct {
	proof             nodeProof
	syncOnly, revoked atomic.Bool
	shareable         bool
	id, address       string
	lastExchange      time.Time
	conn              net.Conn
	outbound          bool
	owner             *TCP
	queueMu           sync.Mutex
	queues            [outboundPriorityCount][]outboundFrame
	wake              chan struct{}
	done              chan struct{}
	closeOnce         sync.Once
	queueClosed       bool
	dataSpace         chan struct{}
}

func (p *tcpPeer) send(msg wireMessage) error {
	raw, err := p.owner.encodeWire(msg)
	if err != nil {
		return err
	}
	return p.enqueueRaw(raw, priorityFor(msg))
}

type ControlMessageTiming struct {
	BuiltAt           time.Time
	ReceivedAt        time.Time
	ReactorDequeuedAt time.Time
	SourcePeer        string
}

type TCP struct {
	admissionMu            sync.Mutex
	localApproved          atomic.Bool
	cfg                    TCPConfig
	handlers               TCPHandlers
	mu                     sync.RWMutex
	listener               net.Listener
	closed                 bool
	address                string
	peers                  map[string]*tcpPeer
	known                  map[string]struct{}
	discovery              discovery
	seenTx                 map[core.Hash]struct{}
	seenTxOrder            []core.Hash
	seenTxCursor           int
	pendingTx              map[core.Hash]struct{}
	transactionDispatcher  *transactionDispatcher
	transportCancel        context.CancelFunc
	seenBlocks             map[core.Hash]struct{}
	seenConsensus          map[core.Hash]struct{}
	seenBatch              map[core.Hash]struct{}
	relayedCertificates    map[core.Hash]struct{}
	bytesSent              uint64
	bytesReceived          uint64
	traffic                [28]trafficCounter
	inboundDelayNS         int64
	networkDisabled        atomic.Bool
	collectorRouted        uint64
	collectorMissing       uint64
	collectorQueueDepth    int64
	collectorMaxQueueDepth int64
	controlQueueDepth      int64
	controlMaxQueueDepth   int64
	controlMetricsMu       sync.Mutex
	controlQueueWait       []time.Duration
	controlSocketWrite     []time.Duration
	writerMutexWait        []time.Duration
	fcEnqueueAll           []time.Duration
	wireMetricsMu          sync.Mutex
	wireMetrics            map[string]*wireMetricSamples
	syncMu                 sync.Mutex
	syncNext               int
	syncLastPeer           string
	syncPenalties          map[string]time.Time
	syncPeerSwitchTotal    uint64
	syncRetryTotal         uint64
	syncInvalidTotal       uint64
	syncEmptyTotal         uint64
	syncLateTotal          uint64
	syncSessionID          string
	syncRequestID          uint64
	syncGeneration         uint64
	syncActive             *finalizedSyncRequest
	syncPageMu             sync.Mutex
	syncApplying           bool
	syncWanted             bool
	recent                 finalizedFrames
	proposalFrames         [32]core.Hash
	syncPreferred          string
	syncSelection          []string
}

type finalizedSyncRequest struct {
	SessionID  string
	RequestID  uint64
	Peer       string
	From       uint64
	To         uint64
	Generation uint64
	Deadline   time.Time
}

func NewTCP(cfg TCPConfig, handlers TCPHandlers) (*TCP, error) {
	if cfg.NodeID == "" {
		return nil, errors.New("node ID is required")
	}
	if !signing.ValidKey(cfg.IdentityKey) {
		return nil, errors.New("persistent peer signing key is required")
	}
	if hex.EncodeToString(signing.Public(cfg.IdentityKey)) != cfg.NodeID {
		return nil, errors.New("node ID does not match peer identity key")
	}
	if cfg.NetworkID == "" {
		cfg.NetworkID = DefaultNetworkID
	}
	if cfg.GenesisHash == "" {
		cfg.GenesisHash = strings.Repeat("0", 64)
	}
	if _, err := hex.DecodeString(cfg.GenesisHash); err != nil || len(cfg.GenesisHash) != 64 {
		return nil, errors.New("canonical genesis hash is required")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.ReconnectInterval <= 0 {
		cfg.ReconnectInterval = time.Second
	}
	sessionHash := sha256.Sum256([]byte(cfg.NodeID + "/" + time.Now().UTC().Format(time.RFC3339Nano)))
	t := &TCP{
		cfg:                 cfg,
		handlers:            handlers,
		peers:               map[string]*tcpPeer{},
		known:               map[string]struct{}{},
		seenTx:              map[core.Hash]struct{}{},
		seenBlocks:          map[core.Hash]struct{}{},
		seenConsensus:       map[core.Hash]struct{}{},
		seenBatch:           map[core.Hash]struct{}{},
		relayedCertificates: map[core.Hash]struct{}{},
		inboundDelayNS:      int64(cfg.InboundDelay),
		wireMetrics:         map[string]*wireMetricSamples{},
		syncPenalties:       map[string]time.Time{},
		syncSessionID:       hex.EncodeToString(sessionHash[:8]),
	}
	if err := t.initDiscovery(); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *TCP) Addr() string { t.mu.RLock(); defer t.mu.RUnlock(); return t.address }
func (t *TCP) PeerCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.cfg.AuthorizeNode == nil {
		return len(t.peers)
	}
	count := 0
	for _, p := range t.peers {
		if !p.syncOnly.Load() && !p.revoked.Load() {
			count++
		}
	}
	return count
}

func (t *TCP) Peers() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]string, 0, len(t.peers))
	for addr, p := range t.peers {
		if p.syncOnly.Load() || p.revoked.Load() {
			continue
		}
		out = append(out, addr)
	}
	sort.Strings(out)
	return out
}

func (t *TCP) NetworkBytes() (uint64, uint64) {
	return atomic.LoadUint64(&t.bytesSent), atomic.LoadUint64(&t.bytesReceived)
}

func (t *TCP) SetInboundDelay(delay time.Duration) {
	if delay < 0 {
		delay = 0
	}
	atomic.StoreInt64(&t.inboundDelayNS, int64(delay))
}

func (t *TCP) Start(ctx context.Context) error {
	if t.cfg.AuthorizeNode != nil {
		t.localApproved.Store(t.allowedNode(t.cfg.NodeID))
		if !t.localApproved.Load() && !t.cfg.SyncFollower {
			return errors.New("validator needs active node stake")
		}
	}
	listener, err := net.Listen("tcp", t.cfg.ListenAddr)
	if err != nil {
		return err
	}
	t.mu.Lock()
	if t.transactionDispatcher != nil {
		t.mu.Unlock()
		_ = listener.Close()
		return errors.New("TCP transport already started; create a fresh transport to restart")
	}
	ctx, t.transportCancel = context.WithCancel(ctx)
	t.transactionDispatcher = newTransactionDispatcher(ctx, t, defaultTransactionDispatchLimits())
	t.listener = listener
	t.address = listener.Addr().String()
	if t.cfg.AdvertiseAddr != "" {
		t.address = t.cfg.AdvertiseAddr
	}
	delete(t.known, t.address)
	delete(t.discovery.verified, t.address)
	t.closed = false
	t.discovery.done = make(chan struct{})
	t.mu.Unlock()
	go t.exchange(ctx)
	go t.acceptLoop(ctx)
	go t.reconnectLoop(ctx)
	go func() { <-ctx.Done(); _ = t.Close() }()
	return nil
}

func (t *TCP) Close() error {
	t.mu.Lock()
	t.closed = true
	cancel := t.transportCancel
	exchangeDone := t.discovery.done
	dispatcher := t.transactionDispatcher
	var err error
	if t.listener != nil {
		err = t.listener.Close()
		t.listener = nil
	}
	for _, p := range t.peers {
		p.close()
	}
	t.peers = map[string]*tcpPeer{}
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if dispatcher != nil {
		dispatcher.close()
	}
	if exchangeDone != nil {
		<-exchangeDone
	}
	return err
}

func (t *TCP) acceptLoop(ctx context.Context) {
	for {
		t.mu.RLock()
		listener := t.listener
		t.mu.RUnlock()
		if listener == nil {
			return
		}
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		select {
		case t.discovery.inbound <- struct{}{}:
			go t.handshake(ctx, conn, false)
		default:
			_ = conn.Close()
		}
	}
}

func (t *TCP) reconnectLoop(ctx context.Context) {
	ticker := time.NewTicker(t.cfg.ReconnectInterval)
	defer ticker.Stop()
	t.connectKnown(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.connectKnown(ctx)
		}
	}
}

func (t *TCP) SetNetworkEnabled(enabled bool) { t.networkDisabled.Store(!enabled) }

var _ Network = (*TCP)(nil)
var _ ConsensusNetwork = (*TCP)(nil)
var _ CollectorNetwork = (*TCP)(nil)
var _ CertificateRelayNetwork = (*TCP)(nil)
var _ CollectorMeasuredNetwork = (*TCP)(nil)
var _ NetworkAvailability = (*TCP)(nil)
var _ FinalizedSyncMeasuredNetwork = (*TCP)(nil)
var _ FinalizedSyncPeerControl = (*TCP)(nil)
