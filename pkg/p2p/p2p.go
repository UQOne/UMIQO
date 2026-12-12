package p2p

import (
	"context"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
)

type Network interface {
	BroadcastTransaction(context.Context, core.Transaction) error
	BroadcastBlock(context.Context, core.Block) error
}
type ConsensusNetwork interface {
	Network
	BroadcastProposal(context.Context, consensus.Proposal) error
	BroadcastVote(context.Context, consensus.Message) error
	BroadcastCertificate(context.Context, consensus.Certificate) error
	BroadcastEvidence(context.Context, consensus.EquivocationEvidence) error
	BroadcastFinalized(context.Context, consensus.FinalizedBlock) error
}
type CollectorNetwork interface {
	SendVoteToCollectors(context.Context, consensus.Message, [][]byte) error
}
type CertificateRelayNetwork interface {
	RelayCertificate(context.Context, consensus.Certificate) error
}
type PriorityCertificateNetwork interface {
	SendCertificateTo(context.Context, consensus.Certificate, [][]byte) error
}
type FinalizedSyncNetwork interface {
	RequestFinalizedFrom(context.Context, uint64) error
	ReportFinalizedPeerResult(string, bool)
}
type FinalizedSyncMetrics struct {
	PeerSwitchTotal       uint64   `json:"peer_switch_total"`
	RetryTotal            uint64   `json:"retry_total"`
	InvalidResponseTotal  uint64   `json:"invalid_response_total"`
	EmptyResponseTotal    uint64   `json:"empty_response_total"`
	LateResponseTotal     uint64   `json:"late_response_total"`
	ActiveRequestID       uint64   `json:"active_request_id"`
	LastRequestID         uint64   `json:"last_request_id"`
	ActivePeer            string   `json:"active_peer,omitempty"`
	PeerSelectionSequence []string `json:"peer_selection_sequence,omitempty"`
}
type FinalizedSyncMeasuredNetwork interface {
	FinalizedSyncMetrics() FinalizedSyncMetrics
}
type CollectorTransportMetrics struct {
	RoutedVotes              uint64                     `json:"routed_votes"`
	MissingRoutes            uint64                     `json:"missing_routes"`
	QueueDepth               int64                      `json:"queue_depth"`
	MaxQueueDepth            int64                      `json:"max_queue_depth"`
	ControlQueueDepth        int64                      `json:"control_queue_depth"`
	ControlMaxQueueDepth     int64                      `json:"control_max_queue_depth"`
	ControlQueueWait         DurationStats              `json:"control_queue_wait_ms"`
	ControlSocketWrite       DurationStats              `json:"control_socket_write_ms"`
	WriterMutexWait          DurationStats              `json:"writer_mutex_wait_ms"`
	FCBuildToLastPeerEnqueue DurationStats              `json:"fc_build_to_last_peer_enqueue_ms"`
	Wire                     map[string]WireTypeMetrics `json:"binary_wire"`
}
type WireTypeMetrics struct {
	Encoded        uint64        `json:"encoded"`
	Decoded        uint64        `json:"decoded"`
	EncodedBytes   uint64        `json:"encoded_bytes"`
	DecodedBytes   uint64        `json:"decoded_bytes"`
	EncodeDuration DurationStats `json:"encode_duration_ms"`
	DecodeDuration DurationStats `json:"decode_duration_ms"`
	SocketReadWait DurationStats `json:"socket_read_wait_ms"`
}
type CollectorMeasuredNetwork interface {
	CollectorTransportMetrics() CollectorTransportMetrics
}
type MeasuredNetwork interface {
	NetworkBytes() (sent uint64, received uint64)
}
type FaultInjectableNetwork interface {
	SetInboundDelay(time.Duration)
}
type NetworkAvailability interface {
	SetNetworkEnabled(bool)
}
type FinalizedSyncPeerControl interface {
	SetFinalizedSyncPreferredPeer(string)
}

type Local struct {
	Transactions chan core.Transaction
	Blocks       chan core.Block
	Proposals    chan consensus.Proposal
	Votes        chan consensus.Message
	Certificates chan consensus.Certificate
	Evidence     chan consensus.EquivocationEvidence
	Finalized    chan consensus.FinalizedBlock
}

func NewLocal(buffer int) *Local {
	return &Local{Transactions: make(chan core.Transaction, buffer), Blocks: make(chan core.Block, buffer), Proposals: make(chan consensus.Proposal, buffer), Votes: make(chan consensus.Message, buffer), Certificates: make(chan consensus.Certificate, buffer), Evidence: make(chan consensus.EquivocationEvidence, buffer), Finalized: make(chan consensus.FinalizedBlock, buffer)}
}
func (l *Local) BroadcastProposal(ctx context.Context, v consensus.Proposal) error {
	select {
	case l.Proposals <- v:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (l *Local) BroadcastVote(ctx context.Context, v consensus.Message) error {
	select {
	case l.Votes <- v:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (l *Local) SendVoteToCollectors(ctx context.Context, v consensus.Message, _ [][]byte) error {
	return l.BroadcastVote(ctx, v)
}
func (l *Local) BroadcastCertificate(ctx context.Context, v consensus.Certificate) error {
	select {
	case l.Certificates <- v:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (l *Local) BroadcastEvidence(ctx context.Context, v consensus.EquivocationEvidence) error {
	select {
	case l.Evidence <- v:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (l *Local) BroadcastFinalized(ctx context.Context, v consensus.FinalizedBlock) error {
	select {
	case l.Finalized <- v:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (l *Local) BroadcastTransaction(ctx context.Context, tx core.Transaction) error {
	select {
	case l.Transactions <- tx:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (l *Local) BroadcastBlock(ctx context.Context, b core.Block) error {
	select {
	case l.Blocks <- b:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
