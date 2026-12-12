package p2p

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func (t *TCP) handshake(ctx context.Context, conn net.Conn, initiator bool) {
	defer func() {
		if !initiator {
			<-t.discovery.inbound
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	localNonce := make([]byte, 32)
	if _, err := rand.Read(localNonce); err != nil {
		_ = conn.Close()
		return
	}
	hello := wireMessage{
		Type:        "hello",
		Protocol:    ProtocolVersion,
		NetworkID:   t.cfg.NetworkID,
		GenesisHash: t.cfg.GenesisHash,
		UpgradeHash: t.cfg.UpgradeHash,
		NodeID:      t.cfg.NodeID,
		Address:     t.Addr(),
		Nonce:       localNonce,
	}
	rawHello, err := t.encodeWire(hello)
	if err != nil {
		_ = conn.Close()
		return
	}
	if _, err = writeFull(conn, rawHello); err != nil {
		_ = conn.Close()
		return
	}
	reader := bufio.NewReaderSize(conn, 64*1024)
	msg, err := readMessage(reader)
	peerPublic, decodeErr := hex.DecodeString(msg.NodeID)
	if err != nil ||
		msg.Type != "hello" ||
		msg.Protocol != ProtocolVersion ||
		msg.NetworkID != t.cfg.NetworkID ||
		msg.GenesisHash != t.cfg.GenesisHash ||
		msg.UpgradeHash != t.cfg.UpgradeHash ||
		msg.NodeID == t.cfg.NodeID ||
		msg.Address == "" ||
		len(msg.Nonce) != 32 ||
		decodeErr != nil ||
		hex.EncodeToString(peerPublic) != msg.NodeID ||
		!(signing.ValidAuthority(peerPublic) ||
			(t.cfg.AuthorizeNode != nil && signing.IsMigratedAccount(peerPublic))) ||
		(t.cfg.RequireHybrid && !signing.IsHybrid(peerPublic)) {
		_ = conn.Close()
		return
	}
	if t.cfg.AuthorizeNode != nil && !initiator && (!t.localApproved.Load() || !t.allowedNode(msg.NodeID)) {
		_ = conn.Close()
		return
	}
	initiatorID, responderID := msg.NodeID, t.cfg.NodeID
	initiatorNonce, responderNonce := msg.Nonce, localNonce
	localRole, remoteRole := "RESPONDER", "INITIATOR"
	if initiator {
		initiatorID, responderID = t.cfg.NodeID, msg.NodeID
		initiatorNonce, responderNonce = localNonce, msg.Nonce
		localRole, remoteRole = "INITIATOR", "RESPONDER"
	}
	transcript := upgradeHandshakeTranscript(handshakeTranscript(t.cfg.NetworkID, t.cfg.GenesisHash, ProtocolVersion, initiatorID, responderID, initiatorNonce, responderNonce), t.cfg.UpgradeHash)
	sig, err := signing.Sign(t.cfg.IdentityKey, handshakeRoleProof(transcript, localRole))
	if err != nil {
		_ = conn.Close()
		return
	}
	auth := wireMessage{Type: "auth", NodeID: t.cfg.NodeID, Signature: sig}
	rawAuth, err := t.encodeWire(auth)
	if err != nil {
		_ = conn.Close()
		return
	}
	if _, err = writeFull(conn, rawAuth); err != nil {
		_ = conn.Close()
		return
	}
	remoteAuth, err := readMessage(reader)
	if err != nil || remoteAuth.Type != "auth" || remoteAuth.NodeID != msg.NodeID || !signing.Verify(peerPublic, handshakeRoleProof(transcript, remoteRole), remoteAuth.Signature) {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	t.refreshCommittee()
	endpoint, share := t.peerAddress(conn, initiator, msg.Address)
	restricted := false
	if t.cfg.AuthorizeNode != nil {
		t.admissionMu.Lock()
		defer t.admissionMu.Unlock()
		if !t.localApproved.Load() || !t.allowedNode(msg.NodeID) {
			if !initiator || !t.cfg.SyncFollower {
				_ = conn.Close()
				return
			}
			restricted = true
		}
	}
	peer := &tcpPeer{
		shareable: share,
		id:        msg.NodeID,
		address:   endpoint,
		conn:      conn,
		outbound:  initiator,
		owner:     t,
		wake:      make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
	peer.proof.session = transcript
	peer.syncOnly.Store(restricted)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = conn.Close()
		return
	}
	var previous *tcpPeer
	for _, candidate := range t.peers {
		if candidate.id == msg.NodeID {
			previous = candidate
			break
		}
	}
	if existing := t.peers[endpoint]; existing != nil && existing.id != peer.id {
		t.mu.Unlock()
		_ = conn.Close()
		return
	}
	if previous == nil && !t.allowPeerLocked(peer) {
		t.mu.Unlock()
		_ = conn.Close()
		return
	}
	if previous != nil {
		preferOutbound := t.cfg.NodeID < msg.NodeID
		if previous.outbound == preferOutbound || peer.outbound != preferOutbound {
			t.mu.Unlock()
			_ = conn.Close()
			return
		}
		delete(t.peers, previous.address)
	}
	t.peers[endpoint] = peer
	if share && !restricted {
		t.recordPeerLocked(endpoint)
	}
	t.mu.Unlock()
	if previous != nil {
		previous.close()
	}
	peer.startWriter(ctx)
	_ = peer.send(wireMessage{Type: "peers", Peers: t.shareWith(peer)})
	height := uint64(0)
	if t.handlers.Height != nil {
		height = t.handlers.Height()
	}
	go func() { _ = t.RequestFinalizedFrom(ctx, height+1) }()
	go t.readLoop(ctx, peer, reader)
}

func handshakeTranscript(networkID, genesisHash, protocol, initiatorID, responderID string, initiatorNonce, responderNonce []byte) []byte {
	h := sha256.New()
	writeTranscriptField(h, []byte("UMIQO_P2P_HANDSHAKE_V1"))
	writeTranscriptField(h, []byte(networkID))
	writeTranscriptField(h, []byte(genesisHash))
	writeTranscriptField(h, []byte(protocol))
	writeTranscriptField(h, []byte(initiatorID))
	writeTranscriptField(h, []byte(responderID))
	writeTranscriptField(h, initiatorNonce)
	writeTranscriptField(h, responderNonce)
	return h.Sum(nil)
}

func handshakeRoleProof(transcript []byte, role string) []byte {
	h := sha256.New()
	writeTranscriptField(h, transcript)
	writeTranscriptField(h, []byte(role))
	return h.Sum(nil)
}

func upgradeHandshakeTranscript(base []byte, upgrade core.Hash) []byte {
	h := sha256.New()
	writeTranscriptField(h, []byte("UMIQO_P2P_UPGRADE_HANDSHAKE_V1"))
	writeTranscriptField(h, base)
	writeTranscriptField(h, upgrade[:])
	return h.Sum(nil)
}

func writeTranscriptField(h interface{ Write([]byte) (int, error) }, value []byte) {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(value)))
	_, _ = h.Write(size[:])
	_, _ = h.Write(value)
}
