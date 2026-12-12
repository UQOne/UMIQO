package p2p

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/core/signing"
)

const nodeProofInterval = time.Minute
const nodeProofTimeout = 20 * time.Second

type nodeProof struct {
	mu                  sync.Mutex
	session             []byte
	pending             [32]byte
	due, sent, answered time.Time
}

func proofDigest(session []byte, signer string, nonce []byte) []byte {
	h := sha3.New256()
	for _, s := range [][]byte{[]byte("UMIQO_NODE_PROOF"), session, []byte(signer), nonce} {
		writeTranscriptField(h, s)
	}
	return h.Sum(nil)
}
func (p *tcpPeer) checkPossession(now time.Time) bool {
	a := &p.proof
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.sent.IsZero() {
		return now.Sub(a.sent) < nodeProofTimeout
	}
	if now.Before(a.due) {
		return true
	}
	if _, err := rand.Read(a.pending[:]); err != nil {
		return false
	}
	a.sent = now
	return p.send(wireMessage{Type: "node_challenge", Nonce: a.pending[:]}) == nil
}
func (p *tcpPeer) respondProof(msg wireMessage, now time.Time) bool {
	a := &p.proof
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.session) == 0 {
		return false
	}
	switch msg.Type {
	case "node_challenge":
		if len(msg.Nonce) != 32 || now.Sub(a.answered) < nodeProofInterval/2 {
			return false
		}
		a.answered = now
		digest := proofDigest(a.session, p.owner.cfg.NodeID, msg.Nonce)
		sig, err := signing.Sign(p.owner.cfg.IdentityKey, digest)
		return err == nil && p.send(wireMessage{Type: "node_proof", Signature: sig}) == nil
	case "node_proof":
		if a.sent.IsZero() || now.Sub(a.sent) >= nodeProofTimeout {
			return false
		}
		key, err := hex.DecodeString(p.id)
		if err != nil || !signing.Verify(key, proofDigest(a.session, p.id, a.pending[:]), msg.Signature) {
			return false
		}
		clear(a.pending[:])
		a.sent = time.Time{}
		a.due = now.Add(nodeProofInterval)
		return true
	}
	return false
}
