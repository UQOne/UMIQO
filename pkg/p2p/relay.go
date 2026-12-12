package p2p

import (
	"crypto/sha256"
	"sort"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
)

const certificateRelayFanout = 3

func (t *TCP) relayCertificate(msg wireMessage, source string, id core.Hash) {
	raw, err := t.encodeWire(msg)
	if err != nil {
		return
	}
	type candidate struct {
		peer  *tcpPeer
		score core.Hash
	}
	t.mu.RLock()
	candidates := make([]candidate, 0, len(t.peers))
	for address, peer := range t.peers {
		if address == source {
			continue
		}
		h := sha256.New()
		_, _ = h.Write([]byte("umiqo-certificate-relay-v1"))
		_, _ = h.Write(id[:])
		_, _ = h.Write([]byte(peer.id))
		var score core.Hash
		copy(score[:], h.Sum(nil))
		candidates = append(candidates, candidate{peer: peer, score: score})
	}
	t.mu.RUnlock()
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].score.String() < candidates[j].score.String() })
	if len(candidates) > certificateRelayFanout {
		candidates = candidates[:certificateRelayFanout]
	}
	priority := priorityFor(msg)
	for _, target := range candidates {
		_ = target.peer.enqueueRaw(raw, priority)
	}
}

func certificateID(c consensus.Certificate) core.Hash {
	raw, _ := encodePayload(wireMessage{Type: "certificate", Certificate: &c})
	raw = append([]byte("umiqo-certificate-message-v2\x00"), raw...)
	return sha256.Sum256(raw)
}

func evidenceID(e consensus.EquivocationEvidence) core.Hash {
	raw, _ := encodePayload(wireMessage{Type: "evidence", Evidence: &e})
	return sha256.Sum256(raw)
}

func finalizedID(entry consensus.FinalizedBlock) core.Hash {
	raw, _ := encodePayload(wireMessage{Type: "finalized", Finalized: &entry})
	return finalizedPayloadID(raw)
}

func finalizedPayloadID(raw []byte) core.Hash {
	h := sha256.New()
	h.Write([]byte("umiqo-finalized-message-v2\x00"))
	h.Write(raw)
	var id core.Hash
	h.Sum(id[:0])
	return id
}
