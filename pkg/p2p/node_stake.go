package p2p

import (
	"encoding/hex"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
)

func (t *TCP) NodeAuthorized() bool {
	if t.cfg.AuthorizeNode == nil {
		return true
	}
	if !t.localApproved.Load() {
		return false
	}
	if !t.cfg.SyncFollower {
		return true
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, p := range t.peers {
		if !p.syncOnly.Load() && !p.revoked.Load() {
			return true
		}
	}
	return false
}
func (t *TCP) allowedNode(id string) bool {
	if t.cfg.AuthorizeNode == nil {
		return true
	}
	key, err := hex.DecodeString(id)
	return err == nil && t.cfg.AuthorizeNode(key)
}

func (t *TCP) RefreshNodeStake(entry consensus.FinalizedBlock) {
	if t.cfg.AuthorizeNode == nil {
		return
	}
	t.admissionMu.Lock()
	defer t.admissionMu.Unlock()
	local := t.allowedNode(t.cfg.NodeID)
	was := t.localApproved.Swap(local)
	t.mu.RLock()
	peers := make([]*tcpPeer, 0, len(t.peers))
	for _, p := range t.peers {
		peers = append(peers, p)
	}
	t.mu.RUnlock()
	var notice []byte
	for _, p := range peers {
		if p.revoked.Load() {
			continue
		}
		if local && t.allowedNode(p.id) {
			if p.syncOnly.Swap(false) {
				t.mu.Lock()
				if t.peers[p.address] == p && p.shareable {
					t.recordPeerLocked(p.address)
				}
				t.mu.Unlock()
				_ = p.send(wireMessage{Type: "peers", Peers: t.shareWith(p)})
			}
			continue
		}
		if p.syncOnly.Load() && p.outbound && (!was || local) {
			continue
		}
		p.revoked.Store(true)
		t.mu.Lock()
		if t.peers[p.address] == p {
			delete(t.peers, p.address)
			if !t.discovery.seeds[p.address] {
				t.forgetLocked(p.address)
			}
			delete(t.discovery.verified, p.address)
			select {
			case t.discovery.dirty <- struct{}{}:
			default:
			}
		}
		t.mu.Unlock()
		if local && entry.Block.Header.Height > 0 {
			if notice == nil {
				notice, _ = t.encodeWire(wireMessage{Type: "finalized", Finalized: &entry})
			}
			if len(notice) > 0 && p.enqueueRawAndClose(notice) == nil {
				time.AfterFunc(time.Second, p.close)
				continue
			}
		}
		p.close()
	}
	if was && !local && t.cfg.OnNodeRevoked != nil {
		t.cfg.OnNodeRevoked()
	}
}
