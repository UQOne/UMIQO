package p2p

import (
	"errors"
	"sort"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
)

func (t *TCP) sendBatchToPeer(peerID string, msg wireMessage) error {
	if t.networkDisabled.Load() {
		return nil
	}
	t.mu.RLock()
	var target *tcpPeer
	for _, peer := range t.peers {
		if peer.id == peerID {
			target = peer
			break
		}
	}
	t.mu.RUnlock()
	if target == nil {
		return errors.New("batch peer is not connected")
	}
	return target.send(msg)
}

func (t *TCP) AuthenticatedPeerIDs() []string {
	t.mu.RLock()
	ids := make([]string, 0, len(t.peers))
	for _, peer := range t.peers {
		if !peer.syncOnly.Load() && !peer.revoked.Load() {
			ids = append(ids, peer.id)
		}
	}
	t.mu.RUnlock()
	sort.Strings(ids)
	return ids
}

func (t *TCP) SendBatchOffer(peerID string, v BatchOffer) error {
	v.Seal()
	return t.sendBatchToPeer(peerID, wireMessage{Type: "batch_offer", BatchOffer: &v})
}

func (t *TCP) SendBatchRequest(peerID string, v BatchRequest) error {
	v.Seal()
	return t.sendBatchToPeer(peerID, wireMessage{Type: "batch_request", BatchRequest: &v})
}

func (t *TCP) SendBatchChunk(peerID string, v BatchChunk) error {
	v.Seal()
	return t.sendBatchToPeer(peerID, wireMessage{Type: "batch_chunk", BatchChunk: &v})
}

func (t *TCP) SendBatchComplete(peerID string, v BatchTransferComplete) error {
	v.Seal()
	return t.sendBatchToPeer(peerID, wireMessage{Type: "batch_transfer_complete", BatchComplete: &v})
}

func (t *TCP) SendBatchBlob(peerID, kind string, v BatchBlob) error {
	if err := v.Seal(kind); err != nil {
		return err
	}
	return t.sendBatchToPeer(peerID, wireMessage{Type: kind, BatchBlob: &v})
}

func (t *TCP) SendGetBatch(peerID string, v GetBatch) error {
	v.Seal()
	return t.sendBatchToPeer(peerID, wireMessage{Type: "get_batch", GetBatch: &v})
}

func (t *TCP) SendBatchNotFound(peerID string, v BatchNotFound) error {
	v.Seal()
	return t.sendBatchToPeer(peerID, wireMessage{Type: "batch_not_found", BatchNotFound: &v})
}

func (t *TCP) SendCertificateInventory(peerID string, v CertificateInventory) error {
	return t.sendBatchToPeer(peerID, wireMessage{Type: "batch_cert_inventory", CertificateInventory: &v})
}

func (t *TCP) SendCertificateNeed(peerID string, v CertificateNeed) error {
	return t.sendBatchToPeer(peerID, wireMessage{Type: "batch_cert_need", CertificateNeed: &v})
}

func (t *TCP) SendBatchBody(peerID string, requestID uint64, hash core.Hash, encoded []byte) error {
	if len(encoded) > 256<<10 {
		return errors.New("encoded batch exceeds transfer limit")
	}
	total := uint32((len(encoded) + BatchChunkSize - 1) / BatchChunkSize)
	for index, offset := uint32(0), 0; offset < len(encoded); index, offset = index+1, offset+BatchChunkSize {
		end := offset + BatchChunkSize
		if end > len(encoded) {
			end = len(encoded)
		}
		chunk := BatchChunk{
			RequestID:   requestID,
			BatchHash:   hash,
			ChunkIndex:  index,
			TotalChunks: total,
			ChunkOffset: uint32(offset),
			Payload:     append([]byte(nil), encoded[offset:end]...),
		}
		for {
			err := t.SendBatchChunk(peerID, chunk)
			if err == nil {
				break
			}
			if !errors.Is(err, errPeerQueueFull) {
				return err
			}
			time.Sleep(time.Millisecond)
		}
	}
	for {
		err := t.SendBatchComplete(peerID, BatchTransferComplete{RequestID: requestID, BatchHash: hash, EncodedSize: uint32(len(encoded))})
		if err == nil {
			return nil
		}
		if !errors.Is(err, errPeerQueueFull) {
			return err
		}
		time.Sleep(time.Millisecond)
	}
}
