package p2p

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/UQOne/UMIQO/pkg/compact"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func marshalWire(msg wireMessage) ([]byte, error) {
	code, ok := wireTypeCode[msg.Type]
	if !ok {
		return nil, errors.New("invalid wire message type")
	}
	w := &binWriter{}
	w.Grow(estimatedFrameCapacity(msg))
	w.raw(make([]byte, frameHeaderSize))
	encodePayloadInto(w, msg)
	if w.err != nil {
		return nil, w.err
	}
	if w.Len()-frameHeaderSize > maxPayloadForKind(msg.Type) {
		return nil, errors.New("P2P message too large")
	}
	raw := w.Bytes()
	copy(raw[:4], frameMagic[:])
	raw[4] = frameVersion
	raw[5] = code
	binary.BigEndian.PutUint16(raw[6:8], 0)
	binary.BigEndian.PutUint32(raw[8:12], uint32(len(raw)-frameHeaderSize))
	return raw, nil
}

func blockFrameHint(b core.Block) int {
	if b.Header.CapacityVersion == compact.Version {
		if size, err := compact.BlockSize(b); err == nil {
			return min(size, maxMessageSize)
		}
	}
	size := 256 + len(b.Header.Proposer) + len(b.Signature)
	for i := range b.Transactions {
		tx := &b.Transactions[i]
		size += 96 + len(tx.Sender) + len(tx.SenderAccountID) + len(tx.Signature)
		if tx.Transfer != nil {
			size += len(tx.Transfer.Recipient)
		}
		if tx.Shielded != nil {
			size += len(tx.Shielded.Operation) + len(tx.Shielded.Proof)
		}
		if tx.Private != nil {
			size += len(tx.Private.Ciphertext) + len(tx.Private.Proof)
		}
		if size >= maxMessageSize {
			return maxMessageSize
		}
	}
	return size
}

func certificateHint(c consensus.Certificate) int {
	size := 256 + len(c.NetworkID) + len(c.SignerBitmap)
	for i := range c.Votes {
		v := &c.Votes[i]
		size += 192 + len(v.NetworkID) + len(v.Signature) + len(v.ValidatorID)
		if size >= maxMessageSize {
			return maxMessageSize
		}
	}
	return size
}

func estimatedFrameCapacity(msg wireMessage) int {
	switch msg.Type {
	case "proposal":
		if msg.Proposal != nil {
			p := msg.Proposal
			n := frameHeaderSize + 512 + blockFrameHint(p.Block) + len(p.Message.Signature) + len(p.Message.ValidatorID) + len(p.Message.NetworkID)
			if p.ValidQC != nil {
				n += certificateHint(*p.ValidQC)
			}
			return min(n, maxPayloadForKind(msg.Type))
		}
	case "block":
		if msg.Block != nil {
			return frameHeaderSize + blockFrameHint(*msg.Block)
		}
	case "blocks":
		n := frameHeaderSize + 4
		for i := range msg.Blocks {
			n += blockFrameHint(msg.Blocks[i])
			if n >= maxMessageSize {
				return maxMessageSize
			}
		}
		return n
	case "finalized":
		if msg.Finalized != nil {
			return min(frameHeaderSize+blockFrameHint(msg.Finalized.Block)+certificateHint(msg.Finalized.Certificate), maxPayloadForKind(msg.Type))
		}
	case "finalized_blocks":
		n := frameHeaderSize + 128 + len(msg.SyncSessionID)
		for _, entry := range msg.FinalizedBlocks {
			n += blockFrameHint(entry.Block) + certificateHint(entry.Certificate)
			if n >= maxMessageSize {
				return maxMessageSize
			}
		}
		return n
	case "batch_chunk":
		if msg.BatchChunk != nil {
			return frameHeaderSize + 128 + len(msg.BatchChunk.Payload)
		}
	case "batch_availability_ack", "batch_certificate", "bundle_manifest", "bundle_ready_ack", "bundle_certificate":
		if msg.BatchBlob != nil {
			return frameHeaderSize + 40 + len(msg.BatchBlob.Payload)
		}
	}
	return 1024
}

func readMessage(reader *bufio.Reader) (wireMessage, error) {
	msg, _, err := readMessageSized(reader)
	return msg, err
}

func readMessageSized(reader *bufio.Reader) (wireMessage, int, error) {
	msg, size, _, _, err := readMessageSizedTimed(reader)
	return msg, size, err
}

func readMessageSizedTimed(reader *bufio.Reader) (wireMessage, int, time.Duration, time.Duration, error) {
	return readMessageFiltered(reader, nil)
}

func readMessageFiltered(reader *bufio.Reader, t *TCP) (wireMessage, int, time.Duration, time.Duration, error) {
	readStarted := time.Now()
	var header [frameHeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return wireMessage{}, 0, time.Since(readStarted), 0, err
	}
	if !bytes.Equal(header[:4], frameMagic[:]) {
		return wireMessage{}, frameHeaderSize, time.Since(readStarted), 0, errors.New("invalid P2P frame magic")
	}
	if header[4] != frameVersion {
		return wireMessage{}, frameHeaderSize, time.Since(readStarted), 0, fmt.Errorf("unsupported P2P frame version %d", header[4])
	}
	if binary.BigEndian.Uint16(header[6:8]) != 0 {
		return wireMessage{}, frameHeaderSize, time.Since(readStarted), 0, errors.New("unsupported P2P frame flags")
	}
	kind, ok := wireCodeType[header[5]]
	if !ok {
		return wireMessage{}, frameHeaderSize, time.Since(readStarted), 0, errors.New("unknown P2P message type")
	}
	size := binary.BigEndian.Uint32(header[8:12])
	if size > uint32(maxPayloadForKind(kind)) {
		return wireMessage{}, frameHeaderSize, time.Since(readStarted), 0, errors.New("P2P message too large")
	}
	payload := make([]byte, int(size))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return wireMessage{}, frameHeaderSize + int(size), time.Since(readStarted), 0, err
	}
	readDuration := time.Since(readStarted)
	decodeStarted := time.Now()
	if t != nil && kind == "proposal" {
		digest := sha256.Sum256(payload)
		t.mu.RLock()
		seen := t.proposalFrames[int(digest[0])%len(t.proposalFrames)] == digest
		t.mu.RUnlock()
		if seen {
			return wireMessage{Type: kind}, frameHeaderSize + int(size), readDuration, time.Since(decodeStarted), nil
		}
	}
	if t != nil && kind == "finalized" {
		id := finalizedPayloadID(payload)
		t.mu.RLock()
		_, seen := t.seenConsensus[id]
		t.mu.RUnlock()
		if seen {
			return wireMessage{Type: kind}, frameHeaderSize + int(size), readDuration, time.Since(decodeStarted), nil
		}
	}
	msg, err := decodePayload(kind, payload)
	return msg, frameHeaderSize + int(size), readDuration, time.Since(decodeStarted), err
}

func maxPayloadForKind(kind string) int {
	switch kind {
	case "node_challenge":
		return 32
	case "node_proof":
		return 4 + signing.HybridSignatureSize
	case "batch_cert_inventory", "batch_cert_need":
		return maxCertificateInventoryPayload
	case "batch_chunk":
		return MaxBatchFramePayload
	case "batch_offer", "batch_request", "batch_transfer_complete", "get_batch", "batch_not_found":
		return 512
	case "proposal", "finalized", "finalized_blocks":
		return 16 << 20
	case "batch_certificate", "bundle_certificate":
		return 8 << 20
	case "batch_availability_ack", "bundle_manifest", "bundle_ready_ack":
		return 1 << 20
	default:
		return maxMessageSize
	}
}

func JSONSize(msg wireMessage) int { raw, _ := json.Marshal(msg); return len(raw) + 1 }
