package p2p

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"

	"github.com/UQOne/UMIQO/pkg/core"
)

const (
	BatchChunkSize       = 64 << 10
	MaxBatchFramePayload = BatchChunkSize + 256
)

type BatchOffer struct {
	MessageID    core.Hash
	ChainContext core.Hash
	Version      uint8
	Epoch        uint64
	DataSlot     uint64
	BatchHash    core.Hash
	DeclaredSize uint32
	TotalChunks  uint32
}
type BatchRequest struct {
	MessageID core.Hash
	RequestID uint64
	BatchHash core.Hash
}
type BatchChunk struct {
	MessageID   core.Hash
	RequestID   uint64
	BatchHash   core.Hash
	ChunkIndex  uint32
	TotalChunks uint32
	ChunkOffset uint32
	Payload     []byte
	Checksum    uint32
}
type BatchTransferComplete struct {
	MessageID   core.Hash
	RequestID   uint64
	BatchHash   core.Hash
	EncodedSize uint32
}
type BatchBlob struct {
	MessageID core.Hash
	Payload   []byte
}
type GetBatch struct {
	MessageID            core.Hash
	RequestID            uint64
	BatchHash            core.Hash
	ExpectedManifestHash core.Hash
	MaxResponseBytes     uint32
}
type BatchNotFound struct {
	MessageID core.Hash
	RequestID uint64
	BatchHash core.Hash
}

var batchMessageDomains = map[string]string{
	"batch_offer": "UMIQO_BATCH_OFFER_ID_V1", "batch_request": "UMIQO_BATCH_REQUEST_ID_V1",
	"batch_chunk": "UMIQO_BATCH_BODY_ID_V1", "batch_transfer_complete": "UMIQO_BATCH_BODY_ID_V1",
	"batch_availability_ack": "UMIQO_BATCH_ACK_ID_V1", "batch_certificate": "UMIQO_BATCH_CERT_ID_V1",
	"bundle_manifest": "UMIQO_BUNDLE_MANIFEST_ID_V1", "bundle_ready_ack": "UMIQO_BUNDLE_READY_ACK_ID_V1",
	"bundle_certificate": "UMIQO_BUNDLE_CERT_ID_V1", "get_batch": "UMIQO_BATCH_REQUEST_ID_V1",
	"batch_not_found": "UMIQO_BATCH_NOT_FOUND_ID_V1",
}

func BatchMessageID(kind string, payload []byte) (core.Hash, error) {
	domain, ok := batchMessageDomains[kind]
	if !ok {
		return core.Hash{}, errors.New("unknown batch message type")
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write([]byte(kind))
	h.Write([]byte{0})
	h.Write(payload)
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out, nil
}
func ChunkChecksum(payload []byte) uint32 {
	return crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli))
}

func (v *BatchOffer) Seal()   { v.MessageID, _ = BatchMessageID("batch_offer", offerIDPayload(*v)) }
func (v *BatchRequest) Seal() { v.MessageID, _ = BatchMessageID("batch_request", requestIDPayload(*v)) }
func (v *BatchChunk) Seal() {
	v.Checksum = ChunkChecksum(v.Payload)
	v.MessageID, _ = BatchMessageID("batch_chunk", chunkIDPayload(*v))
}
func (v *BatchTransferComplete) Seal() {
	v.MessageID, _ = BatchMessageID("batch_transfer_complete", completeIDPayload(*v))
}
func (v *BatchBlob) Seal(kind string) error {
	id, err := BatchMessageID(kind, v.Payload)
	v.MessageID = id
	return err
}
func (v *GetBatch) Seal() { v.MessageID, _ = BatchMessageID("get_batch", getBatchIDPayload(*v)) }
func (v *BatchNotFound) Seal() {
	v.MessageID, _ = BatchMessageID("batch_not_found", notFoundIDPayload(*v))
}

func offerIDPayload(v BatchOffer) []byte {
	w := &binWriter{}
	w.raw(v.ChainContext[:])
	w.u8(v.Version)
	w.u64(v.Epoch)
	w.u64(v.DataSlot)
	w.raw(v.BatchHash[:])
	w.u32(v.DeclaredSize)
	w.u32(v.TotalChunks)
	return w.Bytes()
}
func requestIDPayload(v BatchRequest) []byte {
	w := &binWriter{}
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
	return w.Bytes()
}
func chunkIDPayload(v BatchChunk) []byte {
	w := &binWriter{}
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
	w.u32(v.ChunkIndex)
	w.u32(v.TotalChunks)
	w.u32(v.ChunkOffset)
	w.blob(v.Payload)
	w.u32(v.Checksum)
	return w.Bytes()
}
func completeIDPayload(v BatchTransferComplete) []byte {
	w := &binWriter{}
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
	w.u32(v.EncodedSize)
	return w.Bytes()
}
func getBatchIDPayload(v GetBatch) []byte {
	w := &binWriter{}
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
	w.raw(v.ExpectedManifestHash[:])
	w.u32(v.MaxResponseBytes)
	return w.Bytes()
}
func notFoundIDPayload(v BatchNotFound) []byte {
	w := &binWriter{}
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
	return w.Bytes()
}

func validateOffer(v BatchOffer) error {
	return validateBatchWireID("batch_offer", v.MessageID, offerIDPayload(v))
}
func validateRequest(v BatchRequest) error {
	return validateBatchWireID("batch_request", v.MessageID, requestIDPayload(v))
}
func validateChunk(v BatchChunk) error {
	if len(v.Payload) > BatchChunkSize || v.Checksum != ChunkChecksum(v.Payload) {
		return errors.New("invalid batch chunk")
	}
	return validateBatchWireID("batch_chunk", v.MessageID, chunkIDPayload(v))
}
func validateComplete(v BatchTransferComplete) error {
	return validateBatchWireID("batch_transfer_complete", v.MessageID, completeIDPayload(v))
}
func validateBlob(kind string, v BatchBlob) error {
	return validateBatchWireID(kind, v.MessageID, v.Payload)
}
func validateGetBatch(v GetBatch) error {
	return validateBatchWireID("get_batch", v.MessageID, getBatchIDPayload(v))
}
func validateNotFound(v BatchNotFound) error {
	return validateBatchWireID("batch_not_found", v.MessageID, notFoundIDPayload(v))
}

func putBatchOffer(w *binWriter, v BatchOffer) {
	w.raw(v.MessageID[:])
	w.raw(v.ChainContext[:])
	w.u8(v.Version)
	w.u64(v.Epoch)
	w.u64(v.DataSlot)
	w.raw(v.BatchHash[:])
	w.u32(v.DeclaredSize)
	w.u32(v.TotalChunks)
}
func getBatchOffer(r *binReader) BatchOffer {
	var v BatchOffer
	copy(v.MessageID[:], r.take(32))
	copy(v.ChainContext[:], r.take(32))
	v.Version = r.u8()
	v.Epoch = r.u64()
	v.DataSlot = r.u64()
	copy(v.BatchHash[:], r.take(32))
	v.DeclaredSize = r.u32()
	v.TotalChunks = r.u32()
	return v
}
func putBatchRequest(w *binWriter, v BatchRequest) {
	w.raw(v.MessageID[:])
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
}
func getBatchRequest(r *binReader) BatchRequest {
	var v BatchRequest
	copy(v.MessageID[:], r.take(32))
	v.RequestID = r.u64()
	copy(v.BatchHash[:], r.take(32))
	return v
}
func putBatchChunk(w *binWriter, v BatchChunk) {
	w.raw(v.MessageID[:])
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
	w.u32(v.ChunkIndex)
	w.u32(v.TotalChunks)
	w.u32(v.ChunkOffset)
	w.blob(v.Payload)
	w.u32(v.Checksum)
}
func getBatchChunk(r *binReader) BatchChunk {
	var v BatchChunk
	copy(v.MessageID[:], r.take(32))
	v.RequestID = r.u64()
	copy(v.BatchHash[:], r.take(32))
	v.ChunkIndex = r.u32()
	v.TotalChunks = r.u32()
	v.ChunkOffset = r.u32()
	v.Payload = r.blob(BatchChunkSize)
	v.Checksum = r.u32()
	return v
}
func putBatchComplete(w *binWriter, v BatchTransferComplete) {
	w.raw(v.MessageID[:])
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
	w.u32(v.EncodedSize)
}
func getBatchComplete(r *binReader) BatchTransferComplete {
	var v BatchTransferComplete
	copy(v.MessageID[:], r.take(32))
	v.RequestID = r.u64()
	copy(v.BatchHash[:], r.take(32))
	v.EncodedSize = r.u32()
	return v
}
func putBatchBlob(w *binWriter, v BatchBlob) { w.raw(v.MessageID[:]); w.blob(v.Payload) }
func getBatchBlob(r *binReader, limit int) BatchBlob {
	var v BatchBlob
	copy(v.MessageID[:], r.take(32))
	v.Payload = r.blob(limit)
	return v
}
func putGetBatch(w *binWriter, v GetBatch) {
	w.raw(v.MessageID[:])
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
	w.raw(v.ExpectedManifestHash[:])
	w.u32(v.MaxResponseBytes)
}
func getGetBatch(r *binReader) GetBatch {
	var v GetBatch
	copy(v.MessageID[:], r.take(32))
	v.RequestID = r.u64()
	copy(v.BatchHash[:], r.take(32))
	copy(v.ExpectedManifestHash[:], r.take(32))
	v.MaxResponseBytes = r.u32()
	return v
}
func putBatchNotFound(w *binWriter, v BatchNotFound) {
	w.raw(v.MessageID[:])
	w.u64(v.RequestID)
	w.raw(v.BatchHash[:])
}
func getBatchNotFound(r *binReader) BatchNotFound {
	var v BatchNotFound
	copy(v.MessageID[:], r.take(32))
	v.RequestID = r.u64()
	copy(v.BatchHash[:], r.take(32))
	return v
}

func validateBatchWireID(kind string, id core.Hash, payload []byte) error {
	expected, err := BatchMessageID(kind, payload)
	if err != nil {
		return err
	}
	if id != expected {
		return errors.New("invalid batch message ID")
	}
	return nil
}
func idPayload(parts ...[]byte) []byte {
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	out := make([]byte, 0, size)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}
func u64Bytes(v uint64) []byte { var b [8]byte; binary.BigEndian.PutUint64(b[:], v); return b[:] }
