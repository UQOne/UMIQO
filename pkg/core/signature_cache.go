package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"sync/atomic"

	"github.com/UQOne/UMIQO/pkg/core/signing"
)

const signatureCacheShards = 256

const signatureCacheEntriesPerShard = 512

type signatureShard struct {
	mu    sync.Mutex
	valid map[[32]byte]struct{}
}
type signatureCache struct {
	shards     [signatureCacheShards]signatureShard
	transfers  [4096]atomic.Pointer[verifiedTransferID]
	hits       atomic.Uint64
	checks     atomic.Uint64
	rejections atomic.Uint64
	evictions  atomic.Uint64
}

var transactionSignatures signatureCache

type verifiedTransferID struct {
	id, chain, message Hash
	sender             [signing.HybridPublicSize]byte
	signature          [signing.HybridSignatureSize]byte
}

func (c *signatureCache) transferSlot(tx *Transaction, message []byte) *atomic.Pointer[verifiedTransferID] {
	if tx.Kind != TxTransfer || tx.FormatVersion != 4 || len(message) != sha256.Size ||
		len(tx.Sender) != signing.HybridPublicSize || len(tx.Signature) != signing.HybridSignatureSize {
		return nil
	}
	return &c.transfers[int(binary.LittleEndian.Uint16(message))%len(c.transfers)]
}

func (v *verifiedTransferID) matches(tx *Transaction, message []byte) (Hash, bool) {
	if v != nil && v.message == *(*Hash)(message) && v.chain == tx.ChainContext &&
		bytes.Equal(v.sender[:], tx.Sender) && bytes.Equal(v.signature[:], tx.Signature) {
		return v.id, true
	}
	return Hash{}, false
}

func (c *signatureCache) verifySigned(tx *Transaction, message []byte) (Hash, bool) {
	slot := c.transferSlot(tx, message)
	if slot != nil {
		if id, ok := slot.Load().matches(tx, message); ok {
			c.hits.Add(1)
			return id, true
		}
	}
	if len(message) != sha256.Size || !signing.ValidShape(tx.Sender, tx.Signature) {
		return Hash{}, false
	}
	owned := *tx
	digest := *(*Hash)(message)
	var snapshot *verifiedTransferID
	if slot != nil {
		snapshot = &verifiedTransferID{chain: tx.ChainContext, message: digest}
		copy(snapshot.sender[:], tx.Sender)
		copy(snapshot.signature[:], tx.Signature)
		owned.Sender, owned.Signature = snapshot.sender[:], snapshot.signature[:]
	} else {
		owned.Sender, owned.Signature = bytes.Clone(tx.Sender), bytes.Clone(tx.Signature)
	}
	id := owned.idFromDigest(digest[:])
	if !c.verifyID(id, owned.Sender, digest[:], owned.Signature) {
		return Hash{}, false
	}
	if slot != nil {
		snapshot.id = id
		slot.Store(snapshot)
	}
	return id, true
}

func (c *signatureCache) verifyID(id Hash, publicKey, digest, signature []byte) bool {
	shard := &c.shards[int(id[0])%signatureCacheShards]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if _, ok := shard.valid[id]; ok {
		c.hits.Add(1)
		return true
	}
	c.checks.Add(1)
	if !signing.Verify(publicKey, digest, signature) {
		c.rejections.Add(1)
		return false
	}
	if shard.valid == nil {
		shard.valid = make(map[[32]byte]struct{})
	}
	if len(shard.valid) >= signatureCacheEntriesPerShard {
		c.evictions.Add(uint64(len(shard.valid)))
		clear(shard.valid)
	}
	shard.valid[id] = struct{}{}
	return true
}

func TransactionSignatureCacheMetrics() map[string]uint64 {
	return map[string]uint64{
		"hits":            transactionSignatures.hits.Load(),
		"ed25519_checks":  transactionSignatures.checks.Load(),
		"rejections":      transactionSignatures.rejections.Load(),
		"evicted_entries": transactionSignatures.evictions.Load(),
		"max_entries":     signatureCacheShards * signatureCacheEntriesPerShard,
	}
}
