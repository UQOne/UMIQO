package signing

import (
	"bytes"
	"crypto/sha256"
	"sync/atomic"
)

type verifiedConsensusDigest struct {
	key       [HybridPublicSize]byte
	digest    [sha256.Size]byte
	signature [HybridSignatureSize]byte
}

var consensusDigests [256]atomic.Pointer[verifiedConsensusDigest]

func VerifyConsensusDigest(key []byte, digest [sha256.Size]byte, signature []byte) bool {
	if !IsHybrid(key) || len(signature) != HybridSignatureSize {
		return Verify(key, digest[:], signature)
	}
	slot := &consensusDigests[digest[0]]
	if last := slot.Load(); last != nil && last.digest == digest && bytes.Equal(key, last.key[:]) && bytes.Equal(signature, last.signature[:]) {
		return true
	}
	current := &verifiedConsensusDigest{digest: digest, key: *(*[HybridPublicSize]byte)(key), signature: *(*[HybridSignatureSize]byte)(signature)}
	if !Verify(current.key[:], current.digest[:], current.signature[:]) {
		return false
	}
	slot.Store(current)
	return true
}
