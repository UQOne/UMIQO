package txindex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/mempool/admissionref"
)

const keyedRecordMagic = "UTS3"
const keyedRecordSize = recordPrefixSize + admissionref.KeyedBodySize

type cachedKeyLocation struct {
	key    [admissionref.PackedKeySize]byte
	offset int64
}
type keyLocationShard struct {
	mu    sync.RWMutex
	items map[[sha256.Size]byte]*cachedKeyLocation
}
type walKeyLocations [256]keyLocationShard

func (s *Store) CopyTransferPublicKey(commit [sha256.Size]byte, dst *[admissionref.PackedKeySize]byte) bool {
	if s == nil {
		return false
	}
	shard := &s.keyLocations[commit[0]]
	shard.mu.RLock()
	entry := shard.items[commit]
	shard.mu.RUnlock()
	if entry == nil {
		return false
	}
	*dst = entry.key
	return true
}

func (c *walKeyLocations) lookup(tx *core.Transaction) int64 {
	commit := *(*[sha256.Size]byte)(tx.Sender[1+ed25519.PublicKeySize:])
	shard := &c[commit[0]]
	shard.mu.RLock()
	entry := shard.items[commit]
	shard.mu.RUnlock()
	if entry != nil && bytes.Equal(entry.key[:], tx.Signature[ed25519.SignatureSize:ed25519.SignatureSize+admissionref.PackedKeySize]) {
		return entry.offset
	}
	return 0
}

func (c *walKeyLocations) remember(records []Record) {
	for i := range records {
		r := &records[i]
		tx := &r.Transaction
		commit := *(*[sha256.Size]byte)(tx.Sender[1+ed25519.PublicKeySize:])
		shard := &c[commit[0]]
		key := (*[admissionref.PackedKeySize]byte)(tx.Signature[ed25519.SignatureSize:])
		shard.mu.Lock()
		if old := shard.items[commit]; old == nil && signing.SumFor(tx.Sender, key[:]) == commit {
			if shard.items == nil {
				shard.items = make(map[[sha256.Size]byte]*cachedKeyLocation)
			}
			if len(shard.items) >= 32 {
				clear(shard.items)
			}
			shard.items[commit] = &cachedKeyLocation{key: *key, offset: r.transferOffset + admissionref.PublicKeyPosition}
		}
		shard.mu.Unlock()
	}
}
