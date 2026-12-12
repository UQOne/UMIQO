package signing

import (
	"crypto/sha256"
	"sync/atomic"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var expandedPublicKeys [256]publicKeySet
var expandedSHA3Keys [256]publicKeySet

type expandedPublicKey struct {
	commitment [sha256.Size]byte
	packed     [mldsa65.PublicKeySize]byte
	key        mldsa65.PublicKey
}

type publicKeySet struct {
	slots [4]atomic.Pointer[expandedPublicKey]
	next  atomic.Uint32
}

func (s *publicKeySet) lookup(commitment [sha256.Size]byte, packed *[mldsa65.PublicKeySize]byte) *expandedPublicKey {
	for i := range s.slots {
		entry := s.slots[i].Load()
		if entry != nil && entry.commitment == commitment && entry.packed == *packed {
			return entry
		}
	}
	return nil
}

func (s *publicKeySet) remember(entry *expandedPublicKey) {
	slot := (s.next.Add(1) - 1) % uint32(len(s.slots))
	s.slots[slot].Store(entry)
}
