package admissionref

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"io"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const PackedKeySize = mldsa65.PublicKeySize
const PublicKeyPosition = SignaturePosition + ed25519.SignatureSize
const KeyedBodySize = BodySize - PackedKeySize + 8

func AppendKeyedBody(dst []byte, tx *core.Transaction, keyOffset int64) []byte {
	dst = appendBodyPrefix(dst, tx)
	dst = append(dst, tx.Signature[:ed25519.SignatureSize]...)
	dst = binary.BigEndian.AppendUint64(dst, uint64(keyOffset))
	return append(dst, tx.Signature[ed25519.SignatureSize+PackedKeySize:]...)
}

type packedKey struct {
	sha3       bool
	bytes      [PackedKeySize]byte
	commitment [sha256.Size]byte
}

type KeyReader struct {
	File io.ReaderAt
	keys map[int64]*packedKey
}

func (r *KeyReader) Decode(raw []byte, bodyOffset int64) (core.Transaction, error) {
	if len(raw) != KeyedBodySize || r == nil || r.File == nil {
		return core.Transaction{}, errors.New("invalid keyed admission body")
	}
	offset := int64(binary.BigEndian.Uint64(raw[PublicKeyPosition:]))
	if offset <= 0 || bodyOffset < PackedKeySize || offset > bodyOffset-PackedKeySize {
		return core.Transaction{}, errors.New("invalid backward public key reference")
	}
	key := r.keys[offset]
	if key == nil {
		key = new(packedKey)
		if _, err := r.File.ReadAt(key.bytes[:], offset); err != nil {
			return core.Transaction{}, err
		}
		key.commitment = signing.SumFor(raw[32:32+signing.HybridPublicSize], key.bytes[:])
		key.sha3 = signing.UsesSHA3(raw[32 : 32+signing.HybridPublicSize])
	}
	if key.sha3 != signing.UsesSHA3(raw[32:32+signing.HybridPublicSize]) || !bytes.Equal(key.commitment[:], raw[32+1+ed25519.PublicKeySize:32+1+ed25519.PublicKeySize+sha256.Size]) {
		return core.Transaction{}, errors.New("admission public key commitment mismatch")
	}
	if len(r.keys) < maxReferences {
		if r.keys == nil {
			r.keys = make(map[int64]*packedKey)
		}
		r.keys[offset] = key
	}
	full := make([]byte, 0, BodySize)
	full = append(full, raw[:PublicKeyPosition]...)
	full = append(full, key.bytes[:]...)
	full = append(full, raw[PublicKeyPosition+8:]...)
	return DecodeBody(full)
}

func HasKeyedOffsets(offsets []int64) bool {
	for _, offset := range offsets {
		if offset < 0 {
			return true
		}
	}
	return false
}
