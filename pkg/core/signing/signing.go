package signing

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"

	"github.com/UQOne/UMIQO/pkg/core/edverify"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	HybridPublicSize    = 1 + ed25519.PublicKeySize + sha256.Size
	HybridSignatureSize = ed25519.SignatureSize + mldsa65.PublicKeySize + mldsa65.SignatureSize
	tag                 = 2
	fileMagic           = "UQH1"
	migrationMagic      = "UQM1"
	domain              = "UMIQO_ED25519_MLDSA65_V1\x00"
	context             = "UMIQO-HYBRID-SIG-V1"
)

type PrivateKey interface{ Public() crypto.PublicKey }

type ExternalSigner interface {
	PrivateKey
	SignUMIQO([]byte) ([]byte, error)
}

type HybridKey struct {
	ed     ed25519.PrivateKey
	pq     *mldsa65.PrivateKey
	packed []byte
	id     []byte
}

func (k *HybridKey) Public() crypto.PublicKey {
	if k == nil {
		return nil
	}
	return bytes.Clone(k.id)
}
func IsHybrid(id []byte) bool {
	return len(id) == HybridPublicSize && (id[0] == tag || id[0] == 3 || id[0] == 4 || id[0] == 5)
}
func IsMigratedAccount(id []byte) bool { return IsHybrid(id) && (id[0] == 3 || id[0] == 5) }
func ValidAuthority(id []byte) bool    { return ValidPublic(id) && !IsMigratedAccount(id) }
func ValidPublic(id []byte) bool       { return len(id) == ed25519.PublicKeySize || IsHybrid(id) }

func DistinctAuthorities(ids [][]byte) bool {
	edKeys := make(map[string]bool, len(ids))
	pqKeys := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !ValidAuthority(id) {
			return false
		}
		ed := id
		if IsHybrid(id) {
			ed = id[1:33]
			pq := string(id[33:])
			if pqKeys[pq] {
				return false
			}
			pqKeys[pq] = true
		}
		if edKeys[string(ed)] {
			return false
		}
		edKeys[string(ed)] = true
	}
	return true
}
func ValidKey(k PrivateKey) bool {
	switch v := k.(type) {
	case ed25519.PrivateKey:
		return len(v) == ed25519.PrivateKeySize
	case *HybridKey:
		return v != nil && v.pq != nil && IsHybrid(v.id) &&
			len(v.ed) == ed25519.PrivateKeySize && len(v.packed) == mldsa65.PublicKeySize &&
			bytes.Equal(v.ed[ed25519.SeedSize:], v.id[1:33])
	case ExternalSigner:
		id := Public(v)
		return IsHybrid(id) && ValidAuthority(id)
	}
	return false
}
func Public(k PrivateKey) []byte {
	switch v := k.(type) {
	case ed25519.PrivateKey:
		if len(v) != ed25519.PrivateKeySize {
			return nil
		}
		return v.Public().(ed25519.PublicKey)
	case *HybridKey:
		if v == nil {
			return nil
		}
		return bytes.Clone(v.id)
	case ExternalSigner:
		id, _ := v.Public().([]byte)
		return bytes.Clone(id)
	}
	return nil
}
func GenerateHybrid() ([]byte, error) {
	raw := make([]byte, len(fileMagic)+32)
	copy(raw, fileMagic)
	_, err := rand.Read(raw[len(fileMagic):])
	return raw, err
}

func GenerateMigration(key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("legacy Ed25519 key required")
	}
	raw := make([]byte, 68)
	copy(raw, migrationMagic)
	copy(raw[4:36], key[:32])
	_, err := rand.Read(raw[36:])
	return raw, err
}

func UsesSHA3(id []byte) bool { return len(id) == HybridPublicSize && (id[0] == 4 || id[0] == 5) }
func DigestFor(id []byte) hash.Hash {
	if UsesSHA3(id) {
		return sha3.New256()
	}
	return sha256.New()
}
func SumFor(id, data []byte) [32]byte {
	if UsesSHA3(id) {
		return sha3.Sum256(data)
	}
	return sha256.Sum256(data)
}

func GenerateSHA3() ([]byte, error) {
	raw, err := GenerateHybrid()
	if err == nil {
		copy(raw, "UQH2")
	}
	return raw, err
}
func GenerateMigrationSHA3(key ed25519.PrivateKey) ([]byte, error) {
	raw, err := GenerateMigration(key)
	if err == nil {
		copy(raw, "UQM2")
	}
	return raw, err
}
func ParsePrivate(raw []byte) (PrivateKey, error) {
	if len(raw) == ed25519.PrivateKeySize {
		key := ed25519.NewKeyFromSeed(raw[:32])
		if !bytes.Equal(key, raw) {
			return nil, errors.New("inconsistent Ed25519 private key")
		}
		return key, nil
	}
	if len(raw) == 68 && string(raw[:4]) == "UQM2" {
		return hybridKey(5, raw[4:36], raw[36:])
	}
	if len(raw) == 36 && string(raw[:4]) == "UQH2" {
		edSeed, err := hkdf.Key(sha512.New, raw[4:], nil, "UMIQO-SIG-V2/Ed25519", 32)
		if err != nil {
			return nil, err
		}
		defer clear(edSeed)
		return hybridKey(4, edSeed, raw[4:])
	}
	if len(raw) == 68 && string(raw[:4]) == migrationMagic {
		return hybridKey(3, raw[4:36], raw[36:])
	}
	if len(raw) != len(fileMagic)+32 || string(raw[:len(fileMagic)]) != fileMagic {
		return nil, errors.New("unknown signing key format")
	}
	root := raw[len(fileMagic):]
	edSeed, err := hkdf.Key(sha256.New, root, nil, "UMIQO-SIG-V1/Ed25519", 32)
	if err != nil {
		return nil, err
	}
	defer clear(edSeed)
	return hybridKey(tag, edSeed, root)
}
func hybridKey(identityTag byte, edSeed, root []byte) (PrivateKey, error) {
	kdf, label := sha256.New, "UMIQO-SIG-V1/ML-DSA-65"
	if identityTag == 4 || identityTag == 5 {
		kdf, label = sha512.New, "UMIQO-SIG-V2/ML-DSA-65"
	}
	pqSeed, err := hkdf.Key(kdf, root, nil, label, 32)
	if err != nil {
		return nil, err
	}
	defer clear(pqSeed)
	pk, sk := mldsa65.NewKeyFromSeed((*[32]byte)(pqSeed))
	packed := pk.Bytes()
	ed := ed25519.NewKeyFromSeed(edSeed)
	var hash [32]byte
	if identityTag == 4 || identityTag == 5 {
		hash = sha3.Sum256(packed)
	} else {
		hash = sha256.Sum256(packed)
	}
	id := append([]byte{identityTag}, ed[32:]...)
	id = append(id, hash[:]...)
	return &HybridKey{ed: ed, pq: sk, packed: packed, id: id}, nil
}
func transcript(id, msg []byte) []byte {
	b := make([]byte, 0, len(domain)+len(id)+len(msg))
	b = append(b, domain...)
	b = append(b, id...)
	return append(b, msg...)
}

func Sign(k PrivateKey, msg []byte) (sig []byte, err error) {
	defer func() {
		if recover() != nil {
			sig, err = nil, errors.New("signing provider failed")
		}
	}()
	if !ValidKey(k) {
		return nil, errors.New("invalid signing key")
	}
	switch v := k.(type) {
	case ed25519.PrivateKey:
		if !bytes.Equal(v, ed25519.NewKeyFromSeed(v[:ed25519.SeedSize])) {
			return nil, errors.New("inconsistent Ed25519 key")
		}
		return ed25519.Sign(v, msg), nil
	case ExternalSigner:
		signature, err := v.SignUMIQO(msg)
		if err != nil {
			return nil, err
		}
		if !Verify(Public(k), msg, signature) {
			return nil, errors.New("invalid external signature")
		}
		return signature, nil
	case *HybridKey:
		b := transcript(v.id, msg)
		out := make([]byte, HybridSignatureSize)
		copy(out, ed25519.Sign(v.ed, b))
		copy(out[64:], v.packed)
		if err := mldsa65.SignTo(v.pq, b, []byte(context), false, out[64+mldsa65.PublicKeySize:]); err != nil {
			return nil, fmt.Errorf("ML-DSA signing failed: %w", err)
		}
		if !Verify(v.id, msg, out) {
			return nil, errors.New("inconsistent hybrid signature")
		}
		return out, nil
	default:
		return nil, errors.New("unsupported signing key")
	}
}

func HybridEdwardsCandidate(id, msg, sig []byte) (edverify.Candidate, bool) {
	if !IsHybrid(id) || len(sig) != HybridSignatureSize {
		return edverify.Candidate{}, false
	}
	return edverify.NewCandidate(id[1:33], transcript(id, msg), sig[:64])
}

func ValidShape(id, sig []byte) bool {
	return (len(id) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize) || (IsHybrid(id) && len(sig) == HybridSignatureSize)
}
func Verify(id, msg, sig []byte) bool {
	if !ValidShape(id, sig) {
		return false
	}
	if len(id) == ed25519.PublicKeySize {
		return ed25519.Verify(id, msg, sig)
	}
	packed := (*[mldsa65.PublicKeySize]byte)(sig[64 : 64+mldsa65.PublicKeySize])
	commitment := [sha256.Size]byte(id[33:])
	set := &expandedPublicKeys[commitment[0]]
	if UsesSHA3(id) {
		set = &expandedSHA3Keys[commitment[0]]
	}
	entry := set.lookup(commitment, packed)
	var owned [mldsa65.PublicKeySize]byte
	if entry == nil {
		owned = *packed
		if SumFor(id, owned[:]) != commitment {
			return false
		}
	}
	b := transcript(id, msg)
	if !edverify.Cached(id[1:33], b, sig[:64]) && !ed25519.Verify(id[1:33], b, sig[:64]) {
		return false
	}
	pqSignature := sig[64+mldsa65.PublicKeySize:]
	if entry != nil {
		return mldsa65.Verify(&entry.key, b, []byte(context), pqSignature)
	}
	entry = &expandedPublicKey{commitment: commitment, packed: owned}
	entry.key.Unpack(&entry.packed)
	if !mldsa65.Verify(&entry.key, b, []byte(context), pqSignature) {
		return false
	}
	set.remember(entry)
	return true
}
