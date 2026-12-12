package shielded

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

const hybridAddressPrefix = "umiqop2"
const hybridAddressDomain = "UMIQO_PRIVATE_ADDRESS_V2\x00"
const hybridNoteTag = "UQN2"
const hybridPublicKeySize = 1216
const hybridNoteSize = len(hybridNoteTag) + 1120 + 72 + 16

func parseHybridAddress(address string, chain [32]byte) (Field, hpke.PublicKey, error) {
	const descriptorSize = 32 + 32 + hybridPublicKeySize + 8
	var owner Field
	if !strings.HasPrefix(address, hybridAddressPrefix) || len(address) != len(hybridAddressPrefix)+base64.RawURLEncoding.EncodedLen(descriptorSize) {
		return owner, nil, errors.New("hybrid receive descriptor required")
	}
	token := address[len(hybridAddressPrefix):]
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != descriptorSize || base64.RawURLEncoding.EncodeToString(raw) != token || !bytes.Equal(raw[:32], chain[:]) {
		return owner, nil, errors.New("invalid hybrid descriptor or chain")
	}
	body := raw[:len(raw)-8]
	check := sha256.Sum256(append([]byte(hybridAddressDomain), body...))
	copy(owner[:], body[32:64])
	if !bytes.Equal(check[:8], raw[len(body):]) || !owner.valid() || owner == (Field{}) {
		return Field{}, nil, errors.New("invalid hybrid descriptor owner or checksum")
	}
	key, err := hpke.MLKEM768X25519().NewPublicKey(body[64:])
	return owner, key, err
}

func isHybridNote(ct []byte) bool {
	return len(ct) == hybridNoteSize && bytes.HasPrefix(ct, []byte(hybridNoteTag))
}
