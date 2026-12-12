package core

import (
	"errors"
	"fmt"
	"strings"

	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type AccountKind uint8

const (
	AccountUser AccountKind = iota
	AccountContract
	AccountSystem
	AccountIDSize   = 33
	AddressFormatV1 = byte(1)
	AddressHRP      = "umiqo"
	userAuthEd25519 = byte(1)
	bech32mConstant = uint32(0x2bc830a3)
)

type AccountID struct {
	Kind  AccountKind
	Value [32]byte
}

func UserAccountID(publicKey []byte) (AccountID, error) {
	if !signing.ValidPublic(publicKey) {
		return AccountID{}, errors.New("invalid account signing key")
	}
	if signing.IsMigratedAccount(publicKey) {
		publicKey = publicKey[1:33]
	}
	h := signing.DigestFor(publicKey)
	h.Write([]byte("UMIQO_USER_ACCOUNT_V1"))
	scheme := userAuthEd25519
	if signing.IsHybrid(publicKey) {
		scheme = 2
	}
	h.Write([]byte{0, scheme})
	h.Write(publicKey)
	var id AccountID
	id.Kind = AccountUser
	copy(id.Value[:], h.Sum(nil))
	return id, nil
}

func (id AccountID) Validate() error {
	if id.Kind > AccountSystem {
		return errors.New("unsupported account kind")
	}
	if id.Value == ([32]byte{}) {
		return errors.New("zero account ID")
	}
	return nil
}

func (id AccountID) Binary() []byte {
	out := make([]byte, AccountIDSize)
	out[0] = byte(id.Kind)
	copy(out[1:], id.Value[:])
	return out
}

func ParseAccountID(raw []byte) (AccountID, error) {
	if len(raw) != AccountIDSize {
		return AccountID{}, fmt.Errorf("account ID must be %d bytes", AccountIDSize)
	}
	id := AccountID{Kind: AccountKind(raw[0])}
	copy(id.Value[:], raw[1:])
	if err := id.Validate(); err != nil {
		return AccountID{}, err
	}
	return id, nil
}

func (id AccountID) Address() (string, error) {
	if err := id.Validate(); err != nil {
		return "", err
	}
	payload := append([]byte{AddressFormatV1}, id.Binary()...)
	return encodeCheckedAddress(AddressHRP, payload)
}

func encodeCheckedAddress(hrp string, payload []byte) (string, error) {
	data, err := convertBits(payload, 8, 5, true)
	if err != nil {
		return "", err
	}
	checksum := createChecksum(hrp, data)
	return hrp + "1" + encodeBech32(append(data, checksum...)), nil
}

func ParseAddress(address string) (AccountID, error) {
	if address == "" || address != strings.ToLower(address) {
		return AccountID{}, errors.New("address must be lowercase")
	}
	separator := strings.LastIndexByte(address, '1')
	if separator < 1 || address[:separator] != AddressHRP || separator+7 > len(address) {
		return AccountID{}, errors.New("invalid address HRP or length")
	}
	data, err := decodeBech32(address[separator+1:])
	if err != nil || len(data) < 6 || polymod(append(hrpExpand(AddressHRP), data...)) != bech32mConstant {
		return AccountID{}, errors.New("invalid Bech32m checksum")
	}
	payload, err := convertBits(data[:len(data)-6], 5, 8, false)
	if err != nil || len(payload) != 1+AccountIDSize {
		return AccountID{}, errors.New("invalid address payload")
	}
	if payload[0] != AddressFormatV1 {
		return AccountID{}, errors.New("unsupported address version")
	}
	return ParseAccountID(payload[1:])
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func polymod(values []byte) uint32 {
	chk := uint32(1)
	generators := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	for _, value := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(value)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 != 0 {
				chk ^= generators[i]
			}
		}
	}
	return chk
}
func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for _, c := range []byte(hrp) {
		out = append(out, c>>5)
	}
	out = append(out, 0)
	for _, c := range []byte(hrp) {
		out = append(out, c&31)
	}
	return out
}
func createChecksum(hrp string, data []byte) []byte {
	values := append(append(hrpExpand(hrp), data...), make([]byte, 6)...)
	mod := polymod(values) ^ bech32mConstant
	out := make([]byte, 6)
	for i := range out {
		out[i] = byte((mod >> (5 * (5 - i))) & 31)
	}
	return out
}
func encodeBech32(data []byte) string {
	var b strings.Builder
	for _, value := range data {
		b.WriteByte(bech32Charset[value])
	}
	return b.String()
}
func decodeBech32(value string) ([]byte, error) {
	out := make([]byte, len(value))
	for i, c := range []byte(value) {
		index := strings.IndexByte(bech32Charset, c)
		if index < 0 {
			return nil, errors.New("invalid Bech32 character")
		}
		out[i] = byte(index)
	}
	return out, nil
}
func convertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	var accumulator uint32
	var bits uint
	maxValue := uint32(1<<to) - 1
	out := make([]byte, 0, (len(data)*int(from)+int(to)-1)/int(to))
	for _, value := range data {
		if uint32(value)>>from != 0 {
			return nil, errors.New("invalid data range")
		}
		accumulator = accumulator<<from | uint32(value)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(accumulator>>bits&maxValue))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte(accumulator<<(to-bits)&maxValue))
		}
	} else if bits >= from || byte(accumulator<<(to-bits)&maxValue) != 0 {
		return nil, errors.New("invalid padding")
	}
	return out, nil
}
