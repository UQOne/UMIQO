package core

import (
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
)

const StakeDestinationSize = 40

var errStakeAddress = errors.New("invalid personal staking address")

type StakeAddress struct {
	Index uint32
	Code  string
	Owner AccountID
}

func ValidStakeCode(code string) bool {
	if len(code) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if code[i] < 'a' || code[i] > 'z' {
			return false
		}
	}
	return true
}
func (a StakeAddress) prefix() string {
	if a.Code != "" {
		return a.Code
	}
	return "s" + strconv.FormatUint(uint64(a.Index), 10)
}
func (a StakeAddress) valid() bool {
	if a.Index == 0 || a.Index > 0x7fffffff || (a.Code != "" && !ValidStakeCode(a.Code)) || a.Owner.Kind != AccountUser || a.Owner.Validate() != nil {
		return false
	}
	return true
}
func (a StakeAddress) Binary() ([]byte, error) {
	if !a.valid() {
		return nil, errStakeAddress
	}
	raw := make([]byte, StakeDestinationSize)
	raw[0] = 0x53
	binary.BigEndian.PutUint32(raw[1:5], a.Index)
	copy(raw[5:8], a.Code)
	copy(raw[8:], a.Owner.Value[:])
	return raw, nil
}
func ParseStakeDestination(raw []byte) (StakeAddress, error) {
	if len(raw) != StakeDestinationSize || raw[0] != 0x53 {
		return StakeAddress{}, errStakeAddress
	}
	a := StakeAddress{Index: binary.BigEndian.Uint32(raw[1:5])}
	if raw[5] != 0 || raw[6] != 0 || raw[7] != 0 {
		a.Code = string(raw[5:8])
	}
	copy(a.Owner.Value[:], raw[8:])
	if !a.valid() {
		return StakeAddress{}, errStakeAddress
	}
	return a, nil
}
func (a StakeAddress) Address() (string, error) {
	raw, err := a.Binary()
	if err != nil {
		return "", err
	}
	return encodeCheckedAddress(a.prefix(), raw)
}
func ParseStakeAddress(s string) (StakeAddress, error) {
	i := strings.LastIndexByte(s, '1')
	if len(s) > 90 || i < 1 || len(s)-i-1 != 70 || s != strings.ToLower(s) {
		return StakeAddress{}, errStakeAddress
	}
	data, err := decodeBech32(s[i+1:])
	if err != nil || polymod(append(hrpExpand(s[:i]), data...)) != bech32mConstant {
		return StakeAddress{}, errStakeAddress
	}
	raw, err := convertBits(data[:len(data)-6], 5, 8, false)
	if err != nil {
		return StakeAddress{}, err
	}
	a, err := ParseStakeDestination(raw)
	if err != nil || a.prefix() != s[:i] {
		return StakeAddress{}, errStakeAddress
	}
	return a, nil
}
func ParseTransferAddress(s string) ([]byte, error) {
	if strings.HasPrefix(s, AddressHRP+"1") {
		id, err := ParseAddress(s)
		if err != nil {
			return nil, err
		}
		return id.Binary(), nil
	}
	a, err := ParseStakeAddress(s)
	if err != nil {
		return nil, err
	}
	return a.Binary()
}
func TransferUnits(raw []byte) uint64 {
	if len(raw) == StakeDestinationSize {
		return 1000
	}
	return 100
}
func ValidateTransferRecipient(raw []byte) error {
	if len(raw) == StakeDestinationSize {
		_, err := ParseStakeDestination(raw)
		return err
	}
	_, err := ParseAccountID(raw)
	return err
}
