package core

import (
	"encoding/hex"
	"fmt"
)

type Hash [32]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

func ParseHash(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) {
		return h, fmt.Errorf("invalid hash")
	}
	copy(h[:], b)
	return h, nil
}
