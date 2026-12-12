package uint128

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
)

type Uint [2]uint64

var ErrRange = errors.New("invalid uint128")

func From64(n uint64) Uint { return Uint{0, n} }
func FromBig(n *big.Int) (Uint, error) {
	if n == nil || n.Sign() < 0 || n.BitLen() > 128 {
		return Uint{}, ErrRange
	}
	var b [16]byte
	n.FillBytes(b[:])
	return FromBytes(b), nil
}
func FromBytes(b [16]byte) Uint {
	return Uint{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}
func (u Uint) Bytes() (b [16]byte) {
	binary.BigEndian.PutUint64(b[:8], u[0])
	binary.BigEndian.PutUint64(b[8:], u[1])
	return
}
func (u Uint) Big() *big.Int  { b := u.Bytes(); return new(big.Int).SetBytes(b[:]) }
func (u Uint) String() string { return u.Big().String() }
func (u Uint) IsZero() bool   { return u == Uint{} }
func (u Uint) Compare(v Uint) int {
	for i := 0; i < 2; i++ {
		if u[i] < v[i] {
			return -1
		}
		if u[i] > v[i] {
			return 1
		}
	}
	return 0
}
func Parse(s string) (Uint, error) {
	if len(s) == 0 || len(s) > 39 || (len(s) > 1 && s[0] == '0') {
		return Uint{}, ErrRange
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return Uint{}, ErrRange
		}
	}
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return Uint{}, ErrRange
	}
	return FromBig(v)
}
func (u Uint) MarshalJSON() ([]byte, error) { return json.Marshal(u.String()) }
func (u *Uint) UnmarshalJSON(raw []byte) error {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ErrRange
	}
	v, e := Parse(s)
	if e == nil {
		*u = v
	}
	return e
}
