package staking

import (
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"math/bits"
)

type Amount struct{ words [3]uint64 }

func NanoAmount(n uint64) Amount   { return Amount{words: [3]uint64{0, 0, n}} }
func (a Amount) FloorNano() uint64 { return a.words[2] }
func (a Amount) IsZero() bool      { return a == Amount{} }

func (a Amount) Compare(b Amount) int {
	for i := 2; i >= 0; i-- {
		if a.words[i] < b.words[i] {
			return -1
		}
		if a.words[i] > b.words[i] {
			return 1
		}
	}
	return 0
}

func (a Amount) add(b Amount) (Amount, bool) {
	var out Amount
	var carry uint64
	for i := range a.words {
		out.words[i], carry = bits.Add64(a.words[i], b.words[i], carry)
	}
	return out, carry == 0
}

func (a Amount) sub(b Amount) (Amount, bool) {
	var out Amount
	var borrow uint64
	for i := range a.words {
		out.words[i], borrow = bits.Sub64(a.words[i], b.words[i], borrow)
	}
	return out, borrow == 0
}

func (a Amount) mulFloor(b Amount) (Amount, bool) {
	var product [6]uint64
	for i, aw := range a.words {
		for j, bw := range b.words {
			hi, lo := bits.Mul64(aw, bw)
			k := i + j
			var carry uint64
			product[k], carry = bits.Add64(product[k], lo, 0)
			product[k+1], carry = bits.Add64(product[k+1], hi, carry)
			for p := k + 2; carry != 0 && p < len(product); p++ {
				product[p], carry = bits.Add64(product[p], 0, carry)
			}
		}
	}
	return Amount{words: [3]uint64{product[2], product[3], product[4]}}, product[5] == 0
}

func (a Amount) bytes() [24]byte {
	var raw [24]byte
	for i, w := range a.words {
		binary.BigEndian.PutUint64(raw[16-i*8:], w)
	}
	return raw
}

func amountFromBytes(raw []byte) Amount {
	return Amount{words: [3]uint64{binary.BigEndian.Uint64(raw[16:24]), binary.BigEndian.Uint64(raw[8:16]), binary.BigEndian.Uint64(raw[:8])}}
}

func (a Amount) String() string { raw := a.bytes(); return hex.EncodeToString(raw[:]) }
func (a Amount) big() *big.Int  { raw := a.bytes(); return new(big.Int).SetBytes(raw[:]) }
func amountFromBig(n *big.Int) Amount {
	var raw [24]byte
	n.FillBytes(raw[:])
	return amountFromBytes(raw[:])
}
