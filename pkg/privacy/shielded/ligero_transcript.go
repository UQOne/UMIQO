package shielded

import (
	"bufio"
	"bytes"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func lgFrontier(slots []int) (parents, siblings []int) {
	var active [2 * lgN]bool
	for _, col := range slots {
		active[lgN+col] = true
	}
	for i := lgN - 1; i > 0; i-- {
		left, right := active[2*i], active[2*i+1]
		if !left && !right {
			continue
		}
		active[i] = true
		parents = append(parents, i)
		if !left {
			siblings = append(siblings, 2*i)
		}
		if !right {
			siblings = append(siblings, 2*i+1)
		}
	}
	return
}

func lgStream(tag string, parts ...[]byte) *bufio.Reader {
	x := sha3.NewSHAKE256()
	x.Write([]byte("UMIQO/Ligero/" + tag + "\x00"))
	for _, part := range parts {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(part)))
		x.Write(b[:])
		x.Write(part)
	}
	return bufio.NewReaderSize(x, 4096)
}

func lgRand(x *bufio.Reader) (f lgF) {
	var b [fr.Bytes]byte
	for {
		raw, _ := x.Peek(fr.Bytes)
		copy(b[:], raw)
		x.Discard(fr.Bytes)
		b[0] &= 63
		if f.SetBytesCanonical(b[:]) == nil {
			return
		}
	}
}

func lgIndices(statement, root lgDigest, response []byte) []int {
	x := lgStream("openings", statement[:], root[:], response)
	seen := [lgN]bool{}
	out := make([]int, 0, lgQueries)
	for len(out) < lgQueries {
		b, _ := x.Peek(2)
		i := int(binary.BigEndian.Uint16(b)) & (lgN - 1)
		x.Discard(2)
		if !seen[i] {
			seen[i] = true
			out = append(out, i)
		}
	}
	return out
}

func (p *lgPlan) statement(public fr.Vector, primary []byte) lgDigest {
	h := sha512.New384()
	h.Write([]byte("UMIQO/Ligero/statement\x00"))
	h.Write(p.digest[:])
	for _, f := range public {
		b := f.Bytes()
		h.Write(b[:])
	}
	h.Write(primary)
	var d lgDigest
	copy(d[:], h.Sum(nil))
	return d
}

func lgLeafBuffered(buf []byte, i int, salt []byte, table [][]lgF, col int) lgDigest {
	binary.BigEndian.PutUint16(buf[1:3], uint16(i))
	copy(buf[3:3+lgSalt], salt)
	for j, row := range table {
		start := 3 + lgSalt + j*fr.Bytes
		fr.BigEndian.PutElement((*[fr.Bytes]byte)(buf[start:]), row[col])
	}
	return sha512.Sum384(buf)
}

func lgNode(left, right lgDigest) lgDigest {
	var b [1 + 2*lgHash]byte
	b[0] = 1
	copy(b[1:], left[:])
	copy(b[1+lgHash:], right[:])
	return sha512.Sum384(b[:])
}

func lgWrite(b *bytes.Buffer, v []lgF) {
	for _, f := range v {
		raw := f.Bytes()
		b.Write(raw[:])
	}
}

func lgRead(b *bytes.Reader, v []lgF) error {
	var raw [fr.Bytes]byte
	for i := range v {
		if n, err := b.Read(raw[:]); n != len(raw) || err != nil || v[i].SetBytesCanonical(raw[:]) != nil {
			return lgError
		}
	}
	return nil
}
