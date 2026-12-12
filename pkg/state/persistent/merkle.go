package persistent

import (
	"crypto/sha3"
	"encoding/binary"
	mathbits "math/bits"
)

type Merkle struct{ root *merkleNode }

type merkleNode struct {
	key, digest [32]byte
	left, right *merkleNode
	bit         uint16
}

func (m Merkle) Root() [32]byte {
	if m.root == nil {
		return sha3.Sum256([]byte{2})
	}
	return m.root.digest
}

func firstDiff(a, b [32]byte) uint16 {
	for i := 0; i < 32; i += 8 {
		v := binary.BigEndian.Uint64(a[i:]) ^ binary.BigEndian.Uint64(b[i:])
		if v != 0 {
			return uint16(i*8 + mathbits.LeadingZeros64(v))
		}
	}
	return 256
}
func rightOf(k [32]byte, bit uint16) bool { return k[bit/8]&(0x80>>(bit%8)) != 0 }

func joinMerkle(bit uint16, l, r *merkleNode) *merkleNode {
	if l == nil {
		return r
	}
	if r == nil {
		return l
	}
	var b [67]byte
	b[0] = 1
	binary.BigEndian.PutUint16(b[1:], bit)
	copy(b[3:], l.digest[:])
	copy(b[35:], r.digest[:])
	return &merkleNode{key: l.key, digest: sha3.Sum256(b[:]), left: l, right: r, bit: bit}
}

func updateMerkle(n *merkleNode, k [32]byte, leaf *merkleNode) *merkleNode {
	if n == nil {
		return leaf
	}
	diff := firstDiff(n.key, k)
	if diff < n.bit {
		if leaf == nil {
			return n
		}
		if rightOf(k, diff) {
			return joinMerkle(diff, n, leaf)
		}
		return joinMerkle(diff, leaf, n)
	}
	if n.bit == 256 {
		return leaf
	}
	if rightOf(k, n.bit) {
		return joinMerkle(n.bit, n.left, updateMerkle(n.right, k, leaf))
	}
	return joinMerkle(n.bit, updateMerkle(n.left, k, leaf), n.right)
}

func (m *Merkle) Put(k [32]byte, value []byte) {
	h := sha3.New256()
	h.Write([]byte{0})
	h.Write(k[:])
	h.Write(value)
	leaf := &merkleNode{key: k, bit: 256}
	h.Sum(leaf.digest[:0])
	m.root = updateMerkle(m.root, k, leaf)
}

func (m *Merkle) Delete(k [32]byte) { m.root = updateMerkle(m.root, k, nil) }
