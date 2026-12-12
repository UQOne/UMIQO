package persistent

import "bytes"

type Index struct{ root *indexNode }
type indexNode struct {
	key         [32]byte
	value       uint64
	left, right *indexNode
	height      int
}

func indexHeight(n *indexNode) int {
	if n == nil {
		return 0
	}
	return n.height
}
func indexCopy(n *indexNode) *indexNode { c := *n; return &c }
func indexRefresh(n *indexNode)         { n.height = 1 + max(indexHeight(n.left), indexHeight(n.right)) }
func indexLeft(n *indexNode) *indexNode {
	r := indexCopy(n.right)
	n.right = r.left
	r.left = n
	indexRefresh(n)
	indexRefresh(r)
	return r
}
func indexRight(n *indexNode) *indexNode {
	l := indexCopy(n.left)
	n.left = l.right
	l.right = n
	indexRefresh(n)
	indexRefresh(l)
	return l
}
func indexInsert(n *indexNode, key [32]byte, value uint64, replace bool) (*indexNode, bool) {
	if n == nil {
		return &indexNode{key: key, value: value, height: 1}, true
	}
	c := bytes.Compare(key[:], n.key[:])
	if c == 0 {
		if replace {
			next := indexCopy(n)
			next.value = value
			return next, true
		}
		return n, false
	}
	next := indexCopy(n)
	var added bool
	if c < 0 {
		next.left, added = indexInsert(n.left, key, value, replace)
	} else {
		next.right, added = indexInsert(n.right, key, value, replace)
	}
	if !added {
		return n, false
	}
	indexRefresh(next)
	balance := indexHeight(next.left) - indexHeight(next.right)
	if balance > 1 {
		if bytes.Compare(key[:], next.left.key[:]) > 0 {
			next.left = indexLeft(indexCopy(next.left))
		}
		return indexRight(next), true
	}
	if balance < -1 {
		if bytes.Compare(key[:], next.right.key[:]) < 0 {
			next.right = indexRight(indexCopy(next.right))
		}
		return indexLeft(next), true
	}
	return next, true
}
func (i *Index) Add(key [32]byte, value uint64) bool {
	var added bool
	i.root, added = indexInsert(i.root, key, value, false)
	return added
}
func (i *Index) Set(key [32]byte, value uint64) { i.root, _ = indexInsert(i.root, key, value, true) }
func (i Index) Get(key [32]byte) (uint64, bool) {
	n := i.root
	for n != nil {
		switch c := bytes.Compare(key[:], n.key[:]); {
		case c == 0:
			return n.value, true
		case c < 0:
			n = n.left
		default:
			n = n.right
		}
	}
	return 0, false
}
