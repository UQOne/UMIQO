package persistent

import (
	"bytes"
	"errors"
	"slices"
	"sort"
)

const setWidth = 32

type Set struct {
	root   *setNode
	length int
}
type setNode struct {
	keys     [][32]byte
	children []*setNode
}

func (s *Set) Len() int { return s.length }
func leafSlot(n *setNode, key [32]byte) int {
	return sort.Search(len(n.keys), func(i int) bool { return bytes.Compare(n.keys[i][:], key[:]) >= 0 })
}
func childSlot(n *setNode, key [32]byte) int {
	return sort.Search(len(n.keys), func(i int) bool { return bytes.Compare(n.keys[i][:], key[:]) > 0 })
}
func (s *Set) Contains(key [32]byte) bool {
	n := s.root
	for n != nil {
		if len(n.children) == 0 {
			i := leafSlot(n, key)
			return i < len(n.keys) && n.keys[i] == key
		}
		n = n.children[childSlot(n, key)]
	}
	return false
}
func insertSet(n *setNode, key [32]byte) (left, right *setNode, pivot [32]byte, added bool) {
	if n == nil {
		return &setNode{keys: [][32]byte{key}}, nil, pivot, true
	}
	if len(n.children) == 0 {
		i := leafSlot(n, key)
		if i < len(n.keys) && n.keys[i] == key {
			return n, nil, pivot, false
		}
		keys := make([][32]byte, len(n.keys)+1)
		copy(keys, n.keys[:i])
		keys[i] = key
		copy(keys[i+1:], n.keys[i:])
		if len(keys) <= setWidth {
			return &setNode{keys: keys}, nil, pivot, true
		}
		mid := len(keys) / 2
		return &setNode{keys: keys[:mid:mid]}, &setNode{keys: keys[mid:]}, keys[mid], true
	}
	i := childSlot(n, key)
	child, split, separator, ok := insertSet(n.children[i], key)
	if !ok {
		return n, nil, pivot, false
	}
	kids := append([]*setNode(nil), n.children...)
	kids[i] = child
	keys := n.keys
	if split != nil {
		kids = append(kids, nil)
		copy(kids[i+2:], kids[i+1:])
		kids[i+1] = split
		keys = make([][32]byte, len(n.keys)+1)
		copy(keys, n.keys[:i])
		keys[i] = separator
		copy(keys[i+1:], n.keys[i:])
	}
	if len(kids) <= setWidth {
		return &setNode{keys: keys, children: kids}, nil, pivot, true
	}
	mid := len(kids) / 2
	pivot = keys[mid-1]
	return &setNode{keys: keys[: mid-1 : mid-1], children: kids[:mid:mid]}, &setNode{keys: keys[mid:], children: kids[mid:]}, pivot, true
}
func (s *Set) Add(key [32]byte) bool {
	left, right, pivot, added := insertSet(s.root, key)
	if !added {
		return false
	}
	if right != nil {
		s.root = &setNode{keys: [][32]byte{pivot}, children: []*setNode{left, right}}
	} else {
		s.root = left
	}
	s.length++
	return true
}
func (s *Set) Range(fn func([32]byte)) {
	var walk func(*setNode)
	walk = func(n *setNode) {
		if n == nil {
			return
		}
		if len(n.children) == 0 {
			for _, k := range n.keys {
				fn(k)
			}
			return
		}
		for _, c := range n.children {
			walk(c)
		}
	}
	walk(s.root)
}
func firstKey(n *setNode) [32]byte {
	for len(n.children) > 0 {
		n = n.children[0]
	}
	return n.keys[0]
}

func BuildSet(input [][32]byte) (Set, error) {
	if len(input) == 0 {
		return Set{}, nil
	}
	keys := slices.Clone(input)
	slices.SortFunc(keys, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	for i := 1; i < len(keys); i++ {
		if keys[i] == keys[i-1] {
			return Set{}, errors.New("duplicate set key")
		}
	}
	nodes := make([]*setNode, 0, (len(keys)+setWidth-1)/setWidth)
	for i := 0; i < len(keys); i += setWidth {
		end := min(i+setWidth, len(keys))
		nodes = append(nodes, &setNode{keys: slices.Clone(keys[i:end])})
	}
	for len(nodes) > 1 {
		next := make([]*setNode, 0, (len(nodes)+setWidth-1)/setWidth)
		for i := 0; i < len(nodes); i += setWidth {
			end := min(i+setWidth, len(nodes))
			kids := slices.Clone(nodes[i:end])
			separators := make([][32]byte, len(kids)-1)
			for j := 1; j < len(kids); j++ {
				separators[j-1] = firstKey(kids[j])
			}
			next = append(next, &setNode{keys: separators, children: kids})
		}
		nodes = next
	}
	return Set{root: nodes[0], length: len(keys)}, nil
}
