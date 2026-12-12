package persistent

import "sync/atomic"

const bits = 5
const width = 1 << bits

type owner struct{ frozen atomic.Bool }
type page[T any] struct {
	owner    *owner
	children *[width]*page[T]
	values   *[width]T
}

type Vector[T any] struct {
	root   *page[T]
	owner  *owner
	length int
	depth  uint
}

func (v *Vector[T]) Len() int { return v.length }
func (v *Vector[T]) Clone() Vector[T] {
	if v.owner != nil && !v.owner.frozen.Load() {
		v.owner.frozen.Store(true)
	}
	return *v
}
func (v *Vector[T]) Get(i int) T {
	if i < 0 || i >= v.length {
		panic("persistent vector index out of bounds")
	}
	n := v.root
	for d := v.depth; d > 0; d-- {
		n = n.children[(uint(i)>>(d*bits))&(width-1)]
	}
	return n.values[i&(width-1)]
}
func (v *Vector[T]) writable(n *page[T], leaf bool) *page[T] {
	if n == nil {
		n = &page[T]{owner: v.owner}
		if leaf {
			n.values = new([width]T)
		} else {
			n.children = new([width]*page[T])
		}
		return n
	}
	if n.owner == v.owner {
		return n
	}
	c := *n
	c.owner = v.owner
	if leaf {
		c.values = new([width]T)
		*c.values = *n.values
	} else {
		c.children = new([width]*page[T])
		*c.children = *n.children
	}
	return &c
}
func (v *Vector[T]) put(n *page[T], d uint, i int, value T) *page[T] {
	n = v.writable(n, d == 0)
	if d == 0 {
		n.values[i&(width-1)] = value
	} else {
		slot := (uint(i) >> (d * bits)) & (width - 1)
		n.children[slot] = v.put(n.children[slot], d-1, i, value)
	}
	return n
}
func (v *Vector[T]) Set(i int, value T) {
	if i < 0 || i >= v.length {
		panic("persistent vector index out of bounds")
	}
	if v.owner == nil || v.owner.frozen.Load() {
		v.owner = new(owner)
	}
	v.root = v.put(v.root, v.depth, i, value)
}
func (v *Vector[T]) Append(value T) {
	if v.length == int(^uint(0)>>1) {
		panic("persistent vector capacity exhausted")
	}
	if v.owner == nil || v.owner.frozen.Load() {
		v.owner = new(owner)
	}
	if uint64(v.length) == uint64(1)<<((v.depth+1)*bits) {
		v.root = &page[T]{owner: v.owner, children: &[width]*page[T]{v.root}}
		v.depth++
	}
	v.root = v.put(v.root, v.depth, v.length, value)
	v.length++
}
func (v *Vector[T]) Range(fn func(int, T)) {
	var visit func(*page[T], uint, int)
	visit = func(n *page[T], depth uint, base int) {
		if depth == 0 {
			for i := 0; i < width && base+i < v.length; i++ {
				fn(base+i, n.values[i])
			}
			return
		}
		for i, child := range n.children {
			if child != nil {
				visit(child, depth-1, base+(i<<(depth*bits)))
			}
		}
	}
	if v.root != nil {
		visit(v.root, v.depth, 0)
	}
}
