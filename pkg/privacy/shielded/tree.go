package shielded

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/UQOne/UMIQO/pkg/state/persistent"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
)

type Tree struct {
	levels [TreeDepth + 1]persistent.Vector[Field]
	seen   persistent.Set
	recent *[129]treeAnchor
	shared *atomic.Bool
}

type treeAnchor struct {
	count uint64
	root  Field
}

var emptyTree = func() (out [TreeDepth + 1]Field) {
	for i := 0; i < TreeDepth; i++ {
		out[i+1] = branch(i, out[i], out[i])
	}
	return
}()

var treeBranchPrefixes = func() (prefixes [TreeDepth]Field) {
	for level := range prefixes {
		prefixes[level] = hash(domainTree, scalar(uint64(level)))
	}
	return
}()

func branch(level int, left, right Field) Field {
	h := mimc.NewFieldHasher()
	if err := h.SetState(treeBranchPrefixes[level][:]); err != nil {
		panic("noncanonical internally generated tree hash prefix")
	}
	var children [2]fr.Element
	children[0].SetBytes(left[:])
	children[1].SetBytes(right[:])
	result := h.SumElements(children[:])
	return Field(result.Bytes())
}

func (t *Tree) Count() uint64                   { return uint64(t.levels[0].Len()) }
func (t *Tree) Leaf(index int) Field            { return t.levels[0].Get(index) }
func (t *Tree) RangeLeaves(fn func(int, Field)) { t.levels[0].Range(fn) }
func (t *Tree) Contains(f Field) bool           { return t.seen.Contains(f) }
func (t *Tree) Root() Field {
	if t.levels[TreeDepth].Len() == 0 {
		return emptyTree[TreeDepth]
	}
	return t.levels[TreeDepth].Get(0)
}

func (t *Tree) Append(f Field) error {
	if !f.valid() || f == (Field{}) {
		return errors.New("invalid note commitment")
	}
	if t.Count() >= uint64(1)<<TreeDepth {
		return errors.New("note tree full")
	}
	if t.Contains(f) {
		return errors.New("duplicate note commitment")
	}
	t.ensureWritable()
	if t.recent == nil {
		t.recent = new([129]treeAnchor)
		t.recent[0] = treeAnchor{root: emptyTree[TreeDepth]}
	}
	t.seen.Add(f)
	index := t.levels[0].Len()
	t.levels[0].Append(f)
	t.updatePath(index)
	count := t.Count()
	if count%2 == 0 {
		t.recent[(count/2)%129] = treeAnchor{count: count, root: t.Root()}
	}
	return nil
}

func (t *Tree) updatePath(index int) {
	for level := 0; level < TreeDepth; level++ {
		leftIndex := index &^ 1
		left := t.levels[level].Get(leftIndex)
		right := emptyTree[level]
		if leftIndex+1 < t.levels[level].Len() {
			right = t.levels[level].Get(leftIndex + 1)
		}
		parent := branch(level, left, right)
		index /= 2
		if index == t.levels[level+1].Len() {
			t.levels[level+1].Append(parent)
		} else {
			t.levels[level+1].Set(index, parent)
		}
	}
}

func (t *Tree) Path(index uint32) ([TreeDepth]Field, error) {
	var out [TreeDepth]Field
	if uint64(index) >= t.Count() {
		return out, errors.New("note not in tree")
	}
	pos := uint64(index)
	for level := 0; level < TreeDepth; level++ {
		out[level] = emptyTree[level]
		if sibling := pos ^ 1; sibling < uint64(t.levels[level].Len()) {
			out[level] = t.levels[level].Get(int(sibling))
		}
		pos /= 2
	}
	return out, nil
}

func (t *Tree) AcceptAnchor(anchor Field, window uint64) bool {
	if window == 0 {
		return t.Root() == anchor
	}
	count := t.Count()
	if window > 128 || count%2 != 0 {
		return false
	}
	if count == 0 {
		return anchor == t.Root()
	}
	steps := count / 2
	if steps > window {
		steps = window
	}
	for back := uint64(0); back <= steps; back++ {
		want := count - 2*back
		a := t.recent[(want/2)%129]
		if a.count == want && a.root == anchor {
			return true
		}
	}
	return false
}

func (t *Tree) Clone() Tree {
	out := *t
	for i := range t.levels {
		out.levels[i] = t.levels[i].Clone()
	}
	if t.shared != nil && !t.shared.Load() {
		t.shared.Store(true)
	}
	return out
}

func (t *Tree) ensureWritable() {
	if t.shared == nil {
		t.shared = new(atomic.Bool)
		return
	}
	if !t.shared.Load() {
		return
	}
	if t.recent != nil {
		copy := new([129]treeAnchor)
		*copy = *t.recent
		t.recent = copy
	}
	t.shared = new(atomic.Bool)
}

func (t *Tree) PrefixRoot(count uint64) (Field, error) {
	if count > t.Count() {
		return Field{}, errors.New("prefix exceeds tree")
	}
	if count == t.Count() {
		return t.Root(), nil
	}
	if count == 0 {
		return emptyTree[TreeDepth], nil
	}
	node, pos := Field{}, count
	for level := 0; level < TreeDepth; level++ {
		if pos&1 != 0 {
			node = branch(level, t.levels[level].Get(int(pos-1)), node)
		} else {
			node = branch(level, node, emptyTree[level])
		}
		pos >>= 1
	}
	return node, nil
}

func (t *Tree) PrefixRoots(counts []uint64) ([]Field, error) {
	positions := make(map[uint64]int, len(counts))
	unique := make([]uint64, 0, len(counts))
	for _, count := range counts {
		if count > t.Count() {
			return nil, errors.New("prefix exceeds tree")
		}
		if _, ok := positions[count]; !ok {
			positions[count] = len(unique)
			unique = append(unique, count)
		}
	}
	roots := make([]Field, len(unique))
	parallelTree(len(unique), 8, func(i int) { roots[i], _ = t.PrefixRoot(unique[i]) })
	out := make([]Field, len(counts))
	for i, count := range counts {
		out[i] = roots[positions[count]]
	}
	return out, nil
}

func BuildTree(leaves []Field) (Tree, error) {
	return BuildTreeFrom(len(leaves), func(i int) (Field, error) { return leaves[i], nil })
}

func BuildTreeFrom(count int, read func(int) (Field, error)) (Tree, error) {
	if count == 0 {
		return Tree{}, nil
	}
	t := Tree{shared: new(atomic.Bool)}
	if count < 0 || uint64(count) > uint64(1)<<TreeDepth {
		return Tree{}, errors.New("note tree full")
	}
	keys := make([][32]byte, count)
	for i := 0; i < count; i++ {
		f, err := read(i)
		if err != nil {
			return Tree{}, err
		}
		if !f.valid() || f == (Field{}) {
			return Tree{}, errors.New("invalid or duplicate note commitment")
		}
		keys[i] = f
		t.levels[0].Append(f)
	}
	var err error
	t.seen, err = persistent.BuildSet(keys)
	if err != nil {
		return Tree{}, err
	}
	keys = nil
	for level := 0; level < TreeDepth; level++ {
		previous := &t.levels[level]
		parents := make([]Field, (previous.Len()+1)/2)
		parallelTree(len(parents), 128, func(i int) {
			right := emptyTree[level]
			if i*2+1 < previous.Len() {
				right = previous.Get(i*2 + 1)
			}
			parents[i] = branch(level, previous.Get(i*2), right)
		})
		for _, parent := range parents {
			t.levels[level+1].Append(parent)
		}
	}
	if t.Count() == 0 {
		return t, nil
	}
	t.recent = new([129]treeAnchor)
	last := t.Count() / 2
	first := uint64(0)
	if last > 128 {
		first = last - 128
	}
	parallelTree(int(last-first+1), 8, func(i int) {
		step := first + uint64(i)
		root, _ := t.PrefixRoot(step * 2)
		t.recent[step%129] = treeAnchor{count: step * 2, root: root}
	})
	return t, nil
}

func parallelTree(count, minPerWorker int, fn func(int)) {
	workers := min(runtime.GOMAXPROCS(0), 8, count/minPerWorker)
	if workers <= 1 {
		for i := 0; i < count; i++ {
			fn(i)
		}
		return
	}
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		start, end := count*worker/workers, count*(worker+1)/workers
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := start; i < end; i++ {
				fn(i)
			}
		}()
	}
	wg.Wait()
}

func (t *Tree) AppendPair(pair [2]Field) error {
	if t.Count() > (uint64(1)<<TreeDepth)-2 || pair[0] == pair[1] {
		return errors.New("invalid output pair")
	}
	for _, f := range pair {
		if !f.valid() || f == (Field{}) || t.Contains(f) {
			return errors.New("invalid or duplicate output")
		}
	}
	if t.Count()%2 != 0 {
		for _, f := range pair {
			_ = t.Append(f)
		}
		return nil
	}
	t.ensureWritable()
	if t.recent == nil {
		t.recent = new([129]treeAnchor)
		t.recent[0] = treeAnchor{root: emptyTree[TreeDepth]}
	}
	index := t.levels[0].Len()
	for _, f := range pair {
		t.seen.Add(f)
		t.levels[0].Append(f)
	}
	t.updatePath(index)
	count := t.Count()
	t.recent[(count/2)%129] = treeAnchor{count: count, root: t.Root()}
	return nil
}
