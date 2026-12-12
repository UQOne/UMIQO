package shielded

import "errors"

func (t *Tree) WalkIndex(start, count uint64, fn func(level uint8, index uint64, value Field) error) error {
	if start > count || count > t.Count() {
		return errors.New("tree index range exceeds notes")
	}
	if start == count {
		return nil
	}
	partial, pos := Field{}, count
	for level := 0; level <= TreeDepth; level++ {
		span := uint64(1) << level
		nodes := (count + span - 1) / span
		for index := start / span; index < nodes; index++ {
			value := t.levels[level].Get(int(index))
			if count != t.Count() && index == nodes-1 && count%span != 0 {
				value = partial
			}
			if err := fn(uint8(level), index, value); err != nil {
				return err
			}
		}
		if count != t.Count() && level < TreeDepth {
			if pos&1 != 0 {
				partial = branch(level, t.levels[level].Get(int(pos-1)), partial)
			} else {
				partial = branch(level, partial, emptyTree[level])
			}
			pos >>= 1
		}
	}
	return nil
}
