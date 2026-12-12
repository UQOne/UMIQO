package node

import "slices"

type metricHistory[T any] struct {
	rows  []T
	first int
}

func (h *metricHistory[T]) add(limit int, row T) (evicted T, full bool) {
	if len(h.rows) < limit {
		h.rows = append(h.rows, row)
		return evicted, false
	}
	evicted = h.rows[h.first]
	h.rows[h.first] = row
	h.first = (h.first + 1) % limit
	return evicted, true
}

func (h *metricHistory[T]) all(yield func(T) bool) {
	for _, row := range h.rows[h.first:] {
		if !yield(row) {
			return
		}
	}
	for _, row := range h.rows[:h.first] {
		if !yield(row) {
			return
		}
	}
}

func (h *metricHistory[T]) snapshot() []T {
	return slices.Concat(h.rows[h.first:], h.rows[:h.first])
}
