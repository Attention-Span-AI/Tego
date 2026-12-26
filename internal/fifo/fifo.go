// SPDX-License-Identifier: AGPL-3.0-only

package fifo

import "slices"

// Map holds at most max keys. Putting a key it does not hold into a full Map first drops the oldest key; putting a
// key it holds changes the value and keeps the key's place. A nil *Map holds nothing.
type Map[K comparable, V any] struct {
	max  int
	vals map[K]V
	keys []K // in the order they were put, a ring once full: keys[next] is the oldest
	next int
}

// New is an empty Map that holds at most max keys (max >= 1).
func New[K comparable, V any](max int) *Map[K, V] {
	return &Map[K, V]{max: max, vals: make(map[K]V)}
}

// Get is the value of k, and whether the Map holds k.
func (m *Map[K, V]) Get(k K) (V, bool) {
	if m == nil {
		var zero V
		return zero, false
	}
	v, ok := m.vals[k]
	return v, ok
}

// Put sets k to v.
func (m *Map[K, V]) Put(k K, v V) {
	if _, ok := m.vals[k]; !ok {
		if len(m.keys) < m.max {
			m.keys = append(m.keys, k)
		} else {
			delete(m.vals, m.keys[m.next])
			m.keys[m.next] = k
			if m.next++; m.next == m.max {
				m.next = 0
			}
		}
	}
	m.vals[k] = v
}

// Delete drops k, which frees its place: the keys put after it keep their order.
func (m *Map[K, V]) Delete(k K) {
	if _, ok := m.vals[k]; !ok {
		return
	}
	delete(m.vals, k)
	m.keys = slices.DeleteFunc(slices.Concat(m.keys[m.next:], m.keys[:m.next]), func(x K) bool { return x == k })
	m.next = 0
}

// Len is the number of keys the Map holds.
func (m *Map[K, V]) Len() int {
	if m == nil {
		return 0
	}
	return len(m.vals)
}
