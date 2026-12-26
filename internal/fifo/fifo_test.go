// SPDX-License-Identifier: AGPL-3.0-only

package fifo

import (
	"slices"
	"testing"
)

// held is the keys of m among 0..n-1, in ascending order.
func held(m *Map[int, int], n int) []int {
	var out []int
	for k := range n {
		if _, ok := m.Get(k); ok {
			out = append(out, k)
		}
	}
	return out
}

func TestMapDropsTheOldestKeyAtItsBound(t *testing.T) {
	m := New[int, int](3)
	for k := range 5 {
		m.Put(k, k*10)
		if m.Len() > 3 {
			t.Fatalf("after %d puts the map holds %d keys, over its bound 3", k+1, m.Len())
		}
	}
	if got := held(m, 5); !slices.Equal(got, []int{2, 3, 4}) {
		t.Fatalf("held %v, want the three put last", got)
	}
	if v, ok := m.Get(3); !ok || v != 30 {
		t.Fatalf("Get(3) = %d, %v", v, ok)
	}
	// Seven more puts go round the ring twice: still the three put last, in their order.
	for k := 5; k < 12; k++ {
		m.Put(k, k)
	}
	if got := held(m, 12); !slices.Equal(got, []int{9, 10, 11}) {
		t.Fatalf("held %v after going round the ring, want [9 10 11]", got)
	}
}

// A key put again keeps its place: it is dropped when its first put is the oldest, with its newest value until then.
func TestMapPutOfAHeldKeyKeepsItsPlace(t *testing.T) {
	m := New[int, int](3)
	m.Put(1, 1)
	m.Put(2, 2)
	m.Put(1, 100)
	m.Put(3, 3)
	if v, _ := m.Get(1); v != 100 || m.Len() != 3 {
		t.Fatalf("Get(1) = %d with %d keys, want 100 with 3", v, m.Len())
	}
	m.Put(4, 4)
	if got := held(m, 5); !slices.Equal(got, []int{2, 3, 4}) {
		t.Fatalf("held %v, want 1 dropped first although it was put again", got)
	}
}

func TestMapDeleteFreesAPlaceAndKeepsTheOrder(t *testing.T) {
	m := New[int, int](3)
	for k := range 5 { // the ring has turned: 2, 3, 4, oldest first
		m.Put(k, k)
	}
	m.Delete(3)
	m.Delete(7) // not held: nothing happens
	if got := held(m, 5); !slices.Equal(got, []int{2, 4}) {
		t.Fatalf("held %v after Delete(3), want [2 4]", got)
	}
	m.Put(5, 5) // the freed place: nothing dropped
	if got := held(m, 6); !slices.Equal(got, []int{2, 4, 5}) {
		t.Fatalf("held %v, want [2 4 5]", got)
	}
	m.Put(6, 6) // full again: 2 is the oldest
	if got := held(m, 7); !slices.Equal(got, []int{4, 5, 6}) {
		t.Fatalf("held %v, want [4 5 6]", got)
	}
	m.Put(3, 3)
	m.Put(7, 7)
	if got := held(m, 8); !slices.Equal(got, []int{3, 6, 7}) {
		t.Fatalf("held %v, want [3 6 7]", got)
	}
}

func TestNilMapHoldsNothing(t *testing.T) {
	var m *Map[string, int]
	if _, ok := m.Get("a"); ok || m.Len() != 0 {
		t.Fatal("a nil map holds a key")
	}
}
