// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestSortFieldsIsTheStableSort: the index sort of a usual object's fields gives what the stable sort gives, the fields
// of equal keys in their order included, on both sides of the size it is used up to.
func TestSortFieldsIsTheStableSort(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	for n := range 70 {
		for range 20 {
			got := make([]field, n)
			for i := range got {
				got[i] = field{key: "k" + strconv.Itoa(rng.IntN(n)), val: []byte(strconv.Itoa(i))}
			}
			want := slices.Clone(got)
			slices.SortStableFunc(want, func(a, b field) int { return strings.Compare(a.key, b.key) })
			sortFields(got)
			for i := range got {
				if got[i].key != want[i].key || string(got[i].val) != string(want[i].val) {
					t.Fatalf("%d fields: field %d is %s:%s, want %s:%s", n, i, got[i].key, got[i].val, want[i].key, want[i].val)
				}
			}
		}
	}
}

// TestNextFoldedFoldsASCIIAsLeastFold: the short way through an ASCII byte folds every one as leastFold does, and '_'
// and '-' are passed over.
func TestNextFoldedFoldsASCIIAsLeastFold(t *testing.T) {
	for c := range rune(utf8.RuneSelf) {
		r, rest := nextFolded(string(c) + "x")
		want, wantRest := leastFold(c), "x"
		if c == '_' || c == '-' {
			want, wantRest = leastFold('x'), ""
		}
		if r != want || rest != wantRest {
			t.Errorf("nextFolded(%q) = %q, %q; want %q, %q", string(c)+"x", r, rest, want, wantRest)
		}
	}
}
