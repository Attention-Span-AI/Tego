// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestDiffIsRightAndSmallest: over random small files the diff's lines give back both files in order, and it keeps as
// many lines as the longest common subsequence, found by the full table.
func TestDiffIsRightAndSmallest(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	file := func() []string {
		s := make([]string, r.IntN(14))
		for i := range s {
			s[i] = string(rune('a' + r.IntN(1+r.IntN(5))))
		}
		return s
	}
	for range 60000 {
		a, b := file(), file()
		d := diffLines(a, b, maxDiffWork)
		var gotA, gotB []string
		kept := 0
		for _, o := range d.ops() {
			if o.k != '+' {
				gotA = append(gotA, o.s)
			}
			if o.k != '-' {
				gotB = append(gotB, o.s)
			}
			if o.k == ' ' {
				kept++
			}
		}
		if d.cut || !slices.Equal(gotA, a) || !slices.Equal(gotB, b) {
			t.Fatalf("%q -> %q: the diff reads %q -> %q (cut %v)", a, b, gotA, gotB, d.cut)
		}
		if want := longestCommon(a, b); kept != want {
			t.Fatalf("%q -> %q: %d lines kept, %d can be", a, b, kept, want)
		}
	}
}

// longestCommon is the length of the longest common subsequence of a and b.
func longestCommon(a, b []string) int {
	row := make([]int, len(b)+1)
	for i := range a {
		diagonal := 0
		for j := range b {
			above := row[j+1]
			if a[i] == b[j] {
				row[j+1] = diagonal + 1
			} else {
				row[j+1] = max(above, row[j])
			}
			diagonal = above
		}
	}
	return row[len(b)]
}

// changedLines are the lines a diff shows as removed and added.
func changedLines(diff string) (removed, added int) {
	for _, l := range strings.Split(diff, "\n")[2:] {
		switch {
		case strings.HasPrefix(l, "-"):
			removed++
		case strings.HasPrefix(l, "+"):
			added++
		}
	}
	return removed, added
}

// TestDiffOfALargeFile: a change of a few lines reads as those lines at any size, and the counted work grows with the
// file and not with its square.
func TestDiffOfALargeFile(t *testing.T) {
	for _, n := range []int{1000, 10000, 100000} {
		var a []string
		for i := range n {
			a = append(a, "    - h"+strconv.Itoa(i))
		}
		one := slices.Insert(slices.Clone(a), n/2, "    - \"0.0.0.0/0:443\"")
		// Changes at both ends leave no common head and tail to cut: an added line, a removed one, a changed one and two swapped ones.
		far := slices.Insert(slices.Clone(a), 0, "first")
		far = slices.Delete(far, n/3, n/3+1)
		far[n/2] = "changed"
		far[n-2], far[n-1] = far[n-1], far[n-2]
		for _, tc := range []struct {
			name           string
			b              []string
			removed, added int
			perLine        int // the most work a line of the file may take
		}{{"one added line", one, 0, 1, 1}, {"changes at both ends", far, 3, 3, 12}} {
			d := diffLines(a, tc.b, maxDiffWork)
			if d.cut || d.work > tc.perLine*n+100 {
				t.Errorf("%s at %d lines: work %d, at most %d wanted (cut %v)", tc.name, n, d.work, tc.perLine*n+100, d.cut)
			}
			text := Diff("agent.yaml", []byte(strings.Join(a, "\n")), []byte(strings.Join(tc.b, "\n")))
			if removed, added := changedLines(text); removed != tc.removed || added != tc.added || strings.Contains(text, notSmallest) {
				t.Errorf("%s at %d lines: %d removed and %d added, want %d and %d", tc.name, n, removed, added, tc.removed, tc.added)
			}
		}
	}
}

// TestDiffPastTheBound: two large files with little in the same place stop the search at its bound; the diff still
// gives back both files and says that it is not the smallest. A file replaced by one with no line in common is not
// searched at all.
func TestDiffPastTheBound(t *testing.T) {
	const n = 100000
	r := rand.New(rand.NewPCG(3, 4))
	lines := func(words int) []string {
		s := make([]string, n)
		for i := range s {
			s[i] = "w" + strconv.Itoa(r.IntN(words))
		}
		return s
	}
	a, b := lines(1000), lines(1000)
	d := diffLines(a, b, maxDiffWork)
	if !d.cut || d.work > maxDiffWork+4*n {
		t.Errorf("work %d (cut %v), want the search stopped near %d", d.work, d.cut, maxDiffWork)
	}
	var gotA, gotB []string
	for _, o := range d.ops() {
		if o.k != '+' {
			gotA = append(gotA, o.s)
		}
		if o.k != '-' {
			gotB = append(gotB, o.s)
		}
	}
	if !slices.Equal(gotA, a) || !slices.Equal(gotB, b) {
		t.Error("the diff does not give back both files")
	}
	text := Diff("agent.yaml", []byte(strings.Join(a, "\n")), []byte(strings.Join(b, "\n")))
	if !strings.HasPrefix(text, "--- agent.yaml\n+++ agent.yaml (new)\n"+notSmallest+"\n") {
		t.Errorf("the diff does not say that it is not the smallest: %.200q", text)
	}
	other := make([]string, n)
	for i := range other {
		other[i] = "x" + strconv.Itoa(i)
	}
	if d := diffLines(a, other, maxDiffWork); d.cut || d.work != 0 {
		t.Errorf("nothing in common: work %d (cut %v)", d.work, d.cut)
	}
}

// TestDiffRemovedBeforeAdded: a changed line reads old above new (F13), golden.
func TestDiffRemovedBeforeAdded(t *testing.T) {
	a := "exec:\n  allow: [bash, cat, ls]\ntier: landlock\n"
	b := "exec:\n  allow: [bash, cat]\ntier: landlock\n"
	want := "--- agent.yaml\n+++ agent.yaml (new)\n@@ line 1 @@\n exec:\n-  allow: [bash, cat, ls]\n+  allow: [bash, cat]\n tier: landlock\n"
	if got := Diff("agent.yaml", []byte(a), []byte(b)); got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
	// Two changed lines in a row: both removals, then both additions.
	a2 := "x\na\nb\ny\n"
	b2 := "x\nA\nB\ny\n"
	want2 := "--- f\n+++ f (new)\n@@ line 1 @@\n x\n-a\n-b\n+A\n+B\n y\n"
	if got := Diff("f", []byte(a2), []byte(b2)); got != want2 {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want2)
	}
}
