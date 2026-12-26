// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"fmt"
	"strings"
)

// maxDiffWork bounds the search for the smallest line diff, in lines compared and diagonals visited; the common head and
// tail of the two texts do not count. Where it is reached, what was not aligned yet is shown as removed and added, and
// the diff says so (notSmallest).
const maxDiffWork = 4 << 20

// notSmallest is the line a diff opens with when maxDiffWork stopped the search.
const notSmallest = "@@ too many changes to find the smallest difference: some lines shown as removed and added are the same @@"

// Diff is a unified line diff of a and b, labelled with name, with up to two lines of context around each change. It is
// the smallest one unless its third line is notSmallest.
func Diff(name string, a, b []byte) string {
	d := diffLines(splitLines(string(a)), splitLines(string(b)), maxDiffWork)
	ops := d.ops()
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s (new)\n", name, name)
	if d.cut {
		out.WriteString(notSmallest + "\n")
	}
	const ctx = 2
	for i := 0; i < len(ops); {
		if ops[i].k == ' ' {
			i++
			continue
		}
		start := max(i-ctx, 0)
		end := i
		for end < len(ops) {
			if ops[end].k != ' ' {
				end++
				continue
			}
			j := end
			for j < len(ops) && ops[j].k == ' ' && j-end < 2*ctx+1 {
				j++
			}
			if j < len(ops) && ops[j].k != ' ' && j-end <= 2*ctx {
				end = j
				continue
			}
			break
		}
		stop := min(end+ctx, len(ops))
		fmt.Fprintf(&out, "@@ line %d @@\n", ops[start].line)
		for _, o := range ops[start:stop] {
			out.WriteByte(o.k)
			out.WriteString(o.s)
			out.WriteByte('\n')
		}
		i = stop
	}
	return out.String()
}

type lineOp struct {
	k    byte // ' ', '-' or '+'
	s    string
	line int // the line's number in the old file (for '+', the old line it comes before)
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// lineDiff aligns the lines of a with those of b: a line of each side is kept (in both) or not. It is Myers' linear
// space difference ("An O(ND) Difference Algorithm and Its Variations", 1986): the common head and tail go first, the
// middle of a shortest edit path splits what is left in two, and each part is aligned alone.
type lineDiff struct {
	a, b         []string
	keepA, keepB []bool
	// x and y are the lines still to align as numbers, equal where the lines are, and posX and posY their places in a and
	// b. A line the other side does not have is in neither: no alignment keeps it.
	x, y, posX, posY []int
	// fwd and bwd are the furthest points of the paths from the start and from the end, by diagonal.
	fwd, bwd []int
	// work counts lines compared and diagonals visited, up to bound; cut says it stopped the search.
	work, bound int
	cut         bool
}

func diffLines(a, b []string, bound int) *lineDiff {
	d := &lineDiff{a: a, b: b, keepA: make([]bool, len(a)), keepB: make([]bool, len(b)), bound: bound}
	head, tail := 0, 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		d.keepA[head], d.keepB[head] = true, true
		head++
	}
	for tail < len(a)-head && tail < len(b)-head && a[len(a)-1-tail] == b[len(b)-1-tail] {
		tail++
		d.keepA[len(a)-tail], d.keepB[len(b)-tail] = true, true
	}
	d.work = head + tail
	d.bound += d.work // the common head and tail are free: they take one pass
	inA, inB := map[string]bool{}, map[string]int{}
	for _, s := range a[head : len(a)-tail] {
		inA[s] = true
	}
	for i := head; i < len(b)-tail; i++ {
		if !inA[b[i]] {
			continue
		}
		n, ok := inB[b[i]]
		if !ok {
			n = len(inB)
			inB[b[i]] = n
		}
		d.y, d.posY = append(d.y, n), append(d.posY, i)
	}
	for i := head; i < len(a)-tail; i++ {
		if n, ok := inB[a[i]]; ok {
			d.x, d.posX = append(d.x, n), append(d.posX, i)
		}
	}
	size := len(d.x) + len(d.y) + 5
	d.fwd, d.bwd = make([]int, size), make([]int, size)
	d.align(0, len(d.x), 0, len(d.y))
	return d
}

// keep aligns line i of x with line j of y.
func (d *lineDiff) keep(i, j int) { d.keepA[d.posX[i]], d.keepB[d.posY[j]] = true, true }

// align aligns x[x0:x1] with y[y0:y1].
func (d *lineDiff) align(x0, x1, y0, y1 int) {
	for x0 < x1 && y0 < y1 && d.x[x0] == d.y[y0] {
		d.keep(x0, y0)
		x0, y0 = x0+1, y0+1
		d.work++
	}
	for x0 < x1 && y0 < y1 && d.x[x1-1] == d.y[y1-1] {
		x1, y1 = x1-1, y1-1
		d.keep(x1, y1)
		d.work++
	}
	if x0 == x1 || y0 == y1 || d.cut {
		return
	}
	i, j, run, ok := d.middle(x0, x1, y0, y1)
	if !ok {
		d.cut = true
		return
	}
	for k := range run {
		d.keep(i+k, j+k)
	}
	d.align(x0, i, y0, j)
	d.align(i+run, x1, j+run, y1)
}

// middle is a point (i, j) in the middle of a shortest edit path through the box, and how many equal lines the path
// takes from there. The box differs at both ends, so the path has two edits or more and each side of the middle has
// fewer. ok is false when the bound is reached first.
func (d *lineDiff) middle(x0, x1, y0, y1 int) (i, j, run int, ok bool) {
	n, m := x1-x0, y1-y0
	delta, mid := n-m, (n+m+1)/2+1
	odd := delta%2 != 0
	for edits := 0; d.work <= d.bound; edits++ {
		// A diagonal not reached yet reads as its start.
		for _, k := range []int{mid - edits - 1, mid + edits + 1} {
			d.fwd[k], d.bwd[k] = 0, 0
		}
		// The diagonals outside the box are left out.
		lo, hi := -edits+2*max(0, edits-m), edits-2*max(0, edits-n)
		for k := lo; k <= hi; k += 2 {
			u := furthest(d.fwd, mid, k, edits)
			from := u
			for u < n && u-k < m && d.x[x0+u] == d.y[y0+u-k] {
				u++
			}
			d.work += u - from + 1
			d.fwd[mid+k] = u
			if other := delta - k; odd && other > -edits && other < edits && u+d.bwd[mid+other] >= n {
				return x0 + from, y0 + from - k, u - from, true
			}
		}
		for k := lo; k <= hi; k += 2 {
			u := furthest(d.bwd, mid, k, edits)
			from := u
			for u < n && u-k < m && d.x[x1-1-u] == d.y[y1-1-u+k] {
				u++
			}
			d.work += u - from + 1
			d.bwd[mid+k] = u
			if other := delta - k; !odd && other >= -edits && other <= edits && u+d.fwd[mid+other] >= n {
				return x1 - u, y1 - u + k, u - from, true
			}
		}
	}
	return 0, 0, 0, false
}

// furthest is where a path of edits edits starts on diagonal k: one edit past the further of its two neighbours.
func furthest(v []int, mid, k, edits int) int {
	if k == -edits || k != edits && v[mid+k-1] < v[mid+k+1] {
		return v[mid+k+1]
	}
	return v[mid+k-1] + 1
}

// ops is the edit script of the alignment. Removals come before additions, so a changed line reads old above new
// ("-  allow: [bash, cat, ls]" then "+  allow: [bash, cat]"), as every unified diff reads.
func (d *lineDiff) ops() []lineOp {
	ops := make([]lineOp, 0, max(len(d.a), len(d.b)))
	for i, j := 0, 0; i < len(d.a) || j < len(d.b); {
		switch {
		case i < len(d.a) && !d.keepA[i]:
			ops = append(ops, lineOp{'-', d.a[i], i + 1})
			i++
		case j < len(d.b) && !d.keepB[j]:
			ops = append(ops, lineOp{'+', d.b[j], i + 1})
			j++
		default:
			ops = append(ops, lineOp{' ', d.a[i], i + 1})
			i, j = i+1, j+1
		}
	}
	return ops
}
