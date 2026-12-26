// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"iter"
	"slices"
)

// The indexes of a compile's places. A list a contract can make thousands of entries long is read once into a map, and
// a question of one path walks that path's own folders, so its cost is the path's length and not the list's.

// placeWork counts the entries a compile's place indexes look at to answer, for the test that holds the count to the
// number of entries asked about (compileOptions.placeWork). nil counts nothing.
type placeWork struct{ entries int }

func (w *placeWork) look() {
	if w != nil {
		w.entries++
	}
}

// atOrAbove yields p and each folder above it, nearest first and "/" last: every path but "" that isAncestorOrSelf
// places at or above p.
func atOrAbove(p string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if !yield(p) {
			return
		}
		for i := len(p) - 1; i > 0; i-- {
			if p[i] == '/' && !yield(p[:i]) {
				return
			}
		}
		if p != "/" {
			yield("/")
		}
	}
}

// placeIndex answers where the places of a list lie about a path. An empty place, one compile could not look at, is at,
// above and beneath nothing.
type placeIndex struct {
	places []string
	first  map[string]int // the lowest position at each place
	holds  map[string]int // the lowest position at or beneath each path, made at the first question (beneath)
	work   *placeWork
}

func newPlaceIndex(places []string, work *placeWork) *placeIndex {
	x := &placeIndex{places: places, first: make(map[string]int, len(places)), work: work}
	for i, p := range places {
		if _, dup := x.first[p]; p != "" && !dup {
			x.first[p] = i
		}
	}
	return x
}

// at is the lowest position of a place at p.
func (x *placeIndex) at(p string) (int, bool) {
	i, ok := x.first[p]
	if ok {
		x.work.look()
	}
	return i, ok
}

// above is the nearest place at or above p, the lowest position of it.
func (x *placeIndex) above(p string) (int, bool) {
	for dir := range atOrAbove(p) {
		if i, ok := x.at(dir); ok {
			return i, true
		}
	}
	return 0, false
}

// strictlyAbove reports whether a place lies above p, not at it.
func (x *placeIndex) strictlyAbove(p string) bool {
	for dir := range atOrAbove(p) {
		if _, ok := x.at(dir); ok && dir != p {
			return true
		}
	}
	return false
}

// beneath is the lowest position of a place at or beneath p.
func (x *placeIndex) beneath(p string) (int, bool) {
	if x.holds == nil {
		x.holds = make(map[string]int, len(x.places))
		for i, q := range x.places {
			if q == "" {
				continue
			}
			for dir := range atOrAbove(q) {
				if _, dup := x.holds[dir]; dup {
					break // and so has every folder above it
				}
				x.holds[dir] = i
			}
		}
	}
	i, ok := x.holds[p]
	if ok {
		x.work.look()
	}
	return i, ok
}

// writeIndex is the contract's write entries, in its order, by where they resolve.
type writeIndex struct {
	list   []writePath
	placed *placeIndex
}

func newWriteIndex(writes []writePath, work *placeWork) *writeIndex {
	resolved := make([]string, len(writes))
	for i, w := range writes {
		resolved[i] = w.resolved
	}
	return &writeIndex{list: writes, placed: newPlaceIndex(resolved, work)}
}

// at is the write entry placed at res, if any.
func (x *writeIndex) at(res string) (writePath, bool) { return x.entry(x.placed.at(res)) }

// enclosing is the nearest write entry at or above res. An entry with no place (its look was refused, which refuses the
// compile) encloses nothing: its empty path would read as above every folder.
func (x *writeIndex) enclosing(res string) (writePath, bool) { return x.entry(x.placed.above(res)) }

// beneath is the first write entry at or beneath p.
func (x *writeIndex) beneath(p string) (writePath, bool) { return x.entry(x.placed.beneath(p)) }

func (x *writeIndex) entry(i int, ok bool) (writePath, bool) {
	if !ok {
		return writePath{}, false
	}
	return x.list[i], true
}

// writeRows finds the write entry of a table's rules by its absolute path. It reads each rule once, however many ask,
// and reads on where the rules have grown since; the rules before stay where they were.
type writeRows struct {
	byPath map[string]int
	read   int
	work   *placeWork
}

// find is the position in rules of the first write entry at p.
func (w *writeRows) find(rules []FSRule, p string) (int, bool) {
	if w.byPath == nil {
		w.byPath = map[string]int{}
	}
	for ; w.read < len(rules); w.read++ {
		if r := &rules[w.read]; r.Kind == FSWrite {
			if _, dup := w.byPath[r.Path]; !dup {
				w.byPath[r.Path] = w.read
			}
		}
	}
	i, ok := w.byPath[p]
	if ok {
		w.work.look()
	}
	return i, ok
}

// deniedPlace is one place of the contract's fs.deny_write entries.
type deniedPlace struct {
	// entries are the entries placed here, by their position in the contract. One that nothing holds leaves the list
	// when a question meets it at the front.
	entries []int
	// leaning are the covered entries an entry here covers.
	leaning []int
}

// other is the first entry here, but i, that something holds.
func (c *deniedPlace) other(d *declaredDenyWrites, i int) (int, bool) {
	for len(c.entries) > 0 {
		d.writes.placed.work.look()
		if !d.kept[c.entries[0]].unheld {
			break
		}
		c.entries = c.entries[1:]
	}
	if len(c.entries) == 0 {
		return 0, false
	}
	if c.entries[0] != i {
		return c.entries[0], true
	}
	for len(c.entries) > 1 {
		d.writes.placed.work.look()
		if !d.kept[c.entries[1]].unheld {
			return c.entries[1], true
		}
		c.entries[1] = i
		c.entries = c.entries[1:]
	}
	return 0, false
}

// besideBuiltIns is rules, the built-in deny_write targets, with the fs.deny_write rules own added in their order: each
// just before the first built-in target placed where it is, else at the end. A built-in target is never left out for an
// entry: it is never reopened and it holds its own link spelling, which the entry need not carry, so leaving it out let a
// nested write entry, or a replaced link, past R20. Every index answers with the lowest position that reaches a path, so
// where the entry reaches, the refusal names it as declared, and where a write entry reopens it, the built-in target
// still refuses.
func besideBuiltIns(rules, own []FSRule) []FSRule {
	if len(own) == 0 {
		return rules
	}
	first := map[string]int{}
	for j, r := range rules {
		if _, dup := first[r.Resolved]; r.BuiltIn && !dup {
			first[r.Resolved] = j
		}
	}
	before := map[int][]FSRule{}
	var after []FSRule
	for _, r := range own {
		if j, ok := first[r.Resolved]; ok {
			before[j] = append(before[j], r)
		} else {
			after = append(after, r)
		}
	}
	out := make([]FSRule, 0, len(rules)+len(own))
	for j, r := range rules {
		out = append(append(out, before[j]...), r)
	}
	return slices.Concat(out, after)
}
