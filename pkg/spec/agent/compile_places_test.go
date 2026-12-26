// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestDenyWriteWorkGrowsWithTheEntries: what a compile looks at to place, order and report the fs.deny_write entries is
// a few entries for each of them, flat and nested, at any size. By a scan of the lists it was the square of their number.
func TestDenyWriteWorkGrowsWithTheEntries(t *testing.T) {
	t.Parallel()
	const most, constant = 4, 200
	shapes := map[string]func(i int) (write, deny string){
		"flat": func(i int) (string, string) { return "", fmt.Sprintf("work/d%d", i) },
		// Of each four entries one is covered by the entry above it, and one lies beneath a write entry that opens a part
		// of that entry again.
		"nested": func(i int) (string, string) {
			group := fmt.Sprintf("work/g%d", i/4)
			switch i % 4 {
			case 0:
				return "", group
			case 1:
				return "", group + "/kept/deep"
			case 2:
				return group + "/open", group + "/open/a/b"
			default:
				return "", group + "/open/c"
			}
		},
	}
	for name, shape := range shapes {
		for _, n := range []int{500, 1000, 4000} {
			t.Run(fmt.Sprintf("%s/%d", name, n), func(t *testing.T) {
				f := newFixture(t)
				writes, denies := []string{"work"}, make([]string, 0, n)
				for i := range n {
					write, deny := shape(i)
					if write != "" {
						writes = append(writes, write)
					}
					denies = append(denies, deny)
					if err := os.MkdirAll(filepath.Join(f.project, deny), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				c := f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write:\n    - " + strings.Join(writes, "\n    - ") +
					"\n  deny_write:\n    - " + strings.Join(denies, "\n    - ") + "\n")
				// The built-in set's own search, whose work is the tree's, is counted apart: the same contract with no entry.
				count := func(c *Contract) (int, *RuleTable) {
					var w placeWork
					rt, _ := f.compile(c, func(o *compileOptions) { o.placeWork = &w })
					return w.entries, rt
				}
				with, rt := count(c)
				bare := *c
				fs := *c.FS
				fs.DenyWrite = nil
				bare.FS = &fs
				without, _ := count(&bare)
				if got := len(userDenyWriteRules(rt)); got == 0 {
					t.Fatal("no entry has a row")
				}
				t.Logf("%d entries, %d write entries: %d looked at, %d of them for the built-in set", n, len(writes), with, without)
				if with-without > most*n+constant {
					t.Errorf("%d entries looked at for %d, want at most %d each", with-without, n, most)
				}
			})
		}
	}
}

// scan answers the questions of declaredDenyWrites, writeIndex and placeIndex from their definitions, by reading every
// entry: the oracle of the tests below.
type scan struct {
	writes []writePath
	asks   []string
	kept   []placedDenyWrite
}

func (s *scan) enclosing(p string) (best writePath, found bool) {
	for _, w := range s.writes {
		if w.resolved != "" && isAncestorOrSelf(w.resolved, p) && (!found || len(w.resolved) > len(best.resolved)) {
			best, found = w, true
		}
	}
	return best, found
}

func (s *scan) asked(at string) bool {
	return slices.ContainsFunc(s.asks, func(a string) bool { return isAncestorOrSelf(a, at) })
}

func (s *scan) covered(i int) bool {
	return !slices.ContainsFunc(s.kept[i].u.places(), func(at string) bool {
		_, write := s.enclosing(at)
		return (write || s.asked(at)) && !s.coveredAt(i, at)
	})
}

func (s *scan) coveredAt(i int, at string) bool {
	for j := range s.kept {
		if j != i && !s.kept[j].unheld && slices.ContainsFunc(s.kept[j].u.places(), func(p string) bool {
			if p == at {
				return j < i
			}
			return isAncestorOrSelf(p, at) && !slices.ContainsFunc(s.writes, func(w writePath) bool {
				return w.resolved != "" && w.resolved != p && isAncestorOrSelf(p, w.resolved) && isAncestorOrSelf(w.resolved, at)
			})
		}) {
			return true
		}
	}
	return false
}

func (s *scan) settle(add func(i int) bool) {
	for again := true; again; {
		again = false
		for i := range s.kept {
			p := &s.kept[i]
			if p.settled || s.covered(i) {
				continue
			}
			p.settled = true
			p.unheld = !add(i)
			again = again || p.unheld
		}
	}
}

// randomPlace is a path of up to depth names from a small set, so that many meet, nest and lie beside a longer name.
func randomPlace(r *rand.Rand, depth int) string {
	names := []string{"a", "b", "ab"}
	p := ""
	for range r.IntN(depth + 1) {
		p += "/" + names[r.IntN(len(names))]
	}
	if p == "" {
		return "/"
	}
	return p
}

// TestThePlaceIndexesAnswerAsAScan: on random contracts the entries are taken up in the order a scan of every entry
// takes them up, whichever of them nothing holds, also after the plane's map gave some way.
func TestThePlaceIndexesAnswerAsAScan(t *testing.T) {
	taken, again := 0, 0
	for seed := range uint64(6000) {
		r := rand.New(rand.NewPCG(seed, 1))
		var s scan
		for i := range r.IntN(5) {
			s.writes = append(s.writes, writePath{declared: fmt.Sprint("w", i), resolved: randomPlace(r, 4)})
		}
		if r.IntN(4) == 0 {
			s.writes = append(s.writes, writePath{declared: "no place"})
		}
		for range r.IntN(3) {
			s.asks = append(s.asks, randomPlace(r, 3))
		}
		d := &declaredDenyWrites{writes: newWriteIndex(s.writes, nil), asks: newPlaceIndex(s.asks, nil)}
		for i := range 1 + r.IntN(12) {
			u := userDenyWrite{raw: fmt.Sprint("e", i), pos: Pos{Line: i + 1}, resolved: randomPlace(r, 5)}
			u.name = u.resolved
			if r.IntN(3) == 0 {
				u.name = randomPlace(r, 5)
			}
			governed, inWrite := d.governed(u)
			wantIn, wantGoverned := false, 0
			for _, at := range u.places() {
				_, w := s.enclosing(at)
				wantIn = wantIn || w
				if w || s.asked(at) {
					wantGoverned++
				}
			}
			if inWrite != wantIn || len(governed) != wantGoverned {
				t.Fatalf("seed %d: governed(%v) = %+v %v, the scan %d %v; %+v", seed, u.places(), governed, inWrite, wantGoverned, wantIn, s)
			}
			if len(governed) == 0 {
				continue // compileDenyWrite leaves it out
			}
			d.keep(placedDenyWrite{u: u, governed: governed, inside: inWrite})
			s.kept = append(s.kept, placedDenyWrite{u: u})
		}
		unheld := make([]bool, len(s.kept))
		for i := range unheld {
			unheld[i] = r.IntN(2) == 0
		}
		compare := func(when string, held func(i int) bool) {
			t.Helper()
			var got, want []int
			d.settle(func(p *placedDenyWrite) bool {
				i := slices.IndexFunc(d.kept, func(q placedDenyWrite) bool { return q.u.raw == p.u.raw })
				got = append(got, i)
				return held(i)
			})
			s.settle(func(i int) bool { want = append(want, i); return held(i) })
			if !slices.Equal(got, want) {
				t.Fatalf("seed %d %s: taken up %v, the scan %v; writes %+v asks %v entries %+v", seed, when, got, want, s.writes, s.asks, s.kept)
			}
			for i := range s.kept {
				if d.kept[i].settled != s.kept[i].settled || d.kept[i].unheld != s.kept[i].unheld || d.kept[i].due {
					t.Fatalf("seed %d %s: entry %d is %+v, the scan's %+v", seed, when, i, d.kept[i], s.kept[i])
				}
			}
			taken += len(got)
		}
		compare("at first", func(i int) bool { return !unheld[i] })
		for i := range s.kept {
			if p := &s.kept[i]; p.settled && !p.unheld && r.IntN(2) == 0 {
				p.unheld = true
				again++
				d.giveWay(FSRule{Pos: p.u.pos, Raw: p.u.raw}, func(userDenyWrite) {})
			}
		}
		compare("after the map", func(int) bool { return false })

		for range 8 {
			p := randomPlace(r, 6)
			got, ok := d.writes.enclosing(p)
			if want, wantOK := s.enclosing(p); got != want || ok != wantOK {
				t.Fatalf("seed %d: enclosing(%s) = %+v %v, the scan %+v %v; %+v", seed, p, got, ok, want, wantOK, s.writes)
			}
			first := func(match func(w writePath) bool) (writePath, bool) {
				if i := slices.IndexFunc(s.writes, func(w writePath) bool { return w.resolved != "" && match(w) }); i >= 0 {
					return s.writes[i], true
				}
				return writePath{}, false
			}
			got, ok = d.writes.at(p)
			if want, wantOK := first(func(w writePath) bool { return w.resolved == p }); got != want || ok != wantOK {
				t.Fatalf("seed %d: at(%s) = %+v %v, the scan %+v %v; %+v", seed, p, got, ok, want, wantOK, s.writes)
			}
			got, ok = d.writes.beneath(p)
			if want, wantOK := first(func(w writePath) bool { return isAncestorOrSelf(p, w.resolved) }); got != want || ok != wantOK {
				t.Fatalf("seed %d: beneath(%s) = %+v %v, the scan %+v %v; %+v", seed, p, got, ok, want, wantOK, s.writes)
			}
			_, want := first(func(w writePath) bool { return w.resolved != p && isAncestorOrSelf(w.resolved, p) })
			if got := d.writes.placed.strictlyAbove(p); got != want {
				t.Fatalf("seed %d: strictlyAbove(%s) = %v, the scan %v; %+v", seed, p, got, want, s.writes)
			}
		}
	}
	if taken < 10000 || again < 1000 {
		t.Errorf("%d entries taken up and %d given way: too few to compare", taken, again)
	}
}

// TestAnEntryIsAskedAboutAFewTimes: a chain of entries nothing holds, all at one place or each beneath the one before,
// is taken up one by one with a few looks for each, where every one that fails uncovers the next.
func TestAnEntryIsAskedAboutAFewTimes(t *testing.T) {
	t.Parallel()
	const n = 1500
	deep := "/w"
	for name, place := range map[string]func(i int) string{
		"one place":        func(int) string { return "/w/x" },
		"one above many":   func(i int) string { return map[bool]string{true: "/w/x", false: "/w/x/" + fmt.Sprint(i)}[i < n/2] },
		"each beneath one": func(int) string { deep += "/x"; return deep },
	} {
		var w placeWork
		d := &declaredDenyWrites{writes: newWriteIndex([]writePath{{declared: "/w", resolved: "/w"}}, &w), asks: newPlaceIndex(nil, &w)}
		for i := range n {
			at := place(i)
			u := userDenyWrite{raw: at, resolved: at, name: at}
			governed, inWrite := d.governed(u)
			d.keep(placedDenyWrite{u: u, governed: governed, inside: inWrite})
		}
		taken := 0
		d.settle(func(*placedDenyWrite) bool { taken++; return false })
		if taken != n || w.entries > 8*n {
			t.Errorf("%s: %d of %d entries taken up with %d looks, want all with at most 8 each", name, taken, n, w.entries)
		}
	}
}

// TestDeclaredRowsLieBeforeTheBuiltInAtTheirPlace: the rows of the entries are where adding them one by one put them,
// each just before the first built-in target at its place, else at the end.
func TestDeclaredRowsLieBeforeTheBuiltInAtTheirPlace(t *testing.T) {
	for seed := range uint64(500) {
		r := rand.New(rand.NewPCG(seed, 2))
		var rules, own []FSRule
		for i := range r.IntN(8) {
			rules = append(rules, FSRule{Raw: fmt.Sprint("b", i), Resolved: randomPlace(r, 1), BuiltIn: r.IntN(5) > 0})
		}
		for i := range r.IntN(8) {
			own = append(own, FSRule{Raw: fmt.Sprint("o", i), Resolved: randomPlace(r, 1)})
		}
		want := slices.Clone(rules)
		for _, o := range own {
			at := slices.IndexFunc(want, func(q FSRule) bool { return q.BuiltIn && q.Resolved == o.Resolved })
			if at < 0 {
				at = len(want)
			}
			want = slices.Insert(want, at, o)
		}
		if got := besideBuiltIns(rules, own); !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d: rows %+v, want %+v", seed, got, want)
		}
	}
}

// TestManyAlikeWarningsArePrintedInShort: past maxAlike entries with one reason the writer prints three, the count of
// the rest and the one fix, while the list keeps each at its own line; up to maxAlike it prints every one. Errors are
// always printed.
func TestManyAlikeWarningsArePrintedInShort(t *testing.T) {
	t.Parallel()
	compile := func(t *testing.T, n int, more string) []Diagnostic {
		f := newFixture(t)
		var entries []string
		for i := range n {
			entries = append(entries, fmt.Sprintf("work/d%d", i))
			if err := os.MkdirAll(filepath.Join(f.project, entries[i]), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		_, ds, _ := f.compileErr(f.load("version: 0\nname: t\ncommand: [\"python\"]\n" + more + "  write: [work]\n  deny_write:\n    - " +
			strings.Join(entries, "\n    - ") + "\n"))
		return ds
	}
	about := func(ds []Diagnostic) (own []Diagnostic) {
		for _, d := range ds {
			if strings.Contains(d.Message, "fs.deny_write[") {
				own = append(own, d)
			}
		}
		return own
	}
	print := func(t *testing.T, ds []Diagnostic) string {
		var b bytes.Buffer
		if err := WriteDiagnostics(&b, ds); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for _, tc := range []struct {
		name, more        string
		n, printed, fixes int
		count             string
	}{
		{"the most printed one by one", "fs:\n", maxAlike, maxAlike, maxAlike, ""},
		{"one more", "fs:\n", maxAlike + 1, 3, 1, "  and 6 more entries\n  fix: set fs.assurance: kernel"},
		{"thousands", "fs:\n", 1203, 3, 1, "  and 1,200 more entries\n  fix: set fs.assurance: kernel"},
		{"where a plane is needed", "fs:\n  assurance: kernel\n", 20, 3, 1, "  and 17 more entries\n  fix: run where a decision plane loads"},
		{"errors", "tier: landlock\nfs:\n  assurance: kernel\n", 20, 20, 20, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ds := about(compile(t, tc.n, tc.more))
			if len(ds) != tc.n {
				t.Fatalf("%d findings in the list, want one for each of %d entries", len(ds), tc.n)
			}
			lines := map[int]bool{}
			for _, d := range ds {
				lines[d.Line] = true
				if d.Fix == "" {
					t.Errorf("a finding of the list has no fix: %+v", d)
				}
			}
			if len(lines) != tc.n {
				t.Errorf("the findings name %d lines, want %d", len(lines), tc.n)
			}
			out := print(t, ds)
			if got := strings.Count(out, "fs.deny_write[work/"); got != tc.printed {
				t.Errorf("%d findings printed, want %d:\n%s", got, tc.printed, out)
			}
			if got := strings.Count(out, "  fix: "); got != tc.fixes {
				t.Errorf("%d fixes printed, want %d:\n%s", got, tc.fixes, out)
			}
			if got := strings.Count(out, " more entries"); tc.count == "" && got != 0 || !strings.Contains(out, tc.count) {
				t.Errorf("want the count %q:\n%s", tc.count, out)
			}
		})
	}
	t.Run("an entry that is not there yet keeps its note", func(t *testing.T) {
		f := newFixture(t)
		var entries []string
		for i := range 20 {
			entries = append(entries, fmt.Sprintf("work/d%d", i))
			if err := os.MkdirAll(filepath.Join(f.project, entries[i]), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		entries = slices.Insert(entries, 15, "work/later")
		_, ds, _ := f.compileErr(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [work]\n  deny_write:\n    - " +
			strings.Join(entries, "\n    - ") + "\n"))
		out := print(t, about(ds))
		if !strings.Contains(out, "fs.deny_write[work/later] (not there yet") || !strings.Contains(out, "  and 17 more entries\n") {
			t.Errorf("want the note of the sixteenth entry and the other twenty in short:\n%s", out)
		}
	})
	// Two reasons, and a warning of its own between them, are not one run.
	a, b := Diagnostic{Severity: SeverityWarning, Message: "a", Fix: "fa", alike: "a"}, Diagnostic{Severity: SeverityWarning, Message: "b", Fix: "fb", alike: "b"}
	var ds []Diagnostic
	for range maxAlike + 1 {
		ds = append(ds, a, Diagnostic{Severity: SeverityWarning, Message: "alone", Fix: "f"}, b)
	}
	ds = ds[:len(ds)-1] // eight of the second reason
	out := print(t, ds)
	if got := []int{strings.Count(out, ": a ["), strings.Count(out, ": b ["), strings.Count(out, ": alone ["), strings.Count(out, "more entries")}; !slices.Equal(got, []int{3, maxAlike, maxAlike + 1, 1}) {
		t.Errorf("printed %v of the two reasons, the warning of its own and the counts, want 3, 8, 9 and 1:\n%s", got, out)
	}
}

// TestTheSharedNamesAreCounted: an entry that is not there and finds the shared names spent says how many are used and
// how many the contract asks for, each name once.
func TestTheSharedNamesAreCounted(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(filepath.Join(f.project, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	var entries []string
	for i := range maxHeldDeclared + 5 {
		entries = append(entries, fmt.Sprintf("work/f%02d", i))
	}
	entries = append(entries, "work/f36/a", "work/f36/b") // beneath one of them: no name more
	_, ds, _ := f.compileErr(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [work]\n  deny_write: [" + strings.Join(entries, ", ") + "]\n"))
	var over []Diagnostic
	for _, d := range ds {
		if strings.Contains(d.Message, "names together") {
			over = append(over, d)
		}
	}
	if len(over) != 7 {
		t.Errorf("%d entries reported, want the 5 past the share and the 2 beneath one of them:\n%s", len(over), render(ds))
	}
	for _, d := range over {
		if !d.IsError() || !strings.Contains(d.Message, "hold at most 32 names together: 32 are used, and this contract asks for 37)") {
			t.Errorf("want the names used and asked for: %+v", d)
		}
	}
}
