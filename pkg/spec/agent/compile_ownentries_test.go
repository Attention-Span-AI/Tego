// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// ownEntriesHead is a contract that writes work/.
const ownEntriesHead = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"

// ownEntriesProject makes work/real, a folder outside every write entry, and links in work: link to work/real, gone to a
// name in work/real that is not there, and out to one outside that is not there.
func ownEntriesProject(t *testing.T, f *fixture) (work string) {
	t.Helper()
	work = filepath.Join(f.project, "work")
	for _, d := range []string{filepath.Join(work, "real"), filepath.Join(f.project, "ext")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustSymlink(t, "real", filepath.Join(work, "link"))
	mustSymlink(t, "real/later", filepath.Join(work, "gone"))
	mustSymlink(t, filepath.Join(f.project, "ext", "later"), filepath.Join(work, "out"))
	return work
}

// TestAnEntryNotThereIsHeld (ADR 0177, ADR 0071 decision 4): an fs.deny_write entry that is not there when compile runs
// keeps its row, held by the names on its way, so every tier's model refuses making it and putting anything in its
// place, under the entry's own rule, while a name beside it stays the write entry's.
func TestAnEntryNotThereIsHeld(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		entry   string
		names   []HeldName // relative to work
		refused []Action   // paths relative to work
		free    []Action
	}{
		{"work/new.yml", []HeldName{{"new.yml", true}},
			[]Action{{Kind: ActionFSWrite, Path: "new.yml"}, {Kind: ActionFSMkdir, Path: "new.yml"}, {Kind: ActionFSWrite, Path: "new.yml/x"},
				{Kind: ActionFSRename, Path: "real", DestPath: "new.yml"}, {Kind: ActionFSLink, Path: "real/x", DestPath: "new.yml"}},
			[]Action{{Kind: ActionFSWrite, Path: "new.yaml"}, {Kind: ActionFSMkdir, Path: "new"}}},
		// The first name not there holds what lies beneath it: the folder's inode is all a plane can key.
		{"work/ci/a/deploy.yml", []HeldName{{"ci", true}},
			[]Action{{Kind: ActionFSMkdir, Path: "ci"}, {Kind: ActionFSWrite, Path: "ci/a/deploy.yml"}, {Kind: ActionFSWrite, Path: "ci/other"}},
			[]Action{{Kind: ActionFSMkdir, Path: "ci2"}}},
		{"work/link/new.yml", []HeldName{{"link", false}, {"real/new.yml", true}},
			[]Action{{Kind: ActionFSDelete, Path: "link"}, {Kind: ActionFSWrite, Path: "real/new.yml"},
				{Kind: ActionFSRename, Path: "real", DestPath: "real2"}},
			[]Action{{Kind: ActionFSWrite, Path: "real/x"}, {Kind: ActionFSDelete, Path: "gone"}}},
		// The entry's own link keeps its row, at the link's place.
		{"work/gone", []HeldName{{"real/later", true}},
			[]Action{{Kind: ActionFSDelete, Path: "gone"}, {Kind: ActionFSWrite, Path: "real/later"}},
			[]Action{{Kind: ActionFSWrite, Path: "real/x"}}},
		{"work/out", nil, []Action{{Kind: ActionFSDelete, Path: "out"}, {Kind: ActionFSMkdir, Path: "out"}},
			[]Action{{Kind: ActionFSWrite, Path: "real/x"}}},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			f := newFixture(t)
			work := ownEntriesProject(t, f)
			rt, ds := f.compile(f.load(ownEntriesHead + "  deny_write: [\"" + tc.entry + "\"]\n"))
			rows := userDenyWriteRules(rt)
			if len(rows) != 1 || !rows[0].Missing || !rows[0].Unenforced || rows[0].Raw != tc.entry {
				t.Fatalf("rows %+v: want the entry's own, marked missing\n%s", rows, render(ds))
			}
			// A plane keys the link itself only where the row's path and where it leads differ.
			if lands, link := map[string]string{"work/gone": filepath.Join(work, "real", "later"),
				"work/out": filepath.Join(f.project, "ext", "later")}[tc.entry]; link && rows[0].Resolved != lands {
				t.Errorf("the link leads to %s, want %s", rows[0].Resolved, lands)
			}
			var want []HeldName
			for _, n := range tc.names {
				want = append(want, HeldName{Path: filepath.Join(work, n.Path), Missing: n.Missing})
			}
			if !reflect.DeepEqual(rows[0].Names, want) {
				t.Errorf("names %+v, want %+v", rows[0].Names, want)
			}
			if HasErrors(ds) || !slices.ContainsFunc(ds, func(d Diagnostic) bool {
				return d.Code == CodeUnenforced && strings.Contains(d.Message, tc.entry) && d.Line != 0 &&
					strings.Contains(d.Message, "best effort at tier landlock") &&
					(len(want) == 0 || strings.Contains(d.Message, "not there yet"))
			}) {
				t.Errorf("want one best-effort warning at the entry and no error:\n%s", render(ds))
			}
			for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
				for i, a := range slices.Concat(tc.refused, tc.free) {
					a.Path = filepath.Join(work, a.Path)
					if a.DestPath != "" {
						a.DestPath = filepath.Join(work, a.DestPath)
					}
					got := rt.Evaluate(a, tier)
					if refuse := i < len(tc.refused); (got.Verdict == VerdictRefused) != refuse || refuse && got.Rule != "fs.deny_write["+tc.entry+"]" {
						t.Errorf("%s: %s %s %s: %+v, want refused %v under the entry", tier, a.Kind, a.Path, a.DestPath, got, refuse)
					}
				}
			}
		})
	}
}

// TestAnEntryNotThereInAWriteFolderTheRunMakes: a write folder that is not there is the run's own to make, so an entry in
// it is held by its own name in that folder and the folder stays writable.
func TestAnEntryNotThereInAWriteFolderTheRunMakes(t *testing.T) {
	f := newFixture(t)
	made := filepath.Join(f.project, "made")
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"made/\"]\n  deny_write: [\"made/keep\"]\n"))
	rows := userDenyWriteRules(rt)
	if want := []HeldName{{filepath.Join(made, "keep"), true}}; len(rows) != 1 || !reflect.DeepEqual(rows[0].Names, want) {
		t.Fatalf("rows %+v, want one held by %+v\n%s", rows, want, render(ds))
	}
	for path, want := range map[string]Verdict{"keep": VerdictRefused, "x": VerdictAllow} {
		if got := rt.Evaluate(Action{Kind: ActionFSWrite, Path: filepath.Join(made, path)}, backend.TierBPFLSM); got.Verdict != want {
			t.Errorf("write made/%s: %+v, want %s", path, got, want)
		}
	}
}

// TestAnEntryNoNameHoldsIsReported: an entry that is not there and that no name can hold is an error from the top-level
// file, a warning from a profile, and an error from a profile too under fs.assurance: kernel, each saying why; it leaves
// no row. The declared entries have maxHeldDeclared names of their own.
func TestAnEntryNoNameHoldsIsReported(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("n", maxHeldNameLen+1)
	var full []string
	for i := range maxHeldDeclared + 1 {
		full = append(full, fmt.Sprintf("%q", fmt.Sprintf("work/f%02d", i)))
	}
	for _, tc := range []struct {
		name, write, entries, more string
		why                        string
		last                       string // the entry reported
		kept                       int
	}{
		{"a name past the key", `"work/"`, `"work/` + long + `"`, "", "is longer than", "work/" + long, 0},
		{"a write entry beneath", `"work/", "work/new/tmp/"`, `"work/new/a"`, "", "the write entry", "work/new/a", 0},
		{"an ask scope there", `"work/"`, `"work/new/a"`, "  ask: [\"work/new\"]\n", "the fs.ask scope", "work/new/a", 0},
		{"past the share", `"work/"`, strings.Join(full, ", "), "", fmt.Sprintf("at most %d names", maxHeldDeclared),
			fmt.Sprintf("work/f%02d", maxHeldDeclared), maxHeldDeclared},
		{"a chain of links", `"work/"`, `"work/c/new"`, "", fmt.Sprintf("more than %d links", maxHeldLinks), "work/c/new", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			work := ownEntriesProject(t, f)
			linkChain(t, filepath.Join(work, "c"), work, maxHeldLinks+1, filepath.Join(work, "real"))
			reported := func(ds []Diagnostic, code string, isError bool) bool {
				return slices.ContainsFunc(ds, func(d Diagnostic) bool {
					return d.Code == code && d.IsError() == isError && d.Fix != "" && strings.Contains(d.Message, fmt.Sprintf("%q", tc.last)) &&
						strings.Contains(d.Message, "does not exist") && strings.Contains(d.Message, tc.why)
				})
			}
			const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
			// The write entry of one case is planned: a run makes only the entry itself, never the folder above it.
			planned := WithPlannedDirectories([]string{filepath.Join(work, "new", "tmp")})
			_, ds, err := f.compileErr(f.load(head+"fs:\n  write: ["+tc.write+"]\n"+tc.more+"  deny_write: ["+tc.entries+"]\n"), planned)
			if err == nil || !reported(ds, CodePathMissing, true) {
				t.Errorf("top-level: want a path-missing error at %s that says %q (err %v):\n%s", tc.last, tc.why, err, render(ds))
			}
			writeProfile(t, f, "own", "version: 0\nname: own\nfs:\n  deny_write: ["+tc.entries+"]\n")
			rt, ds := f.compile(f.load(head+"extends: own\nfs:\n  write: ["+tc.write+"]\n"+tc.more), planned)
			if !reported(ds, CodeUnenforced, false) {
				t.Errorf("profile: want an unenforced warning at %s that says %q:\n%s", tc.last, tc.why, render(ds))
			}
			if n := len(userDenyWriteRules(rt)); n != tc.kept {
				t.Errorf("profile: %d rows, want %d: an entry nothing holds has none", n, tc.kept)
			}
			_, ds, err = f.compileErr(f.load(head+"extends: own\nfs:\n  assurance: kernel\n  write: ["+tc.write+"]\n"+tc.more), planned)
			if err == nil || !reported(ds, CodeUnenforced, true) {
				t.Errorf("profile under fs.assurance: kernel: want an unenforced error at %s (err %v):\n%s", tc.last, err, render(ds))
			}
		})
	}
}

// TestAnEntryNotThereUnderAssuranceKernel: tier landlock has no plane to refuse the making, so the compile that pins it
// fails as for an entry that is there; held at tier bpflsm the entry has no finding.
func TestAnEntryNotThereUnderAssuranceKernel(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ownEntriesProject(t, f)
	kernel := "version: 0\nname: t\ncommand: [\"python\"]\ntier: %s\nfs:\n  assurance: kernel\n  write: [\"work/\"]\n  deny_write: [\"work/new.yml\"]\n"
	if _, ds, err := f.compileErr(f.load(fmt.Sprintf(kernel, "landlock"))); err == nil || !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.IsError() && d.Code == CodeUnenforced && strings.Contains(d.Message, "fs.deny_write[work/new.yml]")
	}) {
		t.Errorf("tier landlock: want an unenforced error at the entry (err %v):\n%s", err, render(ds))
	}
	rt, ds := f.compile(f.load(fmt.Sprintf(kernel, "bpflsm")))
	if rows := userDenyWriteRules(rt); len(rows) != 1 || len(rows[0].Names) != 1 {
		t.Errorf("tier bpflsm: rows %+v, want the entry held by its name", rows)
	}
	if slices.ContainsFunc(ds, func(d Diagnostic) bool { return strings.Contains(d.Message, "work/new.yml") }) {
		t.Errorf("tier bpflsm holds the entry in the kernel, yet compile warns:\n%s", render(ds))
	}
}

// TestAnEntryNotThereBesideABuiltInOne: an entry at a place the built-in set holds already spends no name of its share,
// and keeps the place when the built-in names give way.
func TestAnEntryNotThereBesideABuiltInOne(t *testing.T) {
	f := newFixture(t)
	gitRepo(t, f, filepath.Join(f.project, "work"))
	entries := []string{`"work/.mcp.json"`}
	for i := range maxHeldDeclared {
		entries = append(entries, fmt.Sprintf("%q", fmt.Sprintf("work/f%02d", i)))
	}
	rt, ds := f.compile(f.load(ownEntriesHead + "  deny_write: [" + strings.Join(entries, ", ") + "]\n"))
	if n := len(userDenyWriteRules(rt)); n != maxHeldDeclared+1 {
		t.Errorf("%d entries held, want all %d: the first shares its name with the built-in set\n%s", n, maxHeldDeclared+1, render(ds))
	}
}

// TestTheContractsOwnEntriesGiveWayLast: past the plane's map the built-in set's names give way before an entry the
// person named, also a name both hold; with the map full of the contract's listeners alone, the entry is reported.
func TestTheContractsOwnEntriesGiveWayLast(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	gitRepo(t, f, filepath.Join(f.project, "work"))
	contract := func(listeners int) string {
		var listen []string
		for i := range listeners {
			listen = append(listen, fmt.Sprintf("\"unix:@s%d\"", i))
		}
		return "version: 0\nname: t\ncommand: [\"python\"]\ntier: cgroup\nnet:\n  listen: [" + strings.Join(listen, ", ") +
			"]\nfs:\n  write: [\"work/\"]\n  deny_write: [\"work/.mcp.json\", \"work/new.yml\"]\n"
	}
	few, _ := f.compile(f.load(contract(1)))
	beside := few.PlaneNamesBeside() - 1
	rt, ds := f.compile(f.load(contract(PlaneNameRows - beside - 2)))
	if rows := userDenyWriteRules(rt); len(rows) != 2 || len(rows[0].Names) != 1 || len(rows[1].Names) != 1 {
		t.Errorf("rows %+v: want both entries held in the last two rows of the map\n%s", rows, render(ds))
	}
	if len(overWarnings(ds)) == 0 {
		t.Errorf("compile says nothing of the built-in places given way:\n%s", render(ds))
	}
	held := map[string]bool{}
	for _, r := range rt.DenyWrite {
		for _, n := range r.Names {
			held[n.Path] = true
		}
	}
	if n := len(held) + rt.PlaneNamesBeside(); n > PlaneNameRows {
		t.Errorf("%d names, past the plane's %d", n, PlaneNameRows)
	}
	_, ds, err := f.compileErr(f.load(contract(PlaneNameRows - beside)))
	if err == nil || !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodePathMissing && strings.Contains(d.Message, "work/new.yml") && strings.Contains(d.Message, "is full")
	}) {
		t.Errorf("a map with no room: want a path-missing error at the entry (err %v):\n%s", err, render(ds))
	}
}

// TestAnEntryNotThereInAnAskScope: an entry only an fs.ask scope covers is kept from every approval by its path, there or
// not.
func TestAnEntryNotThereInAnAskScope(t *testing.T) {
	f := newFixture(t)
	work := ownEntriesProject(t, f)
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"ext/\"]\n  ask: [\"work/\"]\n  deny_write: [\"work/new.yml\"]\n"))
	if r, ok := rt.AskDenyWriteTarget(filepath.Join(work, "new.yml"), false); !ok || r.RuleName() != "fs.deny_write[work/new.yml]" {
		t.Errorf("an approval reaches the entry (%+v %v):\n%s", r, ok, render(ds))
	}
}

// TestAnEntryNotThereInAnAskScopeIsSaid: such an entry has one warning at every tier, from the contract file and from a
// profile, since a name typed wrong leaves the place meant open to an approval. One that is there, and one a run makes
// first, have none.
func TestAnEntryNotThereInAnAskScopeIsSaid(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	for _, more := range []string{"", "tier: landlock\n", "tier: cgroup\n", "tier: bpflsm\n"} {
		for _, fs := range []string{"  write: [\"ext/\"]\n  ask: [\"work/\"]\n", "  ask: [\"work/\"]\n",
			"  assurance: kernel\n  write: [\"ext/\"]\n  ask: [\"work/\"]\n"} {
			f := newFixture(t)
			ownEntriesProject(t, f)
			writeProfile(t, f, "own", "version: 0\nname: own\nfs:\n  deny_write: [\"work/flie\", \"work/real\"]\n")
			for from, body := range map[string]string{
				"contract": head + more + "fs:\n" + fs + "  deny_write: [\"work/flie\", \"work/real\"]\n",
				"profile":  head + "extends: own\n" + more + "fs:\n" + fs,
			} {
				said := func(ds []Diagnostic) (n int) {
					for _, d := range ds {
						if strings.Contains(d.Message, "work/real") {
							t.Errorf("%s %q %q: an entry that is there is warned of: %s", from, more, fs, d.Message)
						}
						if strings.Contains(d.Message, `fs.deny_write "work/flie"`) && strings.Contains(d.Message, "not there yet") &&
							d.Code == CodePathMissing && !d.IsError() && d.Line != 0 && strings.Contains(d.Fix, "spelling") {
							n++
						}
					}
					return n
				}
				_, ds := f.compile(f.load(body))
				if n := said(ds); n != 1 {
					t.Errorf("%s %q %q: %d warnings at the entry, want 1:\n%s", from, more, fs, n, render(ds))
				}
				_, ds = f.compile(f.load(body), WithMadeAtStart(func(_, p string) bool { return filepath.Base(p) == "flie" }))
				if n := said(ds); n != 0 {
					t.Errorf("%s %q %q: an entry the run makes first is warned of:\n%s", from, more, fs, render(ds))
				}
			}
		}
	}
}

// TestAnEntryNothingHoldsCoversNone: an entry left out of the table refuses nothing, so an entry it alone covered is
// held by its own name, or reported, whichever of the two the contract lists first.
func TestAnEntryNothingHoldsCoversNone(t *testing.T) {
	t.Parallel()
	var share []string
	for i := range maxHeldDeclared - 1 {
		share = append(share, fmt.Sprintf("work/f%02d", i))
	}
	const head = "version: 0\nname: t\ncommand: [\"python\"]\nextends: own\n"
	for _, tc := range []struct {
		name, unheld, why, held string
		entries                 []string
	}{
		{"a chain of links", "work/c/new", "links lie on its way", "work/real/new", []string{"work/c/new", "work/real/new"}},
		{"listed after", "work/c/new", "links lie on its way", "work/real/new/x", []string{"work/real/new/x", "work/c/new"}},
		{"past the share", "work/link/new", "names together", "work/real/new", slices.Concat(share, []string{"work/link/new", "work/real/new"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			work := ownEntriesProject(t, f)
			linkChain(t, filepath.Join(work, "c"), work, maxHeldLinks+1, filepath.Join(work, "real"))
			writeProfile(t, f, "own", "version: 0\nname: own\nfs:\n  deny_write: [\""+strings.Join(tc.entries, `", "`)+"\"]\n")
			rt, ds := f.compile(f.load(head + "fs:\n  write: [\"work/\"]\n"))
			if !notHeldFinding(ds, tc.unheld, tc.why) {
				t.Errorf("want a finding that %s is not held (%s):\n%s", tc.unheld, tc.why, render(ds))
			}
			if n := len(userDenyWriteRules(rt)); n != len(tc.entries)-1 {
				t.Errorf("%d rows, want one for each entry but %s:\n%s", n, tc.unheld, render(ds))
			}
			for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
				got := rt.Evaluate(Action{Kind: ActionFSWrite, Path: filepath.Join(work, "real", "new")}, tier)
				if got.Verdict != VerdictRefused || got.Rule != "fs.deny_write["+tc.held+"]" {
					t.Errorf("%s: write work/real/new: %+v, want refused under %s", tier, got, tc.held)
				}
			}
		})
	}
	t.Run("past the plane's map", func(t *testing.T) {
		f := newFixture(t)
		ownEntriesProject(t, f)
		writeProfile(t, f, "own", "version: 0\nname: own\nfs:\n  deny_write: [\"work/link/new\", \"work/real/new\"]\n")
		contract := func(listeners int) string {
			var listen []string
			for i := range listeners {
				listen = append(listen, fmt.Sprintf("\"unix:@s%d\"", i))
			}
			return head + "tier: cgroup\nnet:\n  listen: [" + strings.Join(listen, ", ") + "]\nfs:\n  write: [\"work/\"]\n"
		}
		few, _ := f.compile(f.load(contract(1)))
		// The map has one row left: too few for the first entry's link and name.
		rt, ds := f.compile(f.load(contract(PlaneNameRows - few.PlaneNamesBeside())))
		if rows := userDenyWriteRules(rt); len(rows) != 0 {
			t.Errorf("rows %+v, want none", rows)
		}
		for _, entry := range []string{"work/link/new", "work/real/new"} {
			if !notHeldFinding(ds, entry, "is full") {
				t.Errorf("want a finding that %s is not held:\n%s", entry, render(ds))
			}
			if slices.ContainsFunc(ds, func(d Diagnostic) bool { return strings.Contains(d.Message, "fs.deny_write["+entry+"]") }) {
				t.Errorf("compile also says that a run may not make %s:\n%s", entry, render(ds))
			}
		}
	})
}

// TestTheEntrysWarningNamesTheWriteEntry: as the contract spells it, for an entry that is there and for one that is not,
// whose warnings are made at two points of the compile.
func TestTheEntrysWarningNamesTheWriteEntry(t *testing.T) {
	f := newFixture(t)
	ownEntriesProject(t, f)
	_, ds := f.compile(f.load(ownEntriesHead + "  deny_write: [\"work/real\", \"work/new\"]\n"))
	for _, entry := range []string{"work/real", "work/new"} {
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return strings.HasPrefix(d.Message, "fs.deny_write["+entry+"]") && strings.Contains(d.Message, `beneath the write entry "work/"`)
		}) {
			t.Errorf("no warning of %s names the write entry as declared:\n%s", entry, render(ds))
		}
	}
}

// TestAProfileEntryNotThereThatIsAnErrorNow: the two kinds of a profile's entry not there that are errors although no
// name fails to hold them (ADR 0177's section on the contract's own entries).
func TestAProfileEntryNotThereThatIsAnErrorNow(t *testing.T) {
	for _, tc := range []struct{ name, code, entry, rules, says string }{
		{"under fs.assurance: kernel at tier landlock", CodeUnenforced, "ext/later",
			"tier: landlock\nfs:\n  assurance: kernel\n  write: [\"ext/\"]\n", "tier landlock has none"},
		{"a link to a write folder the run makes", CodeContradiction, "work/l",
			"fs:\n  write: [\"work/\", \"made/\"]\n", `names the place of write entry "made/"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			mustSymlink(t, "../made", filepath.Join(ownEntriesProject(t, f), "l"))
			writeProfile(t, f, "own", "version: 0\nname: own\nfs:\n  deny_write: [\""+tc.entry+"\"]\n")
			_, ds, err := f.compileErr(f.load("version: 0\nname: t\ncommand: [\"python\"]\nextends: own\n" + tc.rules))
			if err == nil || !slices.ContainsFunc(ds, func(d Diagnostic) bool {
				return d.IsError() && d.Code == tc.code && d.Line != 0 && d.Fix != "" && strings.Contains(d.Message, tc.entry) &&
					strings.Contains(d.Message, tc.says)
			}) {
				t.Errorf("want an error at the entry that says %q (err %v):\n%s", tc.says, err, render(ds))
			}
		})
	}
}

// notHeldFinding reports whether ds warns, at its position, that no tier holds entry, for a reason that holds why.
func notHeldFinding(ds []Diagnostic, entry, why string) bool {
	return slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodeUnenforced && d.Line != 0 && strings.Contains(d.Message, fmt.Sprintf("%q", entry)) &&
			strings.Contains(d.Message, "no tier holds it") && strings.Contains(d.Message, why)
	})
}
