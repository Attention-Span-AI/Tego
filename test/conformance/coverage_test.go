// SPDX-License-Identifier: AGPL-3.0-only

package conformance

import (
	"bytes"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// spec/backend/coverage.yaml says which layer holds which action at each tier, and docs/COVERAGE.md is written from
// it. This file holds the two to the conformance cells: a status of enforced or best_effort needs a cell that is
// refused in that column, or a test named under that column; recorded and none need that no cell is refused there;
// and every cell belongs to one action. A cell refused under fs.deny_write counts, below the plane, only for a row that
// says best_effort by the supervisor alone. The cells are the evidence, so a claim in the table that the suite does not
// show fails here.

var (
	updateCoverage = flag.Bool("update-coverage", false, "rewrite docs/COVERAGE.md from spec/backend/coverage.yaml")
	// coverageTablePath names the table to check; a scratch copy with one status changed shows the check fail.
	coverageTablePath = flag.String("coverage-table", "../../spec/backend/coverage.yaml", "the coverage table to check")
)

const coveragePagePath = "../../docs/COVERAGE.md"

// coverageColumnKeys maps a column of the table to the conformance column that states a cell's answer there: the
// two plane columns share the plane's (tier cgroup's plane modes and tier bpflsm answer as one).
var coverageColumnKeys = map[string]Key{
	"tier1":          {Tier: TierLandlock, Mode: ModeNone},
	"tier2-listener": {Tier: TierCgroup, Mode: ModeFanotify},
	"tier2-plane":    {Tier: TierBPFLSM, Mode: ModeLSM},
	"tier3":          {Tier: TierBPFLSM, Mode: ModeLSM},
}

type coverageNamed struct {
	ID   string `yaml:"id"`
	Text string `yaml:"text"`
}

// coverageEntry is one action's claim in one column. Tests are the column's own: a test shows the column it is named
// under and no other.
type coverageEntry struct {
	Status string   `yaml:"status"`
	Layers []string `yaml:"layers"`
	Note   string   `yaml:"note"`
	Tests  []string `yaml:"tests"`
}

type coverageAction struct {
	ID       string                   `yaml:"id"`
	Title    string                   `yaml:"title"`
	Ops      []string                 `yaml:"ops"`
	Fixtures []string                 `yaml:"fixtures"`
	Cells    []string                 `yaml:"cells"`
	Columns  map[string]coverageEntry `yaml:",inline"`
}

// namesATest reports whether any column of a names a test.
func (a coverageAction) namesATest() bool {
	for _, e := range a.Columns {
		if len(e.Tests) > 0 {
			return true
		}
	}
	return false
}

type coverageTable struct {
	Version  int              `yaml:"version"`
	Statuses []coverageNamed  `yaml:"statuses"`
	Columns  []coverageNamed  `yaml:"columns"`
	Layers   []coverageNamed  `yaml:"layers"`
	Actions  []coverageAction `yaml:"actions"`
}

// coverageFact is one conformance cell as the table reads it: what it performs, where it is refused and under which
// rule ("" where the cell names none).
type coverageFact struct {
	Fixture, Name, Op string
	Refused           map[Key]bool
	Rule              map[Key]string
}

func (f coverageFact) id() string { return f.Fixture + "/" + f.Name }

func parseCoverageTable(data []byte) (coverageTable, error) {
	var t coverageTable
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return coverageTable{}, err
	}
	return t, nil
}

// coverageFacts reads the handwritten cells. A variant fixture (-held, -kernel) repeats its base's cells under another
// contract, so it is left out: one cell is one piece of evidence.
func coverageFacts() ([]coverageFact, error) {
	fixtures, _, err := LoadTables()
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, fx := range fixtures {
		names[fx.Name] = true
	}
	var facts []coverageFact
	for _, fx := range fixtures {
		if isVariantOfAnother(fx.Name, names) {
			continue
		}
		for _, c := range fx.Cells {
			f := coverageFact{Fixture: fx.Name, Name: c.Name, Op: c.Op, Refused: map[Key]bool{}, Rule: map[Key]string{}}
			for k, w := range c.Want {
				f.Refused[k] = w.Verdict == Refused
				f.Rule[k] = w.Rule
			}
			facts = append(facts, f)
		}
	}
	return facts, nil
}

func isVariantOfAnother(name string, names map[string]bool) bool {
	for _, suffix := range []string{"-held", "-kernel"} {
		if base, ok := strings.CutSuffix(name, suffix); ok && names[base] {
			return true
		}
	}
	return false
}

// actionOf names the action a cell belongs to: the one that lists the cell, else its fixture, else its op.
func (t coverageTable) actionOf(f coverageFact) (string, bool) {
	for _, a := range t.Actions {
		if slices.Contains(a.Cells, f.id()) {
			return a.ID, true
		}
	}
	for _, a := range t.Actions {
		if slices.Contains(a.Fixtures, f.Fixture) {
			return a.ID, true
		}
	}
	for _, a := range t.Actions {
		if slices.Contains(a.Ops, f.Op) {
			return a.ID, true
		}
	}
	return "", false
}

func coverageIDs(list []coverageNamed) []string {
	ids := make([]string, len(list))
	for i, n := range list {
		ids[i] = n.ID
	}
	return ids
}

// checkCoverage returns every way the table and the cells disagree, sorted. hasTest says whether a named test exists.
func checkCoverage(t coverageTable, facts []coverageFact, hasTest func(dir, name string) bool) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if t.Version != 1 {
		add("version is %d, the checker reads 1", t.Version)
	}
	columns := coverageIDs(t.Columns)
	wantColumns := []string{"tier1", "tier2-listener", "tier2-plane", "tier3"}
	if !slices.Equal(columns, wantColumns) {
		add("columns are %v, the checker reads %v", columns, wantColumns)
	}
	statuses := coverageIDs(t.Statuses)
	if !slices.Equal(statuses, []string{"enforced", "best_effort", "recorded", "none"}) {
		add("statuses are %v", statuses)
	}
	layers := coverageIDs(t.Layers)

	seenAction, seenOp, seenCell := map[string]bool{}, map[string]string{}, map[string]string{}
	for _, a := range t.Actions {
		if seenAction[a.ID] {
			add("action %s is listed twice", a.ID)
		}
		seenAction[a.ID] = true
		if len(a.Ops) == 0 && len(a.Fixtures) == 0 && len(a.Cells) == 0 && !a.namesATest() {
			add("action %s names no op, fixture, cell or test: nothing shows it", a.ID)
		}
		for _, id := range a.Cells {
			if other, dup := seenCell[id]; dup {
				add("cell %s is listed under %s and %s", id, other, a.ID)
			}
			seenCell[id] = a.ID
			if !slices.ContainsFunc(facts, func(f coverageFact) bool { return f.id() == id }) {
				add("action %s lists cell %s, which the suite does not have", a.ID, id)
			}
		}
		for _, op := range a.Ops {
			if other, dup := seenOp[op]; dup {
				add("op %s is listed under %s and %s", op, other, a.ID)
			}
			seenOp[op] = a.ID
			if !slices.ContainsFunc(facts, func(f coverageFact) bool { return f.Op == op }) {
				add("action %s lists op %s, which no cell performs", a.ID, op)
			}
		}
		for _, fx := range a.Fixtures {
			if !slices.ContainsFunc(facts, func(f coverageFact) bool { return f.Fixture == fx }) {
				add("action %s lists fixture %s, which has no cell", a.ID, fx)
			}
		}
		for col := range a.Columns {
			if !slices.Contains(wantColumns, col) {
				add("action %s has a column %q the table does not define", a.ID, col)
			}
		}
		for _, col := range wantColumns {
			e, ok := a.Columns[col]
			if !ok {
				add("action %s has no %s entry", a.ID, col)
				continue
			}
			problems = append(problems, checkCoverageEntry(a, col, e, statuses, layers, facts, t, hasTest)...)
		}
	}

	for _, f := range facts {
		if _, ok := t.actionOf(f); !ok {
			add("cell %s performs %s, which belongs to no action", f.id(), f.Op)
		}
	}
	sort.Strings(problems)
	return problems
}

func checkCoverageEntry(a coverageAction, col string, e coverageEntry, statuses, layers []string, facts []coverageFact, t coverageTable, hasTest func(dir, name string) bool) []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf("%s at %s: ", a.ID, col)+fmt.Sprintf(format, args...))
	}
	if !slices.Contains(statuses, e.Status) {
		add("status %q is not one of %v", e.Status, statuses)
		return problems
	}
	for _, l := range e.Layers {
		if !slices.Contains(layers, l) {
			add("layer %q is not defined", l)
		}
	}
	decides := e.Status == "enforced" || e.Status == "best_effort"
	if decides && len(e.Layers) == 0 {
		add("%s names no layer that decides it", e.Status)
	}
	if !decides && len(e.Layers) > 0 {
		add("%s lists layers %v; no layer decides it", e.Status, e.Layers)
	}
	for _, ref := range e.Tests {
		dir, name, ok := strings.Cut(ref, ":")
		// The tests of the other columns are of tiers this edition does not have.
		if !ok || col == "tier1" && !hasTest(dir, name) {
			add("names the test %q, which does not exist", ref)
		}
	}
	if !decides && len(e.Tests) > 0 {
		add("%s names tests %v; no layer decides it", e.Status, e.Tests)
	}
	refusing := refusingCells(a, col, facts, t)
	if decides && len(refusing) == 0 && len(e.Tests) == 0 {
		add("%s, and no cell is refused in this column and no test is named for it", e.Status)
	}
	if !decides && len(refusing) > 0 {
		add("%s, but cell %s is refused in this column", e.Status, refusing[0])
	}
	// Below the plane a deny_write target is the supervisor's alone, on a copied name (CAPABILITIES, protected write
	// targets), so such a cell is no evidence for a row that says more.
	if (col == "tier1" || col == "tier2-listener") && (e.Status != "best_effort" || !slices.Equal(e.Layers, []string{"supervisor"})) {
		for _, f := range facts {
			if id, ok := t.actionOf(f); ok && id == a.ID && strings.HasPrefix(f.Rule[coverageColumnKeys[col]], "fs.deny_write[") && f.Refused[coverageColumnKeys[col]] {
				add("%s by %v, but cell %s is refused under fs.deny_write, which is the supervisor's alone and best effort here", e.Status, e.Layers, f.id())
			}
		}
	}
	return problems
}

// refusingCells lists the cells of action a that are refused in column col.
func refusingCells(a coverageAction, col string, facts []coverageFact, t coverageTable) []string {
	key := coverageColumnKeys[col]
	var ids []string
	for _, f := range facts {
		if id, ok := t.actionOf(f); ok && id == a.ID && f.Refused[key] {
			ids = append(ids, f.id())
		}
	}
	return ids
}

var coverageTestFunc = regexp.MustCompile(`(?m)^func (Test\w+)\(`)

// repoTests returns a lookup that reports whether a _test.go file of repository directory dir declares the test. It
// reads each directory once.
func repoTests() func(dir, name string) bool {
	declared := map[string]map[string]bool{}
	return func(dir, name string) bool {
		names, read := declared[dir]
		if !read {
			names = testsDeclaredIn(dir)
			declared[dir] = names
		}
		return names[name]
	}
}

func testsDeclaredIn(dir string) map[string]bool {
	names := map[string]bool{}
	entries, err := os.ReadDir(filepath.Join("..", "..", dir))
	if err != nil {
		return names
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join("..", "..", dir, e.Name()))
		if err != nil {
			continue
		}
		for _, m := range coverageTestFunc.FindAllSubmatch(data, -1) {
			names[string(m[1])] = true
		}
	}
	return names
}

func loadCoverage(t *testing.T) (coverageTable, []coverageFact) {
	t.Helper()
	data, err := os.ReadFile(*coverageTablePath)
	if err != nil {
		t.Fatal(err)
	}
	table, err := parseCoverageTable(data)
	if err != nil {
		t.Fatalf("%s: %v", *coverageTablePath, err)
	}
	facts, err := coverageFacts()
	if err != nil {
		t.Fatal(err)
	}
	return table, facts
}

// TestCoverageTableMatchesTheConformanceCells holds the table's claims to the cells and to the named tests.
func TestCoverageTableMatchesTheConformanceCells(t *testing.T) {
	table, facts := loadCoverage(t)
	for _, p := range checkCoverage(table, facts, repoTests()) {
		t.Error(p)
	}
}

// TestCoverageCheckFails shows each way the check fails, on a table changed in memory: a check that cannot fail
// holds nothing.
func TestCoverageCheckFails(t *testing.T) {
	table, facts := loadCoverage(t)
	hasTest := repoTests()
	if p := checkCoverage(table, facts, hasTest); len(p) != 0 {
		t.Fatalf("the unchanged table has problems: %v", p)
	}
	// mutateColumns returns the table with action id's columns changed by change, on copies.
	mutateColumns := func(id string, change func(cols map[string]coverageEntry)) coverageTable {
		out := table
		out.Actions = slices.Clone(table.Actions)
		for i, a := range out.Actions {
			if a.ID != id {
				continue
			}
			cols := maps.Clone(a.Columns)
			change(cols)
			out.Actions[i].Columns = cols
		}
		return out
	}
	mutate := func(id, col string, change func(*coverageEntry)) coverageTable {
		return mutateColumns(id, func(cols map[string]coverageEntry) {
			e := cols[col]
			change(&e)
			cols[col] = e
		})
	}
	enforcedWithoutProof := mutate("exec-mmap", "tier1", func(e *coverageEntry) {
		e.Status, e.Layers = "enforced", []string{"seccomp"}
	})
	noneWhereARefusalIsShown := mutate("file-read", "tier1", func(e *coverageEntry) {
		e.Status, e.Layers = "none", nil
	})
	recordedWhereARefusalIsShown := mutate("keyring", "tier3", func(e *coverageEntry) {
		e.Status, e.Layers = "recorded", nil
	})
	unknownLayer := mutate("file-read", "tier1", func(e *coverageEntry) { e.Layers = []string{"landlock", "magic"} })
	noLayer := mutate("file-read", "tier1", func(e *coverageEntry) { e.Layers = nil })

	withoutRead := table
	withoutRead.Actions = slices.DeleteFunc(slices.Clone(table.Actions), func(a coverageAction) bool { return a.ID == "file-read" })

	// changeCells returns the table with write-protected's cells changed: with none, each goes back to its op's row.
	changeCells := func(change func([]string) []string) coverageTable {
		out := table
		out.Actions = slices.Clone(table.Actions)
		for i, a := range out.Actions {
			if a.ID == "write-protected" {
				out.Actions[i].Cells = change(slices.Clone(a.Cells))
			}
		}
		return out
	}
	protectedCountedByOp := changeCells(func([]string) []string { return nil })
	unknownCell := changeCells(func(c []string) []string { return append(c, "denywrite/no-such-cell") })
	cellTwice := changeCells(func(c []string) []string { return append(c, c[0]) })
	protectedCalledEnforced := mutate("write-protected", "tier1", func(e *coverageEntry) { e.Status = "enforced" })

	withMissingTest := mutate("keyring", "tier1", func(e *coverageEntry) {
		e.Tests = []string{"internal/runtime/supervisor:TestThereIsNoSuchTest"}
	})
	// file-truncate's tier1 claim rests on its tests alone; named under another column, they show nothing at tier1.
	if len(refusingCells(coverageAction{ID: "file-truncate"}, "tier1", facts, table)) != 0 {
		t.Fatal("a cell now refuses file-truncate at tier1: pick a row whose column rests on its tests alone")
	}
	testOfAnotherColumn := mutateColumns("file-truncate", func(cols map[string]coverageEntry) {
		own, other := cols["tier1"], cols["tier2-listener"]
		if len(own.Tests) == 0 {
			t.Fatal("file-truncate at tier1 names no test")
		}
		other.Tests, own.Tests = own.Tests, nil
		cols["tier1"], cols["tier2-listener"] = own, other
	})
	testWhereNothingDecides := mutate("exec-mmap", "tier1", func(e *coverageEntry) {
		e.Tests = []string{"internal/runtime/enforce/landlock:TestFilterIOUringArm"}
	})

	for _, tc := range []struct {
		name  string
		table coverageTable
		want  string
	}{
		{"enforced with no refused cell and no test", enforcedWithoutProof, "exec-mmap at tier1: enforced, and no cell is refused"},
		{"none where a cell is refused", noneWhereARefusalIsShown, "file-read at tier1: none, but cell"},
		{"recorded where a cell is refused", recordedWhereARefusalIsShown, "keyring at tier3: recorded, but cell"},
		{"a layer the table does not define", unknownLayer, `layer "magic" is not defined`},
		{"enforced with no layer", noLayer, "names no layer that decides it"},
		{"a cell whose op belongs to no action", withoutRead, "performs read, which belongs to no action"},
		{"a named test that does not exist", withMissingTest, "keyring at tier1: names the test"},
		{"a test named for another column", testOfAnotherColumn, "file-truncate at tier1: enforced, and no cell is refused in this column and no test is named for it"},
		{"a test where no layer decides", testWhereNothingDecides, "exec-mmap at tier1: none names tests"},
		{"a deny_write cell counted for Landlock", protectedCountedByOp, "file-node at tier1: enforced by [landlock], but cell denywrite-ancestors/mkdir-in-git-hooks is refused under fs.deny_write"},
		{"a deny_write row called enforced below the plane", protectedCalledEnforced, "write-protected at tier1: enforced by [supervisor], but cell"},
		{"a cell the suite does not have", unknownCell, "lists cell denywrite/no-such-cell, which the suite does not have"},
		{"a cell listed twice", cellTwice, "is listed under write-protected and write-protected"},
	} {
		problems := checkCoverage(tc.table, facts, hasTest)
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.want) }) {
			t.Errorf("%s: no problem says %q; got %v", tc.name, tc.want, problems)
		}
	}
}

// TestCoveragePageIsCurrent holds docs/COVERAGE.md to the table; -update-coverage rewrites it.
func TestCoveragePageIsCurrent(t *testing.T) {
	table, facts := loadCoverage(t)
	want := renderCoveragePage(table, facts)
	if *updateCoverage {
		if err := os.WriteFile(coveragePagePath, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(coveragePagePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("docs/COVERAGE.md is not what spec/backend/coverage.yaml says: run scripts/regen.sh")
	}
}

var coverageStatusWords = map[string]string{"enforced": "enforced", "best_effort": "best effort", "recorded": "recorded only", "none": "not covered"}

func renderCoveragePage(t coverageTable, facts []coverageFact) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	columns := coverageIDs(t.Columns)

	w("# What each layer covers\n\n")
	w("> **This edition runs rules at Basic (tier `landlock`), with no root.** The columns of the two other tiers, and the tests\n")
	w("> named for them, describe releases up to v0.2.0-rc.7 and builds made after it.\n\n")
	w("<!-- Written by `go test ./test/conformance -run TestCoveragePageIsCurrent -update-coverage` (scripts/regen.sh) from\n")
	w("     spec/backend/coverage.yaml. Edit the table, not this page. -->\n\n")
	w("Tego decides an action in one or more layers. The layers overlap only in places: where a row below lists one\n")
	w("layer, no second layer catches what that one lets through. Each row is held to the conformance suite: a status of\n")
	w("enforced or best effort needs a cell of the suite that is refused in that column, or a test named for that column,\n")
	w("and a status of recorded only or not covered needs that no cell is refused there. The check holds refused or not\n")
	w("refused, and that a named test exists; the split between enforced and best effort, and the layers listed, are read\n")
	w("from the tier capabilities, the semantics and the code. A test named for a column is a run at that tier, or a unit\n")
	w("test of a layer the column lists that is the same code at every tier. A status is about what the contract's rules\n")
	w("name: an action they allow is allowed in every column.\n\n")

	w("## Statuses\n\n")
	for _, s := range t.Statuses {
		w("- **%s**: %s\n", coverageStatusWords[s.ID], s.Text)
	}
	w("\n## Layers\n\n")
	for _, l := range t.Layers {
		w("- `%s`: %s\n", l.ID, l.Text)
	}
	w("\n## Tiers\n\n")
	for _, c := range t.Columns {
		w("- `%s`: %s\n", c.ID, c.Text)
	}

	w("\n## The table\n\n| Action |")
	for _, c := range columns {
		w(" `%s` |", c)
	}
	w("\n|---|")
	for range columns {
		w("---|")
	}
	w("\n")
	for _, a := range t.Actions {
		w("| %s |", a.Title)
		for _, c := range columns {
			e := a.Columns[c]
			if len(e.Layers) == 0 {
				w(" %s |", coverageStatusWords[e.Status])
				continue
			}
			w(" %s: %s |", coverageStatusWords[e.Status], strings.Join(e.Layers, ", "))
		}
		w("\n")
	}

	w("\n## Where no layer, or one best-effort layer, decides\n\n")
	listed := false
	for _, a := range t.Actions {
		var cols []string
		for _, c := range columns {
			e := a.Columns[c]
			switch {
			case e.Status == "none" || e.Status == "recorded":
				cols = append(cols, fmt.Sprintf("`%s` %s", c, coverageStatusWords[e.Status]))
			case e.Status == "best_effort" && len(e.Layers) == 1:
				cols = append(cols, fmt.Sprintf("`%s` best effort, one layer (%s)", c, e.Layers[0]))
			}
		}
		if len(cols) > 0 {
			listed = true
			w("- %s: %s.\n", a.Title, strings.Join(cols, "; "))
		}
	}
	if !listed {
		w("None.\n")
	}

	w("\n## Notes and evidence\n\n")
	w("Evidence is the number of conformance cells (`spec/policy/conformance`) that are refused in the column, and the\n")
	w("tests named for the column.\n\n")
	for _, a := range t.Actions {
		w("### %s (`%s`)\n\n", a.Title, a.ID)
		for _, c := range columns {
			e := a.Columns[c]
			w("- `%s`, %s", c, coverageStatusWords[e.Status])
			if n := len(refusingCells(a, c, facts, t)); n > 0 {
				w(", %d cell(s) refused", n)
			}
			if e.Note != "" {
				w(": %s", e.Note)
			}
			if len(e.Tests) > 0 {
				if e.Note == "" {
					w(".")
				}
				w(" Tests:")
				for i, ref := range e.Tests {
					dir, name, _ := strings.Cut(ref, ":")
					if i > 0 {
						w(",")
					}
					w(" `%s` (`%s`)", name, dir)
				}
				w(".")
			}
			w("\n")
		}
		w("\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}
