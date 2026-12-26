// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// linkChain makes at the name at a chain of n links, the others in dir named after at's last name, each leading to the
// next, the last to target.
func linkChain(t *testing.T, at, dir string, n int, target string) {
	t.Helper()
	prev := at
	for i := range n - 1 {
		next := filepath.Join(dir, fmt.Sprintf("%s.l%d", filepath.Base(at), i))
		if err := os.Symlink(next, prev); err != nil {
			t.Fatal(err)
		}
		prev = next
	}
	if err := os.Symlink(target, prev); err != nil {
		t.Fatal(err)
	}
}

// overWarnings is the diagnostics that say a place is not held by every name on its way.
func overWarnings(ds []Diagnostic) []Diagnostic {
	var out []Diagnostic
	for _, d := range ds {
		if strings.Contains(d.Message, "are not held by every name") {
			out = append(out, d)
		}
	}
	return out
}

// TestPlantedChainsSpendNoRepositorysNames: an earlier run planted each of the nine harness and editor names as a chain of
// links in each of three write entries that are no repository, listed before the repository entry: 108 names past the
// cap of maxHeldLinks a place, more than the fixed targets' share. The repository's places not made come first and are
// held all the same; the planted entries spend what is left of the share and no more (the walks' and the home
// directory's shares are their own), each place keeps its row (its link lies beneath a write entry) with at most
// maxHeldLinks of the links on its way, and compile says so at each planted entry (the cap) and at the one past the share.
func TestPlantedChainsSpendNoRepositorysNames(t *testing.T) {
	f := newFixture(t)
	outside := filepath.Join(f.root, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	harness := []string{".claude", ".mcp.json", ".cursor", ".codex", ".gemini", ".pi", ".agents", "AGENTS.override.md", ".vscode"}
	var entries, planted []string
	for i := range 3 {
		s := filepath.Join(f.project, fmt.Sprintf("scratch%d", i))
		if err := os.MkdirAll(s, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range harness {
			linkChain(t, filepath.Join(s, n), s, maxHeldLinks+2, outside)
		}
		entries, planted = append(entries, fmt.Sprintf("%q", s)), append(planted, s)
	}
	repo := filepath.Join(f.project, "repo")
	gitRepo(t, f, repo)
	entries = append(entries, fmt.Sprintf("%q", repo))
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [" + strings.Join(entries, ", ") + "]\n"))
	for _, n := range append(slices.Clone(harness), ".git/config.worktree") {
		p := filepath.Join(repo, n)
		if r, ok := heldRow(rt, p); !ok || !slices.Equal(r.Names, []HeldName{{Path: p, Missing: true}}) {
			t.Errorf("the repository's %s is not held by its name: %+v %v", n, r, ok)
		}
	}
	fixed := 0
	for _, r := range rt.DenyWrite {
		if slices.ContainsFunc(append(slices.Clone(planted), repo), func(e string) bool { return Covers(e, r.Path) }) {
			fixed += len(r.Names)
			if len(r.Names) > maxHeldLinks {
				t.Errorf("%s holds %d names, past the cap of %d links", r.Path, len(r.Names), maxHeldLinks)
			}
		}
	}
	if fixed != maxHeldFixed {
		t.Errorf("the fixed targets hold %d names, want their share, %d", fixed, maxHeldFixed)
	}
	for _, s := range planted {
		for _, n := range harness {
			if _, ok := heldRow(rt, filepath.Join(s, n)); !ok {
				t.Errorf("no row for the planted %s", filepath.Join(s, n))
			}
		}
	}
	if got := len(overWarnings(ds)); got != 3 {
		t.Errorf("%d warnings for the places past the cap or the share, want one per planted entry:\n%s", got, render(ds))
	}
}

// heldBeneath is how many names the rows beneath dir hold.
func heldBeneath(rt *RuleTable, dir string) int {
	n := 0
	for _, r := range rt.DenyWrite {
		if Covers(dir, r.Path) {
			n += len(r.Names)
		}
	}
	return n
}

// gitNamesOfAClone is how many names git reads in a clone and are not there: its git directory's config.worktree and
// commondir and the root's HEAD.
const gitNamesOfAClone = 3

// TestTheFixedShareHoldsFiveRepositoriesWithNothingMade: a repository none of whose harness and editor places is made is
// held by twelve names (the nine of denyWriteAtRepo and git's three), so the fixed share holds five such repositories
// whole where each is a write entry of its own (TestTheHarnessShareHoldsThreeRepositoriesWithNothingMade has those
// beneath one entry). The sixth is held by the four names left, and compile says so at that entry alone.
func TestTheFixedShareHoldsFiveRepositoriesWithNothingMade(t *testing.T) {
	f := newFixture(t)
	var entries, repos []string
	for i := range 6 {
		d := filepath.Join(f.project, "w", fmt.Sprint(i))
		gitRepo(t, f, d)
		entries, repos = append(entries, fmt.Sprintf("%q", d)), append(repos, d)
	}
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [" + strings.Join(entries, ", ") + "]\n"))
	each := len(denyWriteAtRepo) + gitNamesOfAClone
	if each != 12 {
		t.Fatalf("a repository with nothing made is held by %d names, want 12: the pages state the count", each)
	}
	whole := maxHeldFixed / each
	for _, d := range repos[:whole] {
		if got := heldBeneath(rt, d); got != each {
			t.Errorf("%s is held by %d names, want %d", d, got, each)
		}
	}
	last := repos[whole]
	if got := heldBeneath(rt, last); got != maxHeldFixed-whole*each {
		t.Errorf("%s, past the share, is held by %d names, want the %d left", last, got, maxHeldFixed-whole*each)
	}
	over := overWarnings(ds)
	if len(over) != 1 || !strings.Contains(over[0].Message, last) {
		t.Errorf("want one warning, at the entry past the share (%s):\n%s", last, render(ds))
	}
}

// TestTheHarnessShareHoldsThreeRepositoriesWithNothingMade: repositories found beneath one write entry (a folder of
// clones) take the names of their nine harness and editor places from a share of their own (maxHeldHarness), so three
// with nothing made are held whole. A fourth is held by the five names left of that share and by git's three, which
// the walks' share still has: compile warns at the entry, and refuses under fs.assurance: kernel; with three it does
// neither. The changelog and ADR 0181 state the count.
func TestTheHarnessShareHoldsThreeRepositoriesWithNothingMade(t *testing.T) {
	t.Parallel()
	const each, whole, left = 9 + gitNamesOfAClone, 3, 5 + gitNamesOfAClone
	f := newFixture(t)
	src := filepath.Join(f.project, "src")
	contract := fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [%q]\n", src)
	var repos []string
	for i := range whole {
		repos = append(repos, filepath.Join(src, fmt.Sprint(i)))
		gitRepo(t, f, repos[i])
	}
	rt, ds := f.compile(f.load(contract + "tier: landlock\n"))
	for _, d := range repos {
		if got := heldBeneath(rt, d); got != each {
			t.Errorf("%s, one of %d beneath the entry, is held by %d names, want %d", d, whole, got, each)
		}
	}
	if over := overWarnings(ds); len(over) != 0 {
		t.Errorf("%d repositories beneath one entry fit the shares, and compile warns:\n%s", whole, render(over))
	}
	fourth := filepath.Join(src, fmt.Sprint(whole))
	gitRepo(t, f, fourth)
	rt, ds = f.compile(f.load(contract + "tier: landlock\n"))
	if got := heldBeneath(rt, fourth); got != left {
		t.Errorf("%s, past the share, is held by %d names, want the %d left", fourth, got, left)
	}
	over := overWarnings(ds)
	if len(over) != 1 || over[0].Severity != SeverityWarning || !strings.Contains(over[0].Message, src) {
		t.Errorf("want one warning, at the entry (%s):\n%s", src, render(ds))
	}
	_, ds, _ = f.compileErr(f.load(contract + "  assurance: kernel\ntier: landlock\n"))
	if over := overWarnings(ds); len(over) != 1 || over[0].Severity != SeverityError {
		t.Errorf("under fs.assurance: kernel the fourth repository refuses no compile:\n%s", render(ds))
	}
}

// TestChargeTakesTheMissingNameFirst: with one name left in a share, a target's name not there is held before the links
// on its way, since without it the run could make the place, and with it alone the place cannot be made.
func TestChargeTakesTheMissingNameFirst(t *testing.T) {
	d := &targetSet{writes: newWriteIndex([]writePath{{declared: "/w", resolved: "/w"}}, nil), held: map[string]bool{}}
	d.spent[heldWalk] = maxHeldWalk - 1
	own, _, short, _ := d.charge([]HeldName{{Path: "/w/a"}, {Path: "/w/c"}, {Path: "/w/m", Missing: true}}, "/w/t", share{pass: heldWalk})
	if !slices.Equal(own, []HeldName{{Path: "/w/m", Missing: true}}) || !short {
		t.Errorf("charge with one name left = %+v short %v, want the name not there alone", own, short)
	}
	d.spent[heldFixed] = maxHeldFixed
	if own, _, _, _ := d.charge([]HeldName{{Path: "/w/z"}}, "/w/t2", share{pass: heldWalk}); len(own) != 0 {
		t.Errorf("the walk's share spent, a further name was held: %+v", own)
	}
}

// TestALongNameIsHeldAboveIt: a name longer than a protected row keys (maxHeldNameLen) is held as the nearest folder above
// it that fits, whose own folder a write entry covers, with everything beneath it; with none, the place is not held by
// name, and compile says so. The shapes are a nested repository's core.hooksPath naming a folder not made with a long
// last name, below its hooks/ (held as hooks/), and at the root of the write entry itself (no folder above it to hold).
func TestALongNameIsHeldAboveIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	long := strings.Repeat("h", maxHeldNameLen+1)
	w := filepath.Join(f.project, "w")
	nested := filepath.Join(w, "nested")
	gitRepo(t, f, nested)
	f.file(filepath.Join(nested, ".git", "config"), "[core]\n\thooksPath = hooks/"+long+"\n", 0o644)
	if err := os.MkdirAll(filepath.Join(nested, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	top := filepath.Join(f.project, "top")
	gitRepo(t, f, top)
	f.file(filepath.Join(top, ".git", "config"), "[core]\n\thooksPath = "+long+"\n", 0o644)
	rt, ds := f.compile(f.load(fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q, %q]\n", w, top)))
	for _, r := range rt.DenyWrite {
		for _, n := range r.Names {
			if len(filepath.Base(n.Path)) > maxHeldNameLen {
				t.Errorf("%s holds a name the plane cannot key: %s", r.Path, n.Path)
			}
		}
	}
	hooks := filepath.Join(nested, "hooks")
	r, ok := heldRow(rt, filepath.Join(hooks, long))
	if !ok || !slices.Equal(r.Names, []HeldName{{Path: hooks, Missing: true}}) {
		t.Fatalf("the long hooks folder: %+v %v, want held at %s", r, ok, hooks)
	}
	if _, ok := rt.DenyWriteTarget(filepath.Join(hooks, "pre-commit"), false); !ok {
		t.Error("making a hook beside the long folder is not refused")
	}
	if _, ok := heldRow(rt, filepath.Join(top, long)); ok {
		t.Errorf("a long name at the write entry's root has a row no name holds")
	}
	if !slices.ContainsFunc(overWarnings(ds), func(d Diagnostic) bool { return strings.Contains(d.Message, top) }) {
		t.Errorf("no word for the long name at the write entry's root:\n%s", render(ds))
	}
}

// TestAFileWhereTheWayNeedsAFolder: a plain file at ~/.config/systemd, with ~/.config granted, ends the walk to the
// systemd user folder; the file is held with what would lie beneath it, so the run cannot remove it and make the
// folder.
func TestAFileWhereTheWayNeedsAFolder(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(filepath.Join(f.home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.file(filepath.Join(f.home, ".config", "systemd"), "not a folder\n", 0o644)
	rt, ds := f.compile(f.load(fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q]\n",
		filepath.Join(f.home, ".config"))))
	file := filepath.Join(f.home, ".config", "systemd")
	r, ok := heldRow(rt, filepath.Join(file, "user"))
	if !ok || !slices.Equal(r.Names, []HeldName{{Path: file, Missing: true}}) {
		t.Fatalf("the systemd user folder behind a file: %+v %v\n%s", r, ok, render(ds))
	}
	if _, ok := rt.DenyWriteTarget(file, false); !ok {
		t.Error("replacing the file is not refused")
	}
}

// TestTheWorkingFolderHoldsItsHarnessPlaces: the write entry that is the working folder holds its harness and editor
// places not made yet by name, as a repository's root does, repository or not (a session started there reads them);
// another entry that is no repository holds none, and the start-again-writable warning an entry over the home
// directory's places has names them in one item (an output folder gets no warning of its own). Under fs.assurance:
// kernel at tier landlock, a place held while not there refuses every run, as at a repository's root.
func TestTheWorkingFolderHoldsItsHarnessPlaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	work, other, local := filepath.Join(f.root, "work"), filepath.Join(f.root, "other"), filepath.Join(f.home, ".config")
	for _, d := range []string{work, other, local} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	contract := fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q, %q, %q]\n", work, other, local)
	rt, ds := f.compile(f.load(contract), WithCwd(work))
	for _, n := range []string{".claude", ".mcp.json", ".cursor", ".codex", ".gemini", ".pi", ".agents", "AGENTS.override.md", ".vscode"} {
		p := filepath.Join(work, n)
		if r, ok := heldRow(rt, p); !ok || !slices.Equal(r.Names, []HeldName{{Path: p, Missing: true}}) {
			t.Errorf("the working folder's %s is not held by its name: %+v %v", n, r, ok)
		}
		if _, ok := heldRow(rt, filepath.Join(other, n)); ok {
			t.Errorf("%s not made at the root of a folder that is neither a repository nor the working folder became a target", n)
		}
	}
	if _, ok := heldRow(rt, filepath.Join(work, ".bashrc")); ok {
		t.Error("a shell startup name not there in the working folder became a target")
	}
	want := ".claude, .mcp.json, .cursor, .codex, .gemini, .pi, .agents, AGENTS.override.md and .vscode in " + local
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeStartAgainWritable && strings.Contains(d.Message, want) }) {
		t.Errorf("start-again-writable does not name ~/.config's harness places (%q):\n%s", want, render(ds))
	}
	for _, d := range ds {
		if d.Code == CodeStartAgainWritable && (strings.Contains(d.Message, other) || strings.Contains(d.Message, "in "+work+" (harness")) {
			t.Errorf("start-again-writable warns for a folder over no home place, or for the working folder's held places: %s", d.Message)
		}
	}
	_, ds, _ = f.compileErr(f.load(contract+"  assurance: kernel\n"), WithCwd(work))
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Severity == SeverityError && strings.Contains(d.Message, filepath.Join(work, ".claude"))
	}) {
		t.Errorf("under fs.assurance: kernel at tier landlock the working folder's places refuse no run:\n%s", render(ds))
	}
}

// TestAWorkingFolderBeneathAnEntryHoldsItsPlaces: a working folder that lies beneath a write entry, no repository and
// not the entry itself, holds its harness and editor places not made yet by name, as the entry that is the working folder
// does; the entry's own root, neither the working folder nor a repository, holds none.
func TestAWorkingFolderBeneathAnEntryHoldsItsPlaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	work := filepath.Join(f.root, "work")
	sub := filepath.Join(work, "notes")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	rt, _ := f.compile(f.load(fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q]\n", work)),
		WithCwd(sub))
	for _, n := range []string{".claude", ".mcp.json", ".cursor", ".codex", ".gemini", ".pi", ".agents", "AGENTS.override.md", ".vscode"} {
		p := filepath.Join(sub, n)
		if r, ok := heldRow(rt, p); !ok || !slices.Equal(r.Names, []HeldName{{Path: p, Missing: true}}) {
			t.Errorf("the working folder's %s is not held by its name: %+v %v", n, r, ok)
		}
		if _, ok := heldRow(rt, filepath.Join(work, n)); ok {
			t.Errorf("the entry's own root, which is no repository and not the working folder, holds %s", n)
		}
	}
	if _, ok := heldRow(rt, filepath.Join(sub, ".bashrc")); ok {
		t.Error("a shell startup name not there in the working folder became a target")
	}
	if _, ok := rt.DenyWriteTarget(filepath.Join(sub, "notes.txt"), false); ok {
		t.Error("a file beside the held names is refused")
	}
}

// TestHeldNamesFitThePlaneWithTheListeners: the names the set holds share the plane's map with the contract's Unix
// listeners and the built-in refusals' names (PlaneNamesBeside). With 200 listeners and twenty repositories' places not
// made, the set holds what still fits, says so at each entry it holds less of, and the map's rows stay within it, so
// the plane loads (where CompilePlane failed: tier cgroup ran on the listener and tier bpflsm refused the run).
func TestHeldNamesFitThePlaneWithTheListeners(t *testing.T) {
	f := newFixture(t)
	var entries, listen []string
	for i := range 20 {
		d := filepath.Join(f.project, "w", fmt.Sprint(i))
		gitRepo(t, f, d)
		entries = append(entries, fmt.Sprintf("%q", d))
	}
	for i := range 200 {
		listen = append(listen, fmt.Sprintf("\"unix:@s%d\"", i))
	}
	contract := "version: 0\nname: t\ncommand: [\"python\"]\ntier: cgroup\nnet:\n  listen: [" + strings.Join(listen, ", ") +
		"]\nfs:\n  write: [" + strings.Join(entries, ", ") + "]\n"
	rt, ds := f.compile(f.load(contract))
	held := map[string]bool{}
	for _, r := range rt.DenyWrite {
		for _, n := range r.Names {
			held[n.Path] = true
		}
	}
	if n := len(held) + rt.PlaneNamesBeside(); n > PlaneNameRows {
		t.Errorf("%d held names and %d other rows pass the plane's %d", len(held), rt.PlaneNamesBeside(), PlaneNameRows)
	}
	if len(held) == 0 {
		t.Error("nothing held: the names that fit were given way too")
	}
	for _, r := range rt.DenyWrite {
		if r.BuiltIn && r.BuiltinRule == "" && r.Missing && len(r.Names) == 0 {
			t.Errorf("%s is not there and holds no name, yet stays a target", r.Path)
		}
	}
	if len(overWarnings(ds)) == 0 {
		t.Errorf("compile says nothing of the places given way:\n%s", render(ds))
	}
}

// repoToolCheckouts lays out n checkouts of the repo tool's beneath work: each .git a link into .repo/projects, whose
// git directories link their objects and hooks into .repo/project-objects.
func repoToolCheckouts(t *testing.T, f *fixture, work string, n int) {
	t.Helper()
	for i := range n {
		name := fmt.Sprintf("p%d", i)
		gd := filepath.Join(work, ".repo", "projects", name+".git")
		objects := filepath.Join(work, ".repo", "project-objects", name+".git")
		for _, d := range []string{filepath.Join(gd, "refs"), filepath.Join(objects, "objects"), filepath.Join(objects, "hooks"), filepath.Join(work, name)} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
		f.file(filepath.Join(gd, "config"), "[core]\n\trepositoryformatversion = 0\n", 0o644)
		mustSymlink(t, "../../project-objects/"+name+".git/objects", filepath.Join(gd, "objects"))
		mustSymlink(t, "../../project-objects/"+name+".git/hooks", filepath.Join(gd, "hooks"))
		mustSymlink(t, "../.repo/projects/"+name+".git", filepath.Join(work, name, ".git"))
	}
}

// holdsName reports whether a row of rt holds the name p.
func holdsName(rt *RuleTable, p string) bool {
	return slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool {
		return slices.ContainsFunc(r.Names, func(n HeldName) bool { return n.Path == p })
	})
}

// TestEachRepositoryHoldsItsGitNames: a write entry above many repositories holds the names git reads in each of them,
// each repository taking its own share of the walk's: the .git link of each of 20 repo tool checkouts and the commondir
// and config.worktree of each of 30 clones are held. Their harness and editor places, which have a share of their own,
// are held as far as it goes, and the warning for the rest names the repositories they lie in; under fs.assurance:
// kernel it is an error. Past the walk's share too, the warning names the repositories whose git names it left out.
func TestEachRepositoryHoldsItsGitNames(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [\"work/\"]\n"
	t.Run("repo tool checkouts", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		repoToolCheckouts(t, f, work, 20)
		rt, ds := f.compile(f.load(head))
		for i := range 20 {
			if dot := filepath.Join(work, fmt.Sprintf("p%d", i), ".git"); !holdsName(rt, dot) {
				t.Errorf("checkout %d's .git link is no held name\n%s", i, render(ds))
				break
			}
		}
	})
	t.Run("clones", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		for i := range 30 {
			gitRepo(t, f, filepath.Join(work, fmt.Sprintf("c%d", i)))
		}
		rt, ds := f.compile(f.load(head))
		for i := range 30 {
			gd := filepath.Join(work, fmt.Sprintf("c%d", i), ".git")
			if !holdsName(rt, filepath.Join(gd, "commondir")) || !holdsName(rt, filepath.Join(gd, "config.worktree")) {
				t.Errorf("clone %d's commondir or config.worktree is no held name\n%s", i, render(ds))
				break
			}
		}
		over := overWarnings(ds)
		if len(over) != 1 || !strings.Contains(over[0].Message, "repositories") || !strings.Contains(over[0].Message, `"`+filepath.Join(work, "c")) {
			t.Errorf("the warning for the harness places past their share does not name the repositories:\n%s", render(ds))
		}
		_, ds, _ = f.compileErr(f.load(head + "  assurance: kernel\n"))
		if !slices.ContainsFunc(overWarnings(ds), func(d Diagnostic) bool { return d.Severity == SeverityError }) {
			t.Errorf("under fs.assurance: kernel the places not held are no error:\n%s", render(ds))
		}
	})
	t.Run("past the walk's share", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		n := maxHeldWalk/2 + 8
		for i := range n {
			gitRepo(t, f, filepath.Join(work, fmt.Sprintf("c%d", i)))
		}
		rt, ds := f.compile(f.load(head))
		missed := ""
		for i := range n {
			if gd := filepath.Join(work, fmt.Sprintf("c%d", i), ".git"); !holdsName(rt, filepath.Join(gd, "commondir")) {
				missed = filepath.Join(work, fmt.Sprintf("c%d", i))
			}
		}
		if missed == "" {
			t.Fatalf("%d clones' git names all held, past the walk's share of %d", n, maxHeldWalk)
		}
		if !slices.ContainsFunc(overWarnings(ds), func(d Diagnostic) bool { return strings.Contains(d.Message, strconv.Quote(missed)) }) &&
			!slices.ContainsFunc(overWarnings(ds), func(d Diagnostic) bool { return strings.Contains(d.Message, " more, so the run") }) {
			t.Errorf("the warning names neither %s, whose git names are not held, nor the count of the rest:\n%s", missed, render(ds))
		}
	})
}

// TestTheHomePlacesComeBeforeTheGlobalHooks: the home directory's share of names goes first to its places (the systemd
// ones, environment.d), then to the global core.hooksPath values, so eight values leading through links in ~/.config to
// folders not made cannot spend it before environment.d.
func TestTheHomePlacesComeBeforeTheGlobalHooks(t *testing.T) {
	f := newFixture(t)
	cfg := filepath.Join(f.home, ".config")
	var gitconfig strings.Builder
	gitconfig.WriteString("[core]\n")
	for i := range maxHooksValues {
		d := filepath.Join(cfg, fmt.Sprintf("h%d", i))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		linkChain(t, filepath.Join(d, "a"), d, maxHeldLinks, filepath.Join(d, "missing"))
		fmt.Fprintf(&gitconfig, "\thooksPath = %s\n", filepath.Join(d, "a", "hooks"))
	}
	f.file(filepath.Join(f.home, ".gitconfig"), gitconfig.String(), 0o644)
	rt, _ := f.compile(f.load(fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q]\n", cfg)))
	env := filepath.Join(cfg, "environment.d")
	if r, ok := heldRow(rt, env); !ok || !slices.Equal(r.Names, []HeldName{{Path: env, Missing: true}}) {
		t.Errorf("environment.d is not held by its name: %+v %v", r, ok)
	}
}
