// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The probe sweep: every probe, read and listing the deny-set search makes is a place where a failure can lose a row,
// so each is failed in turn, with each failure in sweepErrnos and, where the call reads, a short read. For every case the
// compile must keep each deny row it compiles without the failure, or refuse with an error, or say in a warning of the
// failure's own which path it left unheld (the row's, or the one whose answer it lost). Anything else is a silent drop.

// sweepErrnos are the failures each call is given: two permission refusals (the one classifier decides them,
// access.refused), the machine's EIO, and three answers a path may give of itself (pathAnswer).
var sweepErrnos = []unix.Errno{unix.EACCES, unix.EPERM, unix.EIO, unix.ELOOP, unix.ENOTDIR, unix.ENAMETOOLONG}

// sweepFixture is one tree the deny sets' searches run over, a layout of the compile tests.
type sweepFixture struct {
	name, contract string
	plant          func(t *testing.T, f *fixture)
}

const (
	sweepHead = "version: 0\nname: t\ncommand: [\"python\"]\n"
	sweepWork = sweepHead + "fs:\n  write: [\"work/\"]\n"
)

func sweepFixtures() []sweepFixture {
	writes := func(entries string) string { return sweepHead + "fs:\n  write: [" + entries + "]\n" }
	envFile := func(t *testing.T, p string) {
		t.Helper()
		mkdir(t, filepath.Dir(p))
		if err := os.WriteFile(p, []byte("K=v\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return []sweepFixture{
		// The repository layouts the git readers know.
		{"ordinary-repository", writes(`"work/"`), func(t *testing.T, f *fixture) {
			w := filepath.Join(f.project, "work")
			gitRepo(t, f, w)
			mkdir(t, filepath.Join(w, ".claude"))
			mkdir(t, filepath.Join(w, "src", "a", "b", "c", "d", "e"))
			mkdir(t, filepath.Join(w, ".vscode"))
			f.file(filepath.Join(w, ".mcp.json"), "{}", 0o644)
			f.file(filepath.Join(w, ".git", "hooks", "pre-commit.sample"), "", 0o755)
		}},
		{"linked-worktree", writes(`"main/", "wt/"`), func(t *testing.T, f *fixture) {
			main := filepath.Join(f.project, "main")
			gitRepo(t, f, main)
			admin := filepath.Join(main, ".git", "worktrees", "wt")
			wt := filepath.Join(f.project, "wt")
			mkdir(t, admin)
			mkdir(t, wt)
			f.file(filepath.Join(admin, "HEAD"), "ref: refs/heads/wt\n", 0o644)
			f.file(filepath.Join(admin, "commondir"), "../..\n", 0o644)
			f.file(filepath.Join(admin, "gitdir"), filepath.Join(wt, ".git")+"\n", 0o644)
			f.file(filepath.Join(wt, ".git"), "gitdir: "+admin+"\n", 0o644)
		}},
		{"linked-worktree-alone", writes(`"wt/"`), func(t *testing.T, f *fixture) {
			main := filepath.Join(f.project, "main")
			gitRepo(t, f, main)
			admin := filepath.Join(main, ".git", "worktrees", "wt")
			wt := filepath.Join(f.project, "wt")
			mkdir(t, admin)
			mkdir(t, filepath.Join(wt, ".husky"))
			f.file(filepath.Join(main, ".git", "config"), "[core]\n\thooksPath = .husky\n", 0o644)
			f.file(filepath.Join(admin, "HEAD"), "ref: refs/heads/wt\n", 0o644)
			f.file(filepath.Join(admin, "commondir"), "../..\n", 0o644)
			f.file(filepath.Join(wt, ".git"), "gitdir: "+admin+"\n", 0o644)
		}},
		{"submodule", writes(`"super/"`), func(t *testing.T, f *fixture) {
			super := filepath.Join(f.project, "super")
			gitRepo(t, f, super)
			gd := filepath.Join(super, ".git", "modules", "lib")
			for _, d := range []string{"objects", "refs", "hooks"} {
				mkdir(t, filepath.Join(gd, d))
			}
			mkdir(t, filepath.Join(super, "lib"))
			f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
			f.file(filepath.Join(gd, "config"), "[core]\n\tworktree = ../../../lib\n", 0o644)
			f.file(filepath.Join(super, "lib", ".git"), "gitdir: ../.git/modules/lib\n", 0o644)
			f.file(filepath.Join(super, ".gitmodules"), "[submodule \"lib\"]\n\tpath = lib\n", 0o644)
		}},
		{"global-hooks-outside", writes(`"work/"`), func(t *testing.T, f *fixture) {
			gitRepo(t, f, filepath.Join(f.project, "work"))
			mkdir(t, filepath.Join(f.home, ".githooks"))
			f.file(filepath.Join(f.home, ".gitconfig"), "[core]\n\thooksPath = ~/.githooks\n", 0o644)
		}},
		{"global-hooks-relative", writes(`"work/"`), func(t *testing.T, f *fixture) {
			w := filepath.Join(f.project, "work")
			gitRepo(t, f, w)
			gitRepo(t, f, filepath.Join(w, "nested"))
			mkdir(t, filepath.Join(w, ".githooks"))
			mkdir(t, filepath.Join(w, "nested", ".githooks"))
			f.file(filepath.Join(f.home, ".gitconfig"), "[core]\n\thooksPath = .githooks\n", 0o644)
		}},
		{"folder-above-repositories", writes(`"src/"`), func(t *testing.T, f *fixture) {
			src := filepath.Join(f.project, "src")
			gitRepo(t, f, filepath.Join(src, "a"))
			gitRepo(t, f, filepath.Join(src, "org", "b"))
			gitRepo(t, f, filepath.Join(src, "a", "vendor", "c"))
			mkdir(t, filepath.Join(src, "a", ".claude"))
			mkdir(t, filepath.Join(src, "1", "2", "3", "4", "5"))
		}},
		{"enclosing-husky", writes(`"mono/frontend/"`), func(t *testing.T, f *fixture) {
			mono := filepath.Join(f.project, "mono")
			gitRepo(t, f, mono)
			f.file(filepath.Join(mono, ".git", "config"), "[core]\n\thooksPath = frontend/.husky/_\n", 0o644)
			mkdir(t, filepath.Join(mono, "frontend", ".husky", "_"))
		}},
		{"dotgit-link", writes(`"work/", "store/"`), func(t *testing.T, f *fixture) {
			gd := filepath.Join(f.project, "store", "p.git")
			plantGitDir(t, f, gd, func(int) string { return "none" })
			repo := filepath.Join(f.project, "work", "p")
			mkdir(t, repo)
			mustSymlink(t, "../../store/p.git", filepath.Join(repo, ".git"))
		}},
		{"hooks-value-dotdot", writes(`"mono/"`), func(t *testing.T, f *fixture) {
			mono := filepath.Join(f.project, "mono")
			gitRepo(t, f, filepath.Join(mono, "app"))
			mkdir(t, filepath.Join(mono, "shared-hooks"))
			f.file(filepath.Join(mono, "app", ".git", "config"), "[core]\n\thooksPath = ../shared-hooks\n", 0o644)
		}},
		{"included-config", sweepWork, func(t *testing.T, f *fixture) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			f.file(filepath.Join(r, ".git", "config"), "[core]\n[include]\n\tpath = ../.gitconfig\n", 0o644)
			f.file(filepath.Join(r, ".gitconfig"), "[core]\n\thooksPath = .githooks\n", 0o644)
			mkdir(t, filepath.Join(r, ".githooks"))
			f.file(filepath.Join(f.home, ".gitconfig"), "[include]\n\tpath = ~/.gitconfig.local\n", 0o644)
			f.file(filepath.Join(f.home, ".gitconfig.local"), "[core]\n\thooksPath = ~/.hooks\n", 0o644)
		}},
		// The trees whose probes meet the paths' own answers, and links through other entries.
		{"answers-kept", sweepWork, func(t *testing.T, f *fixture) {
			w := filepath.Join(f.project, "work")
			r := filepath.Join(w, "r")
			gitRepo(t, f, r)
			for name, text := range map[string]string{
				"dangling": filepath.Join(f.root, "nowhere"),
				"loop":     ".env.loop",
				"long":     strings.Repeat("n", 300),
				"notdir":   filepath.Join(f.project, "plain", "x"),
			} {
				mustSymlink(t, text, filepath.Join(w, ".env."+name))
			}
			f.file(filepath.Join(f.project, "plain"), "", 0o644)
			if err := os.Remove(filepath.Join(r, ".git", "hooks")); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, "../../hooks-later", filepath.Join(r, ".git", "hooks"))
			f.file(filepath.Join(r, ".git", "config"), "[core]\n\thooksPath = l/../h\n", 0o644)
			mkdir(t, filepath.Join(w, "a", "b"))
			mkdir(t, filepath.Join(w, "a", "h"))
			mustSymlink(t, "../a/b", filepath.Join(r, "l"))
		}},
		{"links-through-entries", sweepHead + "fs:\n  write: [\"l/new/\", \"out/\"]\n  deny_read: [\"linked/*.key\", \"secrets/\"]\n",
			func(t *testing.T, f *fixture) {
				mkdir(t, filepath.Join(f.project, "keys"))
				f.file(filepath.Join(f.project, "keys", "a.key"), "k", 0o600)
				mustSymlink(t, "keys", filepath.Join(f.project, "linked"))
				mustSymlink(t, filepath.Join(f.root, "elsewhere"), filepath.Join(f.project, "l"))
			}},
		{"git-link-layouts", sweepWork, func(t *testing.T, f *fixture) {
			store := filepath.Join(f.project, "store")
			gitRepo(t, f, filepath.Join(store, "tmp"))
			if err := os.Rename(filepath.Join(store, "tmp", ".git"), filepath.Join(store, "repo.git")); err != nil {
				t.Fatal(err)
			}
			mkdir(t, filepath.Join(f.project, "work", "repo"))
			mustSymlink(t, filepath.Join(store, "repo.git"), filepath.Join(f.project, "work", "repo", ".git"))
			bare := filepath.Join(f.project, "work", "tmp2")
			gitRepo(t, f, bare)
			if err := os.Rename(filepath.Join(bare, ".git"), filepath.Join(f.project, "work", "bare.git")); err != nil {
				t.Fatal(err)
			}
			gitRepo(t, f, filepath.Join(f.project, "work", "plain"))
			mustSymlink(t, filepath.Join(f.root, "nowhere"), filepath.Join(f.project, "work", "plain", ".git", "config.worktree"))
		}},
		{"linked-hooks", sweepWork, func(t *testing.T, f *fixture) {
			linkedHooksRepo(t, f, filepath.Join(f.project, "work", "hooks-real"))
			gitRepo(t, f, filepath.Join(f.project, "work", "s"))
			shared := filepath.Join(f.root, "shared-hooks")
			mkdir(t, shared)
			hooks := filepath.Join(f.project, "work", "s", ".git", "hooks")
			if err := os.Remove(hooks); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, shared, hooks)
		}},
		{"worktrees-of-one-git-dir", sweepWork, func(t *testing.T, f *fixture) {
			w := filepath.Join(f.project, "work")
			mkdir(t, filepath.Join(f.root, "hooks"))
			loopWorktrees(t, f, w, 3, func(i int) string { return "c" + strings.Repeat("/.", i) })
			for i := 0; i < 3; i++ {
				mustSymlink(t, filepath.Join(f.root, "hooks"), filepath.Join(w, "r"+strconv.Itoa(i), "c"))
			}
		}},
		{"deny-read-glob-through-link", sweepHead + "fs:\n  deny_read: [\"linked/*.key\"]\n", func(t *testing.T, f *fixture) {
			mkdir(t, filepath.Join(f.project, "keys"))
			f.file(filepath.Join(f.project, "keys", "a.key"), "k", 0o600)
			mustSymlink(t, "keys", filepath.Join(f.project, "linked"))
		}},
		{"ask-scope", sweepHead + "fs:\n  ask: [\"work/\"]\n", func(t *testing.T, f *fixture) {
			linkedHooksRepo(t, f, filepath.Join(f.project, "work", "hooks-real"))
		}},
		{"user-deny-write", sweepHead + "fs:\n  write: [\"work/\"]\n  deny_write: [\"work/deploy/\", \"work/l/x\"]\n", func(t *testing.T, f *fixture) {
			w, deploy := userDenyWriteProject(t, f)
			for i := 0; i < 4; i++ {
				p := filepath.Join(deploy, "s"+strconv.Itoa(i%2), "f"+strconv.Itoa(i))
				envFile(t, p)
				if i%2 == 0 {
					if err := os.Link(p, filepath.Join(w, "alias"+strconv.Itoa(i))); err != nil {
						t.Fatal(err)
					}
				}
			}
			mkdir(t, filepath.Join(w, "real"))
			f.file(filepath.Join(w, "real", "x"), "x", 0o644)
			mustSymlink(t, "real", filepath.Join(w, "l"))
		}},
		// The .env scan's tree: plain files at several depths, one beneath a write entry, links to a file, one leading
		// nowhere, one through a chain of links.
		{"env-scan", sweepHead + "fs:\n  write: [\"work/\", \"out/\"]\n  deny_read: [\"work/keys/\", \"secrets/\"]\n", func(t *testing.T, f *fixture) {
			envFile(t, filepath.Join(f.project, "work", "keys", "k"))
			envFile(t, filepath.Join(f.project, "work", "a", ".env"))
			envFile(t, filepath.Join(f.project, "out", ".env.local"))
			envFile(t, filepath.Join(f.project, ".env"))
			envFile(t, filepath.Join(f.project, "s", "t", "u", ".env.prod"))
			target := filepath.Join(f.root, "target")
			f.file(target, "S=1", 0o600)
			mustSymlink(t, target, filepath.Join(f.project, ".env.l1"))
			mustSymlink(t, filepath.Join(f.root, "nowhere"), filepath.Join(f.project, ".env.dangling"))
			mustSymlink(t, ".env.l1", filepath.Join(f.project, ".env.chain"))
			gitRepo(t, f, filepath.Join(f.project, "work", "repo"))
		}},
		// The home directory's names where they lead into a write entry (a dotfiles repository's layout).
		{"home-places", sweepHead + "fs:\n  write: [\"~/dotfiles/\", \"~/code/\"]\n", func(t *testing.T, f *fixture) {
			dots := filepath.Join(f.home, "dotfiles")
			gitRepo(t, f, dots)
			f.file(filepath.Join(dots, "zshrc"), "", 0o644)
			f.file(filepath.Join(dots, "gitconfig"), "[core]\n\thooksPath = ~/dotfiles/hooks\n", 0o644)
			mkdir(t, filepath.Join(dots, "hooks"))
			mkdir(t, filepath.Join(dots, "units"))
			mustSymlink(t, "dotfiles/zshrc", filepath.Join(f.home, ".zshrc"))
			mustSymlink(t, "dotfiles/gitconfig", filepath.Join(f.home, ".gitconfig"))
			mkdir(t, filepath.Join(f.home, ".config", "systemd"))
			mustSymlink(t, filepath.Join(dots, "units"), filepath.Join(f.home, ".config", "systemd", "user"))
			gitRepo(t, f, filepath.Join(f.home, "code", "p"))
		}},
	}
}

// sweepCall is one call of the recording compile: which of the calls of its kind, path and flags it was, from 1, and
// the search's functions that made it, innermost first.
type sweepCall struct {
	probeCall
	nth  int
	site string
	// search says the call was made for a deny set: the built-in deny_write search and its held names, the .env scan
	// and the built-in deny_read list, a deny_read pattern, an fs.deny_write entry's search for other names.
	search bool
}

// sweepSearchFuncs are the functions whose calls are a deny set's (sweepCall.search).
var sweepSearchFuncs = []string{"(*fsBuilder).denyWrite", "(*denySearch).", "(*targetSet).", "(*compiler).denyWriteThrough",
	"(*fsBuilder).builtIn", "envFiles", "(*globBudget).", "(*fsBuilder).compileDenyWrite", "(*fsBuilder).searchDenyWriteLinked",
	"(*linkSearch).", "(*aliasPass).", "(*compiler).otherNamesOf"}

// reads reports whether c reads a file or a folder's entries, so a short read applies.
func (c probeCall) reads() bool { return c.call == "read" || c.call == "pread" || c.call == "listdir" }

// sweepFault fails the calls of one kind, path and flags from the nth on with err (a persistent answer of that
// probe), counting how many it failed.
type sweepFault struct {
	probeCall
	nth int
	err error
	hit int
}

// sweepRun is the probe seam of one fixture's compiles: it records every call of a compile, or fails one.
type sweepRun struct {
	recording bool
	calls     []sweepCall
	seen      map[probeCall]int
	fault     *sweepFault
}

func (r *sweepRun) fail(c probeCall) error {
	r.seen[c]++
	if r.recording {
		site, search := sweepSite()
		r.calls = append(r.calls, sweepCall{c, r.seen[c], site, search})
		return nil
	}
	if f := r.fault; f != nil && c == f.probeCall && r.seen[c] >= f.nth {
		f.hit++
		return f.err
	}
	return nil
}

// sweepSite is the functions of this package that made the call being recorded, innermost first, without the seam's
// own retries: the call site a silent drop is reported at; and whether one of them is a deny set's (sweepSearchFuncs).
func sweepSite() (site string, search bool) {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	var out []string
	for {
		fr, more := frames.Next()
		name := strings.TrimPrefix(fr.Function[strings.LastIndex(fr.Function, "/")+1:], "agent.")
		search = search || slices.ContainsFunc(sweepSearchFuncs, func(f string) bool { return strings.HasPrefix(name, f) })
		if len(out) < 6 && strings.HasPrefix(fr.Function[strings.LastIndex(fr.Function, "/")+1:], "agent.") &&
			!strings.HasSuffix(fr.File, "_test.go") && !strings.Contains(name, "retrying") && !strings.Contains(name, "walking") &&
			!strings.Contains(name, "retryEINTR") {
			out = append(out, name+":"+strconv.Itoa(fr.Line))
		}
		if !more {
			break
		}
	}
	return strings.Join(out, " < "), search
}

// sweepRows is every deny row of rt by kind and path, with the held names on its way.
func sweepRows(rt *RuleTable) map[string][]string {
	rows := map[string][]string{}
	add := func(rs []FSRule) {
		for _, r := range rs {
			if r.Kind != FSDenyRead && r.Kind != FSDenyWrite {
				continue
			}
			k := string(r.Kind) + " " + r.Path
			if r.AliasOf != "" {
				k += " (another name of " + r.AliasOf + ")"
			}
			rows[k] = append(rows[k], names(r.Names)...)
		}
	}
	add(rt.FS)
	add(rt.DenyWrite)
	add(rt.AskDenyWrite)
	return rows
}

// sweepWarnings is the text of each diagnostic of ds that is no error.
func sweepWarnings(ds []Diagnostic) map[string]bool {
	out := map[string]bool{}
	for _, d := range ds {
		if !d.IsError() {
			out[d.Message+" "+d.Fix] = true
		}
	}
	return out
}

// sweepVerdict is what one failed call did to a compile.
type sweepVerdict int

const (
	sweepKept      sweepVerdict = iota // every row compiled as without the failure
	sweepRefused                       // the compile refused, with an error
	sweepWarned                        // a row was dropped, and a warning of the failure's own names it or the path the failure hid
	sweepSilent                        // a row was dropped and nothing says so
	sweepUnreached                     // the call was not made again (the compile took another way before it)
)

// sweepCase is one fixture's compile with one call failed, and what it did.
type sweepCase struct {
	call    sweepCall
	errno   string
	verdict sweepVerdict
	dropped []string
}

// sweepCompile loads the contract f.load wrote and compiles it, a failed load being a refused compile: a test's own
// load stops the test on a failure, and a failed call may fail the load.
func sweepCompile(f *fixture) (*RuleTable, []Diagnostic, error) {
	c, ds, err := Load(filepath.Join(f.project, "agent.yaml"), f.profiles())
	if err != nil {
		return nil, ds, err
	}
	return Compile(c, f.machine, f.opts()...)
}

// sweepOne compiles f's contract with the nth call of c's kind, path and flags failing with err from then on.
func sweepOne(f *fixture, run *sweepRun, base map[string][]string, baseWarn map[string]bool, c sweepCall, err error) sweepCase {
	run.seen, run.fault = map[probeCall]int{}, &sweepFault{probeCall: c.probeCall, nth: c.nth, err: err}
	rt, ds, cerr := sweepCompile(f)
	out := sweepCase{call: c, errno: sweepErrName(err)}
	switch {
	case run.fault.hit == 0:
		out.verdict = sweepUnreached
		return out
	case cerr != nil || rt == nil:
		out.verdict = sweepRefused
		if !slices.ContainsFunc(ds, Diagnostic.IsError) {
			out.verdict, out.dropped = sweepSilent, []string{"(refused with no error diagnostic: " + fmt.Sprint(cerr) + ")"}
		}
		return out
	}
	got := sweepRows(rt)
	var newWarn []string
	for w := range sweepWarnings(ds) {
		if !baseWarn[w] {
			newWarn = append(newWarn, w)
		}
	}
	named := func(p string) bool {
		return filepath.IsAbs(p) && slices.ContainsFunc(newWarn, func(w string) bool { return strings.Contains(w, p) })
	}
	silent := false
	for k, ns := range base {
		lost := []string{}
		g, ok := got[k]
		for _, n := range ns {
			if !slices.Contains(g, n) {
				lost = append(lost, n)
			}
		}
		if ok && len(lost) == 0 {
			continue
		}
		path := strings.SplitN(k, " ", 2)[1]
		if i := strings.Index(path, " (another name of "); i >= 0 {
			path = path[:i]
		}
		if named(path) || named(c.path) || slices.ContainsFunc(lost, named) {
			out.verdict = max(out.verdict, sweepWarned)
			continue
		}
		silent = true
		d := k
		if ok {
			d += " lost the held names " + strings.Join(lost, ", ")
		}
		out.dropped = append(out.dropped, d)
	}
	if silent {
		out.verdict = sweepSilent
	}
	slices.Sort(out.dropped)
	return out
}

func sweepErrName(err error) string {
	var errno unix.Errno
	if errors.As(err, &errno) {
		return unix.ErrnoName(errno)
	}
	return "short"
}

// sweepFixtureRun runs fx's sweep: the recording compile, then the calls pick chooses of what it recorded, each failed
// with each failure. It returns the cases, how many calls it recorded and how many it swept.
func sweepFixtureRun(t *testing.T, fx sweepFixture, pick func([]sweepCall) []sweepCall) (cases []sweepCase, calls, swept int) {
	t.Helper()
	f := newFixture(t)
	fx.plant(t, f)
	f.load(fx.contract)
	run := &sweepRun{recording: true, seen: map[probeCall]int{}}
	failProbes(t, run.fail)
	rt, ds, err := sweepCompile(f)
	if err != nil {
		t.Fatalf("%s: the compile with no failure refused: %v\n%s", fx.name, err, render(ds))
	}
	base, baseWarn := sweepRows(rt), sweepWarnings(ds)
	run.recording = false
	chosen := pick(run.calls)
	for _, c := range chosen {
		for _, e := range sweepErrnos {
			cases = append(cases, sweepOne(f, run, base, baseWarn, c, e))
		}
		if c.reads() {
			cases = append(cases, sweepOne(f, run, base, baseWarn, c, errShortRead))
		}
	}
	for i := range cases {
		cases[i].call.path = strings.ReplaceAll(cases[i].call.path, f.root, "ROOT")
		for j := range cases[i].dropped {
			cases[i].dropped[j] = strings.ReplaceAll(cases[i].dropped[j], f.root, "ROOT")
		}
	}
	return cases, len(run.calls), len(chosen)
}

// sweepEvery picks every call recorded.
func sweepEvery(calls []sweepCall) []sweepCall { return calls }

// sweepSample picks the deny sets' calls (sweepCall.search), and of those at most sweepUnitCalls, evenly spaced from the
// first, so every part of the search is reached in every run.
func sweepSample(calls []sweepCall) []sweepCall {
	var search []sweepCall
	for _, c := range calls {
		if c.search {
			search = append(search, c)
		}
	}
	if len(search) <= sweepUnitCalls {
		return search
	}
	out := make([]sweepCall, 0, sweepUnitCalls)
	for i := range sweepUnitCalls {
		out = append(out, search[i*len(search)/sweepUnitCalls])
	}
	return out
}

// sweepParts is how many processes share the fixtures of TestProbeSweep, and sweepUnitCalls bounds the unit set's sweep: at
// most that many of each fixture's deny-set calls (16 of each of the 21 trees: 2019 cases, a whole compile each).
const (
	sweepParts     = 4
	sweepUnitCalls = 16
)

// sweepPartEnv names the part of the fixtures a child of TestProbeSweep sweeps, and sweepPartOut the file its rows go to.
const (
	sweepPartEnv = "TEGO_TEST_PROBESWEEP_PART"
	sweepPartOut = "TEGO_TEST_PROBESWEEP_OUT"
)

// TestProbeSweep is the sweep over every fixture (sweepFixtures): no failed call drops a deny row in silence. The unit
// set sweeps at most sweepUnitCalls of each fixture's deny-set calls (sweepSample) and says how many it left out;
// PROBESWEEP_FULL=<folder> sweeps every call of the compile and writes the cases there (sweep.tsv). The probes a case
// fails are the whole process's (failProbes), so the fixtures are swept by sweepParts processes side by side, each with
// its share (TestProbeSweepPart), and every fixture must come back with its cases: none is left out on a busy machine.
func TestProbeSweep(t *testing.T) {
	t.Parallel()
	if os.Getenv(sweepPartEnv) != "" {
		t.Skip("this process is a part of the sweep")
	}
	dir := t.TempDir()
	t.Run("parts", func(t *testing.T) {
		for part := range sweepParts {
			t.Run(strconv.Itoa(part), func(t *testing.T) {
				t.Parallel()
				args := []string{"-test.run=^TestProbeSweepPart$", "-test.v", "-test.count=1"}
				if d, ok := t.Deadline(); ok {
					args = append(args, "-test.timeout="+time.Until(d).String())
				}
				cmd := exec.Command(os.Args[0], args...)
				cmd.Env = append(os.Environ(), sweepPartEnv+"="+strconv.Itoa(part), sweepPartOut+"="+filepath.Join(dir, strconv.Itoa(part)))
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("part %d: %v\n%s", part, err, out)
				}
				for line := range strings.Lines(string(out)) {
					if _, said, ok := strings.Cut(line, "SWEEP "); ok {
						t.Logf("SWEEP %s", strings.TrimSpace(said))
					}
				}
			})
		}
	})
	if t.Failed() {
		return
	}
	rows := map[string]string{}
	for part := range sweepParts {
		b, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(part)))
		if err != nil {
			t.Fatal(err)
		}
		for row := range strings.Lines(string(b)) {
			name, _, _ := strings.Cut(row, "\t")
			rows[name] += row
		}
	}
	report, total := "fixture\tcall\tpath\tflags\tnth\terrno\tverdict\tsite\tdropped\n", 0
	for _, fx := range sweepFixtures() {
		if rows[fx.name] == "" {
			t.Errorf("%s: not swept", fx.name)
		}
		report += rows[fx.name]
		total += strings.Count(rows[fx.name], "\n")
	}
	if full := os.Getenv("PROBESWEEP_FULL"); full != "" {
		if err := os.WriteFile(filepath.Join(full, "sweep.tsv"), []byte(report), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("SWEEP total: %d fixtures, %d cases", len(sweepFixtures()), total)
}

// TestProbeSweepPart is one part of TestProbeSweep, in the process that test starts for it.
func TestProbeSweepPart(t *testing.T) {
	part, err := strconv.Atoi(os.Getenv(sweepPartEnv))
	if err != nil {
		t.Skip("a part of TestProbeSweep, which starts it in a process of its own")
	}
	pick := sweepSample
	if os.Getenv("PROBESWEEP_FULL") != "" {
		pick = sweepEvery
	}
	var report strings.Builder
	silent := 0
	for i, fx := range sweepFixtures() {
		if i%sweepParts != part {
			continue
		}
		var cases []sweepCase
		var calls, swept int
		if !t.Run(fx.name, func(t *testing.T) { cases, calls, swept = sweepFixtureRun(t, fx, pick) }) {
			continue
		}
		counts := map[sweepVerdict]int{}
		for _, c := range cases {
			counts[c.verdict]++
			if c.verdict == sweepSilent {
				silent++
				if silent <= 40 {
					t.Errorf("SILENT %s: %s %s (flags %#x, call %d) answering %s: %s\n  at %s", fx.name, c.call.call, c.call.path,
						c.call.flags, c.call.nth, c.errno, strings.Join(c.dropped, "; "), c.call.site)
				}
			}
			fmt.Fprintf(&report, "%s\t%s\t%s\t%#x\t%d\t%s\t%d\t%s\t%s\n", fx.name, c.call.call, c.call.path, c.call.flags, c.call.nth,
				c.errno, c.verdict, c.call.site, strings.Join(c.dropped, "; "))
		}
		t.Logf("SWEEP %s: %d calls, %d swept, %d left out, %d cases: kept %d, refused %d, warned %d, silent %d, unreached %d", fx.name, calls,
			swept, calls-swept, len(cases), counts[sweepKept], counts[sweepRefused], counts[sweepWarned], counts[sweepSilent], counts[sweepUnreached])
	}
	if err := os.WriteFile(os.Getenv(sweepPartOut), []byte(report.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}
