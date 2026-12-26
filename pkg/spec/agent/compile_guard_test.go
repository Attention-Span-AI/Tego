// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestAScanOutOfTimeRefusesTheCompile: one contract over one tree compiles to one table or to none. Each case
// compiles its contract three times over an unchanged tree: with the scans' guard out of reach, with the guard
// already over, and with it out of reach again. The first and the third are the same table, which holds the row the
// case's scan makes. The second is a refusal: no table, and an error that names the scan, the place it read and the
// limit, and says to compile again. It is never a shorter table with a warning, which is what a scan's time limit
// gave before 2026-12-18 and what made a busy machine compile fewer built-in refusals than a quiet one.
//
// The guard is over before the scan starts (guardOver), so the case trips on any machine: no plant burns time to
// reach a clock.
func TestAScanOutOfTimeRefusesTheCompile(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	for _, tc := range []struct {
		name string
		// plant makes what the scan finds; it returns the contract's fs section, what the refusal names (the scan and its
		// place) and whether a table holds the scan's row.
		plant func(t *testing.T, f *fixture) (fs, what string, held func(*RuleTable) bool)
	}{
		{"the built-in scan for .env files", func(t *testing.T, f *fixture) (string, string, func(*RuleTable) bool) {
			env := filepath.Join(f.project, ".env")
			f.file(env, "SECRET=1", 0o600)
			return "", "the built-in deny_read scan for .env files under " + f.project,
				func(rt *RuleTable) bool { return findFS(rt, FSDenyRead, env) != nil }
		}},
		{"a watch glob's expansion", func(t *testing.T, f *fixture) (string, string, func(*RuleTable) bool) {
			log := filepath.Join(f.project, "out", "a.log")
			if err := os.MkdirAll(filepath.Dir(log), 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(log, "x", 0o644)
			return "fs:\n  watch: [\"out/*.log\"]\n", `fs.watch "out/*.log": the glob's expansion`,
				func(rt *RuleTable) bool { return findFS(rt, FSWatch, log) != nil }
		}},
		{"a deny_read glob's expansion", func(t *testing.T, f *fixture) (string, string, func(*RuleTable) bool) {
			key := filepath.Join(f.project, "keys", "a.pem")
			if err := os.MkdirAll(filepath.Dir(key), 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(key, "x", 0o600)
			return "fs:\n  deny_read: [\"keys/*.pem\"]\n", `fs.deny_read "keys/*.pem": the glob's expansion`,
				func(rt *RuleTable) bool { return findFS(rt, FSDenyRead, key) != nil }
		}},
		{"the built-in deny_write search", func(t *testing.T, f *fixture) (string, string, func(*RuleTable) bool) {
			work := filepath.Join(f.project, "work")
			gitRepo(t, f, work)
			return "fs:\n  write: [\"work/\"]\n", `fs.write "work/": the built-in deny_write search beneath it`,
				func(rt *RuleTable) bool {
					return slices.Contains(denyWritePaths(rt), filepath.Join(work, ".git", "hooks"))
				}
		}},
		{"the search for linked files beneath a deny_write folder", func(t *testing.T, f *fixture) (string, string, func(*RuleTable) bool) {
			work, deploy := userDenyWriteProject(t, f)
			if err := os.Link(filepath.Join(deploy, "a"), filepath.Join(work, "a-alias")); err != nil {
				t.Fatal(err)
			}
			return "fs:\n  write: [\"work/\"]\n  deny_write: [\"work/deploy/\"]\n", "the search beneath it for files with another hard link",
				func(rt *RuleTable) bool { return slices.Contains(rt.DenyWriteLinked, filepath.Join(deploy, "a")) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			fs, what, held := tc.plant(t, f)
			c := f.load(head + fs)
			whole, _ := f.compile(c)
			if !held(whole) {
				t.Fatal("the table does not hold the row this scan makes: the test holds nothing")
			}

			rt, ds, err := Compile(c, f.machine, f.opts(guardOver)...)
			if err == nil || rt != nil {
				// A table here is a second table for the same contract and tree: say whether it is the shorter one.
				t.Fatalf("with the scan out of time the compile gave a table (%v, with the scan's row: %v) and the error %v: want no table and a refusal\n%s",
					rt != nil, rt != nil && held(rt), err, render(ds))
			}
			if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
				return d.IsError() && d.Code == CodeUnenforced && strings.Contains(d.Message, what) &&
					strings.Contains(d.Message, "after its time limit, "+scanGuardTime.String()) && strings.Contains(d.Message, "the contract is not compiled") &&
					strings.HasPrefix(d.Fix, "compile again; if it is refused again, ")
			}) {
				t.Errorf("no error names %q, the time limit and what to do:\n%s", what, render(ds))
			}
			for _, d := range ds {
				if !d.IsError() && strings.Contains(d.Message, "time limit") {
					t.Errorf("a scan out of time is said in a warning, as a result cut short: %s", d.Message)
				}
			}

			again, _ := f.compile(c)
			if !reflect.DeepEqual(whole, again) {
				t.Error("two compiles of one contract over one tree, neither out of time, gave two tables")
			}
		})
	}
}

// TestAScanOutOfTimeInTheMiddleOfItsWalk holds the guard where an agent can lengthen a walk: not at a scan's first
// step, which the test above reaches, but after the scan has begun. Each case plants a tree its scan walks in a
// known number of steps and gives that scan alone a clock that runs out after so many of its checks (scanClock: no
// time is spent, and the step is the same on every machine).
//
// First the clock never runs out: the compile is whole, and the scan must have asked its guard at least once for
// each step of the walk. A step that stops asking, the check a later change might drop, shows there as a smaller
// count, and a plant could then hold the compile for as long as that step's walk is made to last. Then the clock
// runs out after the first check, in the middle and before the last: each time the compile is a refusal that names
// the scan and its limit, never a table. Last, with every check in time, the table is the whole one again.
func TestAScanOutOfTimeInTheMiddleOfItsWalk(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	const many = 12
	folders := func(t *testing.T, dir string) {
		t.Helper()
		for i := 0; i < many; i++ {
			if err := os.MkdirAll(filepath.Join(dir, "d"+strconv.Itoa(i)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name, scan string
		// plant makes the tree; it returns the contract, the machine config when the fixture's own will not do, what the
		// refusal names and the number of steps the scan's walk has in that tree.
		plant func(t *testing.T, f *fixture) (c *Contract, m *config.Machine, what string, steps int)
	}{
		{"the .env scan lists twelve folders", scanEnv, func(t *testing.T, f *fixture) (*Contract, *config.Machine, string, int) {
			folders(t, f.project)
			return f.load(head), nil, "the built-in deny_read scan for .env files under " + f.project, 1 + many
		}},
		{"the .env scan resolves twelve files", scanEnv, func(t *testing.T, f *fixture) (*Contract, *config.Machine, string, int) {
			for i := 0; i < many; i++ {
				f.file(filepath.Join(f.project, ".env."+strconv.Itoa(i)), "S=1", 0o600)
			}
			return f.load(head), nil, "the built-in deny_read scan for .env files under " + f.project, 1 + many
		}},
		{"a pattern expands over twelve folders", scanGlob, func(t *testing.T, f *fixture) (*Contract, *config.Machine, string, int) {
			big := filepath.Join(f.project, "big")
			folders(t, big)
			for i := 0; i < many; i++ {
				f.file(filepath.Join(big, "d"+strconv.Itoa(i), "x.log"), "x", 0o644)
			}
			return f.load(head + "fs:\n  watch: [\"big/*/x.log\"]\n"), nil, `fs.watch "big/*/x.log": the glob's expansion`, many
		}},
		{"the deny_write search meets twelve repositories", scanSearch, func(t *testing.T, f *fixture) (*Contract, *config.Machine, string, int) {
			for i := 0; i < many; i++ {
				gitRepo(t, f, filepath.Join(f.project, "work", "r"+strconv.Itoa(i)))
			}
			return f.load(head + "fs:\n  write: [\"work/\"]\n"), nil, `fs.write "work/": the built-in deny_write search beneath it`, many
		}},
		{"the linked-files search walks twelve folders", scanLinks, func(t *testing.T, f *fixture) (*Contract, *config.Machine, string, int) {
			_, deploy := userDenyWriteProject(t, f)
			folders(t, deploy)
			return f.load(head + "fs:\n  write: [\"work/\"]\n  deny_write: [\"work/deploy/\"]\n"), nil,
				"the search beneath it for files with another hard link", 1 + many
		}},
		{"the baseline's link inventory reads twelve files", scanBaseline, func(t *testing.T, f *fixture) (*Contract, *config.Machine, string, int) {
			secret := filepath.Join(f.root, "secret")
			if err := os.Mkdir(secret, 0o700); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < many; i++ {
				f.file(filepath.Join(secret, "token"+strconv.Itoa(i)), "fixture", 0o600)
			}
			m := baselineTopologyMachine(t, f, config.BaselineDenyRead, secret)
			return f.load("version: 0\nname: t\ncommand: [static-tool]\ntier: cgroup\n"), m, "baseline link inventory was still running", 1 + many
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			c, m, what, steps := tc.plant(t, f)
			if m == nil {
				m = f.machine
			}
			never := &scanClock{Scan: tc.scan, Checks: -1}
			whole, ds, err := Compile(c, m, f.opts(never.option())...)
			if err != nil {
				t.Fatalf("with a clock that never runs out: %v\n%s", err, render(ds))
			}
			if never.Readings < steps {
				t.Fatalf("the scan asked its guard %d times over a walk of %d steps: a step of the walk asks no guard, and a plant there is not bounded",
					never.Readings, steps)
			}
			for _, checks := range []int{1, never.Readings / 2, never.Readings - 1} {
				clock := &scanClock{Scan: tc.scan, Checks: checks}
				rt, ds, err := Compile(c, m, f.opts(clock.option())...)
				if err == nil || rt != nil {
					t.Errorf("the clock ran out after %d of the scan's %d checks and the compile gave a table (%v) and the error %v: want a refusal",
						checks, never.Readings, rt != nil, err)
					continue
				}
				if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
					return d.IsError() && strings.Contains(d.Message, what) && strings.Contains(d.Message, "after its time limit, "+scanGuardTime.String())
				}) {
					t.Errorf("out of time after %d of %d checks: no error names %q and the limit:\n%s", checks, never.Readings, what, render(ds))
				}
				// The linked-files search is made where a kernel plane decides only, and the baseline's refusal is its own:
				// a run whose tier is not settled compiles again after those two.
				everyTier := tc.scan != scanLinks && tc.scan != scanBaseline
				if got := slices.ContainsFunc(ds, Diagnostic.HoldsAtEveryTier); got != everyTier {
					t.Errorf("after %d of %d checks the refusal holds at every tier = %v, want %v:\n%s", checks, never.Readings, got, everyTier, render(ds))
				}
			}
			inTime := &scanClock{Scan: tc.scan, Checks: never.Readings}
			if again, ds, err := Compile(c, m, f.opts(inTime.option())...); err != nil || !reflect.DeepEqual(whole, again) {
				t.Errorf("with every check in time the compile is not the whole table again: %v\n%s", err, render(ds))
			}
		})
	}
}

// TestEnvScanLinkBudget: what the .env scan does with links is the tree's to decide, not the machine's. The kernel's
// walk of a link costs what the agent makes the chain of links behind it, so the scan resolves at most envScanMaxLinks
// .env files that are symlinks and refuses a tree with more before it resolves any. Each tree is compiled twice: with
// the scan's clock out of reach, and with a clock that ends exactly at the last of the checks the scan makes, the
// slowest a machine can be below the guard. The tree at the budget gives the same whole table both times, every link
// in it; one link more gives the same refusal both times, naming the count and the budget; regular .env files do not
// count, however many.
func TestEnvScanLinkBudget(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	plant := func(t *testing.T, links, regular int) (*fixture, []string) {
		t.Helper()
		f := newFixture(t)
		target := filepath.Join(f.root, "target")
		f.file(target, "S=1", 0o600)
		var envs []string
		for i := 0; i < links; i++ {
			p := filepath.Join(f.project, ".env.l"+strconv.Itoa(i))
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			envs = append(envs, p)
		}
		for i := 0; i < regular; i++ {
			p := filepath.Join(f.project, ".env.r"+strconv.Itoa(i))
			f.file(p, "S=1", 0o600)
			envs = append(envs, p)
		}
		return f, envs
	}
	// compileTwice compiles c with the clock out of reach and with one that ends at its last check, and requires one
	// outcome of the two.
	compileTwice := func(t *testing.T, f *fixture, c *Contract) (*RuleTable, []Diagnostic, int, error) {
		t.Helper()
		never := &scanClock{Scan: scanEnv, Checks: -1}
		rt, ds, err := Compile(c, f.machine, f.opts(never.option())...)
		slowest := &scanClock{Scan: scanEnv, Checks: never.Readings}
		rt2, ds2, err2 := Compile(c, f.machine, f.opts(slowest.option())...)
		if !reflect.DeepEqual(rt, rt2) || render(ds) != render(ds2) || (err == nil) != (err2 == nil) {
			t.Fatalf("one tree, two outcomes: out of reach %v, at the guard's last check %v\n%s\n%s", err, err2, render(ds), render(ds2))
		}
		return rt, ds, never.Readings, err
	}

	t.Run("at the budget", func(t *testing.T) {
		f, envs := plant(t, envScanMaxLinks, 0)
		rt, ds, _, err := compileTwice(t, f, f.load(head))
		if err != nil {
			t.Fatalf("%d .env links, the budget, refuse the compile: %v\n%s", envScanMaxLinks, err, render(ds))
		}
		for _, p := range envs {
			if findFS(rt, FSDenyRead, p) == nil {
				t.Fatalf("%s is not refused", p)
			}
		}
	})
	t.Run("one link past it", func(t *testing.T) {
		f, envs := plant(t, envScanMaxLinks+1, 0)
		rt, ds, readings, err := compileTwice(t, f, f.load(head))
		if err == nil || rt != nil {
			t.Fatalf("%d .env links compiled (table %v, error %v): want a refusal", len(envs), rt != nil, err)
		}
		if readings >= len(envs) {
			t.Errorf("the scan asked its guard %d times, once a resolution: it resolved the links before it refused them", readings)
		}
		what := "the built-in deny_read scan for .env files under " + f.project + " found " + strconv.Itoa(envScanMaxLinks+1) +
			" .env files that are symlinks, more than the " + strconv.Itoa(envScanMaxLinks) + " it resolves, so the contract is not compiled"
		var refusal *Diagnostic
		for i := range ds {
			if ds[i].IsError() && ds[i].Code == CodeUnenforced && strings.HasPrefix(ds[i].Message, what) {
				refusal = &ds[i]
			}
			if strings.Contains(ds[i].Message, "time limit") {
				t.Errorf("the refusal speaks of the clock: %s", ds[i].Message)
			}
		}
		if refusal == nil {
			t.Fatalf("no error says %q:\n%s", what, render(ds))
		}
		for _, want := range []string{"remove", f.project, "if the links are yours, replace them with the files", "every compile", "does not end it"} {
			if !strings.Contains(refusal.Fix, want) {
				t.Errorf("the refusal's advice does not say %q:\n%s", want, refusal.Fix)
			}
		}
	})
	t.Run("regular files do not count", func(t *testing.T) {
		f, envs := plant(t, 0, envScanMaxLinks+50)
		rt, ds, _, err := compileTwice(t, f, f.load(head))
		if err != nil {
			t.Fatalf("%d regular .env files refuse the compile: %v\n%s", len(envs), err, render(ds))
		}
		for _, p := range envs {
			if findFS(rt, FSDenyRead, p) == nil {
				t.Fatalf("%s is not refused", p)
			}
		}
	})
}

// TestDenyWriteSearchLinkBudget: what R20's search does with paths whose walk passes through a symlink is the tree's
// to decide, not the machine's. Planted worktrees each hold a link c and sixteen core.hooksPath values that lead
// through it (c, c/., c/./., ...), so each worktree costs sixteen walks through a link. Eight worktrees (128 walks)
// compile, the hooks folder in the set; forty (640) refuse the compile with the budget named, and the walks through
// links stop at the budget. Each tree compiled twice, with the search's clock out of reach and with one that ends at
// the search's last check: one outcome both times. A tree of real folders, however many worktrees, counts nothing.
func TestDenyWriteSearchLinkBudget(t *testing.T) {
	t.Parallel()
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"
	plant := func(t *testing.T, worktrees int, linked bool) (*fixture, string) {
		t.Helper()
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		hooks := filepath.Join(f.root, "hooks")
		if err := os.MkdirAll(hooks, 0o755); err != nil {
			t.Fatal(err)
		}
		// c leads through a link of its own (hl), so each walk through it is charged: a link whose text leads through no
		// other link costs its text alone (lastLinkOnly).
		hl := filepath.Join(f.root, "hl")
		mustSymlink(t, hooks, hl)
		loopWorktrees(t, f, work, worktrees, func(i int) string { return "c" + strings.Repeat("/.", i) })
		for i := 0; i < worktrees; i++ {
			c := filepath.Join(work, "r"+strconv.Itoa(i), "c")
			var err error
			if linked {
				err = os.Symlink(hl, c)
			} else {
				err = os.Mkdir(c, 0o755)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		return f, hooks
	}
	compileTwice := func(t *testing.T, f *fixture) (*RuleTable, []Diagnostic, error) {
		t.Helper()
		c := f.load(contract)
		never := &scanClock{Scan: scanSearch, Checks: -1}
		rt, ds, err := Compile(c, f.machine, f.opts(never.option())...)
		slowest := &scanClock{Scan: scanSearch, Checks: never.Readings}
		rt2, ds2, err2 := Compile(c, f.machine, f.opts(slowest.option())...)
		if !reflect.DeepEqual(rt, rt2) || render(ds) != render(ds2) || (err == nil) != (err2 == nil) {
			t.Fatalf("one tree, two outcomes: out of reach %v, at the guard's last check %v\n%s\n%s", err, err2, render(ds), render(ds2))
		}
		return rt, ds, err
	}
	refusal := "the built-in deny_write search beneath it (all write entries share the budget) found more than " +
		strconv.Itoa(maxSearchLinks) + " walks through a symlink"

	t.Run("within the budget", func(t *testing.T) {
		f, hooks := plant(t, 8, true)
		rt, ds, err := compileTwice(t, f)
		if err != nil {
			t.Fatalf("128 walks through links refuse the compile: %v\n%s", err, render(ds))
		}
		if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return r.Resolved == hooks }) {
			t.Errorf("the hooks folder the values lead to is not in the set: %v", denyWritePaths(rt))
		}
	})
	t.Run("past it", func(t *testing.T) {
		f, _ := plant(t, 40, true)
		rt, ds, err := compileTwice(t, f)
		if err == nil || rt != nil {
			t.Fatalf("640 walks through links compiled (table %v, error %v): want a refusal", rt != nil, err)
		}
		// The first walks through a link are the first worktree's values, through its link c: the error names them.
		first := filepath.Join(f.project, "work", "r0", "c")
		n := 0
		for _, d := range ds {
			if d.IsError() && d.Code == CodeUnenforced && strings.Contains(d.Message, `fs.write "work/": `+refusal) {
				n++
				if !strings.Contains(d.Message, ", the first of them "+strconv.Quote(first)+", ") || !strings.Contains(d.Message, "so the contract is not compiled") {
					t.Errorf("the refusal does not name the first paths that spent the budget (%s): %s", first, d.Message)
				}
				// The advice speaks first to a person whose own links these are, then to a plant.
				yours, planted := strings.Index(d.Fix, "if the links are yours"), strings.Index(d.Fix, "planted")
				if yours < 0 || planted < yours || !strings.Contains(d.Fix, "write the folders the agent edits") || !strings.Contains(d.Fix, "remove them") {
					t.Errorf("the refusal's advice does not say what an honest person does first, then to remove planted links: %s", d.Fix)
				}
			}
			if strings.Contains(d.Message, "time limit") {
				t.Errorf("the refusal speaks of the clock: %s", d.Message)
			}
		}
		if n != 1 {
			t.Errorf("%d errors say %q, want one:\n%s", n, refusal, render(ds))
		}
	})
	t.Run("real folders count nothing", func(t *testing.T) {
		f, _ := plant(t, 40, false)
		if _, ds, err := compileTwice(t, f); err != nil {
			t.Fatalf("worktrees of real folders refuse the compile: %v\n%s", err, render(ds))
		}
	})
}

// TestDenyWriteSearchLinkBudgetCountsWhatAWalkCosts: what the search charges is what the walk costs, not one unit a
// path. A value whose link leads nowhere is placed (walkTarget) name by name, a read each: a placement 128 folders
// deep makes about 130 reads and is charged one walk for every placeReadsPerWalk of them besides the walk that met
// the link. Eight worktrees of sixteen such values (128 values) refuse; two (32 values) compile. A write entry
// declared through a linked folder is counted on its real spelling, so eighteen of them over real folders compile,
// as the same entries spelled by the real folder do. A probe whose question to the kernel fails for a reason that
// says nothing of links (EMFILE here) counts as a walk through a link: forty worktrees of real folders refuse then.
func TestDenyWriteSearchLinkBudgetCountsWhatAWalkCosts(t *testing.T) {
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	dangling := func(t *testing.T, worktrees int) *fixture {
		t.Helper()
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}
		const depth = 128
		deepChain(t, filepath.Join(work, "deep"), depth)
		target := "../deep" + strings.Repeat("/d", depth) + "/missing"
		loopWorktrees(t, f, work, worktrees, func(i int) string { return "l" + strconv.Itoa(i) })
		for i := 0; i < worktrees; i++ {
			for v := 0; v < 2*maxHooksValues; v++ {
				if err := os.Symlink(target, filepath.Join(work, "r"+strconv.Itoa(i), "l"+strconv.Itoa(v))); err != nil {
					t.Fatal(err)
				}
			}
		}
		return f
	}
	overBudget := func(ds []Diagnostic) bool {
		return slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.IsError() && strings.Contains(d.Message, "walks through a symlink")
		})
	}
	contract := head + "fs:\n  write: [\"work/\"]\n"
	t.Run("placements of links leading nowhere, past the budget", func(t *testing.T) {
		f := dangling(t, 8)
		if rt, ds, err := Compile(f.load(contract), f.machine, f.opts()...); err == nil || rt != nil || !overBudget(ds) {
			t.Fatalf("128 placements of about 130 reads each compiled (table %v, error %v): want the budget's refusal\n%s", rt != nil, err, render(ds))
		}
	})
	t.Run("placements of links leading nowhere, within it", func(t *testing.T) {
		f := dangling(t, 2)
		if _, ds, err := Compile(f.load(contract), f.machine, f.opts()...); err != nil {
			t.Fatalf("32 placements refuse the compile: %v\n%s", err, render(ds))
		}
	})
	t.Run("write entries declared through a linked folder", func(t *testing.T) {
		f := newFixture(t)
		realDir := filepath.Join(f.project, "real")
		var linked, direct []string
		for i := 0; i < 18; i++ {
			if err := os.MkdirAll(filepath.Join(realDir, "w"+strconv.Itoa(i)), 0o755); err != nil {
				t.Fatal(err)
			}
			linked = append(linked, strconv.Quote("linkdir/w"+strconv.Itoa(i)+"/"))
			direct = append(direct, strconv.Quote("real/w"+strconv.Itoa(i)+"/"))
		}
		if err := os.Symlink("real", filepath.Join(f.project, "linkdir")); err != nil {
			t.Fatal(err)
		}
		rt, ds, err := Compile(f.load(head+"fs:\n  write: ["+strings.Join(linked, ", ")+"]\n"), f.machine, f.opts()...)
		if err != nil {
			t.Fatalf("18 write entries spelled through one linked folder refuse the compile: %v\n%s", err, render(ds))
		}
		want, _, err := Compile(f.load(head+"fs:\n  write: ["+strings.Join(direct, ", ")+"]\n"), f.machine, f.opts()...)
		if err != nil {
			t.Fatal(err)
		}
		if got, wantN := len(rt.DenyWrite), len(want.DenyWrite); got != wantN {
			t.Errorf("the linked spelling's set has %d targets, the real spelling's %d", got, wantN)
		}
	})
	t.Run("a question the kernel could not answer counts as a link", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		loopWorktrees(t, f, work, 40, func(i int) string { return "c" + strings.Repeat("/.", i) })
		for i := 0; i < 40; i++ {
			if err := os.Mkdir(filepath.Join(work, "r"+strconv.Itoa(i), "c"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		c := f.load(contract)
		if _, ds, err := Compile(c, f.machine, f.opts()...); err != nil {
			t.Fatalf("worktrees of real folders refuse the compile: %v\n%s", err, render(ds))
		}
		open := sysOpenat2
		t.Cleanup(func() { sysOpenat2 = open })
		sysOpenat2 = func(dirfd int, p string, how *unix.OpenHow) (int, error) {
			if how.Flags&unix.O_DIRECTORY == 0 { // meetsLink's question; ReadPlaceLink asks for a directory
				return -1, unix.EMFILE
			}
			return open(dirfd, p, how)
		}
		if rt, ds, err := Compile(c, f.machine, f.opts()...); err == nil || rt != nil || !overBudget(ds) {
			t.Fatalf("with every question failing EMFILE the walks were counted as no link (table %v, error %v)\n%s", rt != nil, err, render(ds))
		}
	})
}

// TestDenyWriteSearchLinkBudgetCountsHomeValues: core.hooksPath values under a home directory that is a link to a
// folder deeper than its spelling. Values that leave the home with ".." are taken from where the home leads, as git
// takes them: those that reach nothing there hold nothing, and seventeen worktrees of sixteen that reach links refuse
// the compile; as many values beneath the home with no link but the home's own compile; and seventeen worktrees of
// sixteen long values beneath the home through links refuse.
func TestDenyWriteSearchLinkBudgetCountsHomeValues(t *testing.T) {
	t.Parallel()
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"
	const worktrees = maxSearchLinks/(2*maxHooksValues) + 1 // one worktree past the budget
	overBudget := func(ds []Diagnostic) bool {
		return slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.IsError() && strings.Contains(d.Message, "walks through a symlink")
		})
	}
	// plant makes the home a link at <root>/h to realHome, and the worktrees' values value(i); it returns the folder
	// work/c<i>, links each, lead to, each through the link <root>/tl, so each walk through one is charged (a link whose
	// text leads through no other link costs its text alone, lastLinkOnly).
	plant := func(t *testing.T, f *fixture, realHome string, value func(i int) string) (home, target string) {
		t.Helper()
		if err := os.MkdirAll(realHome, 0o755); err != nil {
			t.Fatal(err)
		}
		home = filepath.Join(f.root, "h")
		mustSymlink(t, realHome, home)
		work := filepath.Join(f.project, "work")
		target = filepath.Join(f.root, "target")
		if err := os.MkdirAll(target, 0o755); err != nil {
			t.Fatal(err)
		}
		tl := filepath.Join(f.root, "tl")
		mustSymlink(t, target, tl)
		loopWorktrees(t, f, work, worktrees, value)
		for i := 0; i < 2*maxHooksValues; i++ {
			mustSymlink(t, tl, filepath.Join(work, "c"+strconv.Itoa(i)))
		}
		return home, target
	}
	t.Run("values that leave a linked home", func(t *testing.T) {
		f := newFixture(t)
		// From <root>/x/y/h, ~/../project/work/c<i> is <root>/x/y/project/work/c<i>, which is not there: git reaches
		// nothing, so nothing is walked through the links, held or counted.
		home, target := plant(t, f, filepath.Join(f.root, "x", "y", "h"), func(i int) string { return "~/../project/work/c" + strconv.Itoa(i) })
		rt, ds, err := Compile(f.load(contract), f.machine, f.opts(WithHome(home))...)
		if err != nil {
			t.Fatalf("values git reaches nothing through refuse the compile: %v\n%s", err, render(ds))
		}
		if slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return r.Resolved == target }) {
			t.Errorf("values whose walk from the home's real folder reaches nothing were walked through the links: %v", denyWritePaths(rt))
		}
	})
	t.Run("values that leave a linked home and reach the links", func(t *testing.T) {
		// From <root>/x/y/h, ~/../../../project/work/c<i> is work/c<i>: each is walked through its link, and counted.
		f := newFixture(t)
		home, _ := plant(t, f, filepath.Join(f.root, "x", "y", "h"), func(i int) string { return "~/../../../project/work/c" + strconv.Itoa(i) })
		if rt, ds, err := Compile(f.load(contract), f.machine, f.opts(WithHome(home))...); err == nil || rt != nil || !overBudget(ds) {
			t.Fatalf("%d walks through links from a linked home compiled (table %v, error %v)\n%s", worktrees*2*maxHooksValues, rt != nil, err, render(ds))
		}
	})
	t.Run("values beneath a linked home", func(t *testing.T) {
		f := newFixture(t)
		home, _ := plant(t, f, filepath.Join(f.root, "x", "y", "h"), func(i int) string { return "~/hooks" + strconv.Itoa(i) })
		if _, ds, err := Compile(f.load(contract), f.machine, f.opts(WithHome(home))...); err != nil {
			t.Fatalf("values beneath the home, whose only link is the home's own, refuse the compile: %v\n%s", err, render(ds))
		}
	})
	t.Run("long values beneath a linked home", func(t *testing.T) {
		f := newFixture(t)
		realHome := filepath.Join(f.root, "x", strings.Repeat("p", 200), "h")
		if err := os.MkdirAll(filepath.Dir(realHome), 0o755); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(f.root, "h")
		levels := (unix.PathMax - 8 - len(home)) / 2
		deep := strings.TrimSuffix(strings.Repeat("d/", levels), "/")
		deepChain(t, realHome, levels)
		mustSymlink(t, realHome, home)
		target := filepath.Join(f.root, "target")
		if err := os.Mkdir(target, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2*maxHooksValues; i++ {
			mustSymlink(t, target, home+"/"+deep+"/c"+strconv.Itoa(i))
		}
		if spelled, real := len(home+"/"+deep+"/c15"), len(realHome+"/"+deep+"/c15"); spelled >= unix.PathMax || real < unix.PathMax {
			t.Fatalf("the values are %d bytes from the home's spelling and %d from where it leads: want under and past PATH_MAX", spelled, real)
		}
		loopWorktrees(t, f, filepath.Join(f.project, "work"), worktrees, func(i int) string { return "~/" + deep + "/c" + strconv.Itoa(i) })
		if rt, ds, err := Compile(f.load(contract), f.machine, f.opts(WithHome(home))...); err == nil || rt != nil || !overBudget(ds) {
			t.Fatalf("%d walks through links compiled (table %v, error %v)\n%s", worktrees*2*maxHooksValues, rt != nil, err, render(ds))
		}
	})
}

// TestDenyWriteSearchLinkBudgetGlobalHooks: an absolute core.hooksPath in the global config names one path whatever
// the repository, so it is probed once, not once a repository: one spelled through a link of the operator's (outside
// every write entry) costs the link budget nothing per repository, and 300 repositories beneath the write entry
// compile.
func TestDenyWriteSearchLinkBudgetGlobalHooks(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	opt := filepath.Join(f.root, "opt", "hooks")
	if err := os.MkdirAll(opt, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(f.root, "opt"), filepath.Join(f.root, "ol"))
	f.file(filepath.Join(f.home, ".gitconfig"), "[core]\n\thooksPath = "+filepath.Join(f.root, "ol", "hooks")+"\n", 0o644)
	for i := 0; i < 300; i++ {
		gitRepo(t, f, filepath.Join(f.project, "work", "r"+strconv.Itoa(i)))
	}
	if _, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"), f.machine, f.opts()...); err != nil {
		t.Fatalf("300 repositories under an absolute global core.hooksPath through the operator's link refuse the compile: %v\n%s", err, render(ds))
	}
}

// TestDenyWriteSearchLinkBudgetCountsGitLinks: three hundred folders whose .git is a symlink with a long text that
// leads through a link of theirs refuse the compile: each walk through the .git link is charged to the link budget.
func TestDenyWriteSearchLinkBudgetCountsGitLinks(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	target := filepath.Join(work, "t")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	text := "c/" + strings.Repeat("./", unix.PathMax/2-2) // 2 bytes under what a link can hold: joined to any folder it is past PATH_MAX
	for i := 0; i < 300; i++ {
		d := filepath.Join(work, "d"+strconv.Itoa(i))
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		mustSymlink(t, "../t", filepath.Join(d, "c"))
		mustSymlink(t, text, filepath.Join(d, ".git"))
	}
	if len(work+"/d0/"+text) < unix.PathMax {
		t.Fatalf("the joined text is %d bytes, want past PATH_MAX", len(work+"/d0/"+text))
	}
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"), f.machine, f.opts()...)
	if err == nil || rt != nil || !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.IsError() && strings.Contains(d.Message, "walks through a symlink")
	}) {
		t.Fatalf("300 .git links walked through a link of their own compiled (table %v, error %v)\n%s", rt != nil, err, render(ds))
	}
}

// TestTheEnvScansRefusalSaysWhatClearsIt: the .env scan's refusal comes back at every compile until what slows the
// scan is gone, so its words must name what ends it. Forty .env files are planted in a folder of the project, as an
// agent that writes there can, and the scan's clock runs out a few checks past what the project alone needs. The
// refusal says to remove them and where they are. Naming them in fs.deny_read does not end it (the scan lists and
// resolves every one whatever the contract names), and the refusal does not say it would. The advice followed, the
// planted folder removed, the same contract compiles under the same clock, with the project's own .env refused.
func TestTheEnvScansRefusalSaysWhatClearsIt(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	f := newFixture(t)
	own := filepath.Join(f.project, ".env")
	f.file(own, "SECRET=1", 0o600)
	alone := &scanClock{Scan: scanEnv, Checks: -1}
	f.compile(f.load(head), alone.option())

	planted := filepath.Join(f.project, "cache")
	if err := os.Mkdir(planted, 0o755); err != nil {
		t.Fatal(err)
	}
	named := "fs:\n  deny_read:\n"
	for i := 0; i < 40; i++ {
		f.file(filepath.Join(planted, ".env."+strconv.Itoa(i)), "", 0o600)
		named += "    - \"cache/.env." + strconv.Itoa(i) + "\"\n"
	}
	refusal := func(contract string) *Diagnostic {
		t.Helper()
		clock := &scanClock{Scan: scanEnv, Checks: alone.Readings + 5}
		rt, ds, err := Compile(f.load(contract), f.machine, f.opts(clock.option())...)
		for i := range ds {
			if ds[i].IsError() && strings.Contains(ds[i].Message, "the built-in deny_read scan for .env files") {
				if err == nil || rt != nil {
					t.Fatalf("a refusal beside a table: %v", err)
				}
				return &ds[i]
			}
		}
		if err != nil {
			t.Fatalf("compile: %v\n%s", err, render(ds))
		}
		if findFS(rt, FSDenyRead, own) == nil {
			t.Fatal("the compile is whole and the project's own .env is not refused")
		}
		return nil
	}
	d := refusal(head)
	if d == nil {
		t.Fatal("forty planted .env files past the clock's checks did not refuse the compile: the test holds nothing")
	}
	for _, want := range []string{"remove", f.project, "every compile", "does not end it"} {
		if !strings.Contains(d.Fix, want) {
			t.Errorf("the refusal's advice does not say %q:\n%s", want, d.Fix)
		}
	}
	if refusal(head+named) == nil {
		t.Fatal("naming the planted files in fs.deny_read ended the refusal: the advice may say so now, and this test is out of date")
	}
	if strings.Contains(d.Fix, "name the .env files in fs.deny_read") {
		t.Errorf("the refusal advises naming the files in fs.deny_read, which does not end it:\n%s", d.Fix)
	}
	if err := os.RemoveAll(planted); err != nil {
		t.Fatal(err)
	}
	if d := refusal(head); d != nil {
		t.Errorf("the planted files are removed, as the refusal advised, and the compile is still refused: %s", d.Message)
	}
}
