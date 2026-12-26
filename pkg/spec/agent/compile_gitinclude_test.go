// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestGitConfigIncludesParse pins what the search reads of a config's includes: include.path and
// includeIf.<condition>.path, whatever the condition, in the order written, and nothing of another section's path.
func TestGitConfigIncludesParse(t *testing.T) {
	for _, tc := range []struct {
		config string
		want   []string
	}{
		{"[include]\n\tpath = a\n", []string{"a"}},
		{"[Include]\nPATH=\"b c\"\n", []string{"b c"}},
		{"[includeIf \"gitdir:~/work/\"]\n\tpath = c\n", []string{"c"}},
		{"[includeIf \"onbranch:x]y\"]\n\tpath = d\n", []string{"d"}},
		{"[includeif.hasconfig:remote.*.url:x]\n\tpath = e\n", []string{"e"}},
		{"[include] path = f\n[core]\n\thooksPath = h\n[include]\n\tpath = g\n", []string{"f", "g"}},
		{"[core]\n\tpath = no\n[remote \"include\"]\n\tpath = no\n", nil},
		{"# [include]\n\tpath = no\n", nil},
	} {
		if got := parseGitConfig([]byte(tc.config)).includes; !slices.Equal(got, tc.want) {
			t.Errorf("%q: includes %q, want %q", tc.config, got, tc.want)
		}
	}
	if got := parseGitConfig([]byte("[include]\n\tpath = f\n[core]\n\thooksPath = h\n")).hooks; !slices.Equal(got, []string{"h"}) {
		t.Errorf("hooks %q beside an include, want [h]", got)
	}
}

// TestDenyWriteFollowsIncludedConfigs: git reads every key of a file a config includes (include.path,
// includeIf.<condition>.path) as if it were in the including file, a relative path taken from that file's folder and
// "~/" from the home directory. Each included file beneath a write entry is held as a git config, one not there yet by
// its name, and the hooks folder a core.hooksPath in it names is held as one in the config itself would be: from a
// repository's config, through a chain of includes, whatever an includeIf's condition, from the global config, and
// round a cycle, which ends.
func TestDenyWriteFollowsIncludedConfigs(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: ["
	type want struct{ there, missing []string }
	for _, c := range []struct {
		name   string
		writes string
		plant  func(t *testing.T, f *fixture) want
	}{
		{"a file of the worktree the config includes", `"work/"`, func(t *testing.T, f *fixture) want {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			f.file(filepath.Join(r, ".git", "config"), "[core]\n[include]\n\tpath = ../.gitconfig\n", 0o644)
			f.file(filepath.Join(r, ".gitconfig"), "[core]\n\thooksPath = .githooks\n", 0o644)
			mkdir(t, filepath.Join(r, ".githooks"))
			return want{there: []string{filepath.Join(r, ".gitconfig"), filepath.Join(r, ".githooks")}}
		}},
		{"an included file not there yet", `"work/"`, func(t *testing.T, f *fixture) want {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			f.file(filepath.Join(r, ".git", "config"), "[include]\n\tpath = ../.gitconfig\n", 0o644)
			return want{missing: []string{filepath.Join(r, ".gitconfig")}}
		}},
		{"an includeIf whose condition does not hold", `"work/"`, func(t *testing.T, f *fixture) want {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			f.file(filepath.Join(r, ".git", "config"), "[includeIf \"gitdir:/nowhere/\"]\n\tpath = ../inc\n", 0o644)
			f.file(filepath.Join(r, "inc"), "[core]\n\thooksPath = hooks2\n", 0o644)
			mkdir(t, filepath.Join(r, "hooks2"))
			return want{there: []string{filepath.Join(r, "inc"), filepath.Join(r, "hooks2")}}
		}},
		{"a chain of includes, each from its own folder", `"work/"`, func(t *testing.T, f *fixture) want {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			mkdir(t, filepath.Join(r, "conf", "more"))
			f.file(filepath.Join(r, ".git", "config"), "[include]\n\tpath = ../conf/a.inc\n", 0o644)
			f.file(filepath.Join(r, "conf", "a.inc"), "[include]\n\tpath = more/b.inc\n", 0o644)
			f.file(filepath.Join(r, "conf", "more", "b.inc"), "[core]\n\thooksPath = .h\n", 0o644)
			mkdir(t, filepath.Join(r, ".h"))
			return want{there: []string{filepath.Join(r, "conf", "a.inc"), filepath.Join(r, "conf", "more", "b.inc"), filepath.Join(r, ".h")}}
		}},
		{"includes that include each other", `"work/"`, func(t *testing.T, f *fixture) want {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			f.file(filepath.Join(r, ".git", "config"), "[include]\n\tpath = ../a.inc\n", 0o644)
			f.file(filepath.Join(r, "a.inc"), "[include]\n\tpath = b.inc\n", 0o644)
			f.file(filepath.Join(r, "b.inc"), "[include]\n\tpath = a.inc\n[core]\n\thooksPath = .h\n", 0o644)
			mkdir(t, filepath.Join(r, ".h"))
			return want{there: []string{filepath.Join(r, "a.inc"), filepath.Join(r, "b.inc"), filepath.Join(r, ".h")}}
		}},
		{"git's ten levels of includes", `"work/"`, func(t *testing.T, f *fixture) want {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			f.file(filepath.Join(r, ".git", "config"), "[include]\n\tpath = ../i1\n", 0o644)
			var w want
			for i := 1; i <= maxIncludeDepth; i++ {
				body := "[include]\n\tpath = i" + strconv.Itoa(i+1) + "\n"
				if i == maxIncludeDepth {
					body = "[core]\n\thooksPath = .deep\n"
				}
				f.file(filepath.Join(r, "i"+strconv.Itoa(i)), body, 0o644)
				w.there = append(w.there, filepath.Join(r, "i"+strconv.Itoa(i)))
			}
			mkdir(t, filepath.Join(r, ".deep"))
			w.there = append(w.there, filepath.Join(r, ".deep"))
			return w
		}},
		{"a ~/ include of a repository's config", `"work/", "~/dots/"`, func(t *testing.T, f *fixture) want {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			dots := filepath.Join(f.home, "dots")
			mkdir(t, dots)
			f.file(filepath.Join(r, ".git", "config"), "[include]\n\tpath = ~/dots/git.inc\n", 0o644)
			return want{missing: []string{filepath.Join(dots, "git.inc")}}
		}},
		{"the global config's include", `"~/dots/"`, func(t *testing.T, f *fixture) want {
			dots := filepath.Join(f.home, "dots")
			mkdir(t, filepath.Join(dots, "hooks"))
			f.file(filepath.Join(f.home, ".gitconfig"), "[include]\n\tpath = dots/gitconfig.local\n", 0o644)
			f.file(filepath.Join(dots, "gitconfig.local"), "[core]\n\thooksPath = ~/dots/hooks\n", 0o644)
			return want{there: []string{filepath.Join(dots, "gitconfig.local"), filepath.Join(dots, "hooks")}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			w := c.plant(t, f)
			rt, ds := f.compile(f.load(head + c.writes + "]\n"))
			for _, p := range w.there {
				if !slices.Contains(denyWritePaths(rt), p) {
					t.Errorf("%s is not in the set: %v\n%s", p, denyWritePaths(rt), render(ds))
				}
			}
			for _, p := range w.missing {
				if !slices.Contains(missingPaths(rt), p) {
					t.Errorf("%s is not held while not there: %v\n%s", p, missingPaths(rt), render(ds))
				}
			}
			for _, p := range slices.Concat(w.there, w.missing) {
				if fi, err := os.Stat(p); err == nil && fi.IsDir() {
					continue // a hooks folder: TestDenyWriteHooksPath holds what lies in one
				}
				for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
					if got := rt.Evaluate(Action{Kind: ActionFSWrite, Path: p}, tier); got.Verdict != VerdictRefused {
						t.Errorf("%s: a write of the included file %s: %+v, want it refused", tier, p, got)
					}
				}
			}
		})
	}
}

// TestDenyWriteHoldsAGitWhereThePersonRunsGit: a write entry whose root lies inside a repository, and the working folder
// of the run where it lies in one, hold the name .git while nothing is there: making it (a folder, a file, a link) is
// refused in every column, and the folder's other names stay writable. A write entry that lies in no repository holds
// nothing of the kind, so git init there is the agent's.
func TestDenyWriteHoldsAGitWhereThePersonRunsGit(t *testing.T) {
	const head = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: ["
	tiers := []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM}
	held := func(t *testing.T, rt *RuleTable, dir string, want bool) {
		t.Helper()
		dot := filepath.Join(dir, ".git")
		for _, tier := range tiers {
			for _, a := range []Action{{Kind: ActionFSMkdir, Path: dot}, {Kind: ActionFSWrite, Path: dot},
				{Kind: ActionFSLink, Path: filepath.Join(dir, "x"), DestPath: dot}} {
				if got := rt.Evaluate(a, tier); (got.Verdict == VerdictRefused) != want {
					t.Errorf("%s: %s of %s: %+v, want refused %v", tier, a.Kind, dot, got, want)
				}
			}
			if got := rt.Evaluate(Action{Kind: ActionFSMkdir, Path: filepath.Join(dir, "src")}, tier); got.Verdict == VerdictRefused {
				t.Errorf("%s: a folder beside .git is refused: %+v", tier, got)
			}
		}
	}
	t.Run("a write entry inside a repository", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		gitRepo(t, f, work)
		mkdir(t, filepath.Join(work, "sub"))
		rt, _ := f.compile(f.load(head + "\"work/sub/\"]\n"))
		held(t, rt, filepath.Join(work, "sub"), true)
	})
	t.Run("the working folder inside a repository", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		gitRepo(t, f, work)
		pkg := filepath.Join(work, "pkg")
		mkdir(t, pkg)
		rt, _ := f.compile(f.load(head+strconv.Quote(work+"/")+"]\n"), WithCwd(pkg)) // a relative entry is the working folder's
		held(t, rt, pkg, true)
	})
	t.Run("a write entry in no repository", func(t *testing.T) {
		f := newFixture(t)
		fresh := filepath.Join(f.project, "fresh")
		mkdir(t, fresh)
		rt, _ := f.compile(f.load(head + "\"fresh/\"]\n"))
		held(t, rt, fresh, false)
	})
}

// TestDenyWriteGlobalIncludesLinkBudget: the files the global configs include are read before any write entry's search,
// and a walk past the link budget there refuses the compile as it does in any entry's search: a file beneath a write
// entry that the global config includes, whose include values each walk a link before their "..", passes the budget.
func TestDenyWriteGlobalIncludesLinkBudget(t *testing.T) {
	f := newFixture(t)
	dots := filepath.Join(f.home, "dots")
	mkdir(t, filepath.Join(dots, "real"))
	mustSymlink(t, filepath.Join(dots, "real"), filepath.Join(dots, "l"))
	var b strings.Builder
	for i := 0; i <= maxSearchLinks; i++ {
		b.WriteString("[include]\n\tpath = l/x" + strconv.Itoa(i) + "/../inc" + strconv.Itoa(i) + "\n")
	}
	b.WriteString("[include]\n\tpath = last.inc\n")
	f.file(filepath.Join(dots, "gitconfig.local"), b.String(), 0o644)
	f.file(filepath.Join(f.home, ".gitconfig"), "[include]\n\tpath = dots/gitconfig.local\n", 0o644)
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"~/dots/\"]\n"), f.machine, f.opts()...)
	if err == nil || rt != nil || !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.IsError() && strings.Contains(d.Message, "walks through a symlink")
	}) {
		t.Fatalf("%d include values, each through a link, in a file the global config includes compiled (table %v, error %v)\n%s",
			maxSearchLinks+1, rt != nil, err, render(ds))
	}
}

// TestGitInstallPrefixValuesAreNoted: git expands a value that starts with "%(prefix)/" from its own install prefix,
// which compile does not know, so a core.hooksPath or include.path spelled so is named in the entry's warning as a value
// compile could not place, and no folder named "%(prefix)" in the worktree is taken for it.
func TestGitInstallPrefixValuesAreNoted(t *testing.T) {
	f := newFixture(t)
	r := filepath.Join(f.project, "work", "r")
	gitRepo(t, f, r)
	f.file(filepath.Join(r, ".git", "config"), "[core]\n\thooksPath = %(prefix)/share/hooks\n[include]\n\tpath = %(prefix)/etc/inc\n", 0o644)
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
	for _, key := range []string{`core.hooksPath "%(prefix)/share/hooks"`, `include.path "%(prefix)/etc/inc"`} {
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return strings.Contains(d.Message, key) && strings.Contains(d.Message, "git's install prefix")
		}) {
			t.Errorf("no warning names %s as a value compile does not place:\n%s", key, render(ds))
		}
	}
	for _, p := range slices.Concat(denyWritePaths(rt), missingPaths(rt)) {
		if strings.Contains(p, "%(prefix)") {
			t.Errorf("%s, a literal %%(prefix) folder, is in the set", p)
		}
	}
}

// TestIncludedConfigMagicLinkRefuses: an included config's values go through the same check as the config's own
// (TestMagicLinkValueRefuses): a core.hooksPath in an included file, and an include path, whose walk passes a link of
// the process walking it refuse the compile, naming the file that holds the value and the value.
func TestIncludedConfigMagicLinkRefuses(t *testing.T) {
	const writeWork = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"
	for _, c := range []struct {
		name  string
		plant func(t *testing.T, f *fixture) (file, value string)
	}{
		{"a core.hooksPath in an included file", func(t *testing.T, f *fixture) (string, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			mkdir(t, filepath.Join(r, ".githooks"))
			f.file(filepath.Join(r, ".git", "config"), "[include]\n\tpath = ../inc\n", 0o644)
			inc := filepath.Join(r, "inc")
			f.file(inc, "[core]\n\thooksPath = /proc/self/cwd/.githooks\n", 0o644)
			return inc, "/proc/self/cwd/.githooks"
		}},
		{"an include path", func(t *testing.T, f *fixture) (string, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			cfg := filepath.Join(r, ".git", "config")
			f.file(cfg, "[include]\n\tpath = /proc/self/cwd/inc\n", 0o644)
			return cfg, "/proc/self/cwd/inc"
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			contract := f.load(writeWork)
			file, value := c.plant(t, f)
			rt, ds, err := Compile(contract, f.machine, f.opts()...)
			refused := slices.ContainsFunc(ds, func(d Diagnostic) bool {
				return d.IsError() && strings.Contains(d.Message, strconv.Quote(file)) && strings.Contains(d.Message, strconv.Quote(value)) &&
					strings.Contains(d.Message, "not compiled")
			})
			if err == nil || rt != nil || !refused {
				t.Fatalf("%s holds %q, a value through a link of the process that reads it, and the compile gave a table (%v, error %v)\n%s",
					file, value, rt != nil, err, render(ds))
			}
		})
	}
}
