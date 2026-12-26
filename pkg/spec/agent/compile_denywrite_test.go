// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// gitRepo lays out a non-bare repository's .git directory under dir.
func gitRepo(t *testing.T, f *fixture, dir string) {
	t.Helper()
	for _, d := range []string{"objects", "refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(dir, ".git", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.file(filepath.Join(dir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644)
	f.file(filepath.Join(dir, ".git", "config"), "[core]\n", 0o644)
}

// denyWritePaths is the built-in targets that are there, sorted: the search's finds. A target not there yet, held by
// its name (FSRule.Missing, ADR 0177), is missingPaths'.
func denyWritePaths(rt *RuleTable) []string {
	var out []string
	for _, r := range ordinaryDenyWriteRows(rt) {
		if !r.Missing {
			out = append(out, r.Path)
		}
	}
	slices.Sort(out)
	return out
}

// presentDenyWriteRows is ordinaryDenyWriteRows less the targets not there yet, which have no warning of their own
// (targetSet.warnMissing).
func presentDenyWriteRows(rt *RuleTable) []FSRule {
	var rows []FSRule
	for _, r := range ordinaryDenyWriteRows(rt) {
		if !r.Missing {
			rows = append(rows, r)
		}
	}
	return rows
}

// missingPaths is the built-in targets not there yet, held by name, sorted.
func missingPaths(rt *RuleTable) []string {
	var out []string
	for _, r := range ordinaryDenyWriteRows(rt) {
		if r.Missing {
			out = append(out, r.Path)
		}
	}
	slices.Sort(out)
	return out
}

// TestBuiltInDenyWriteSet: a write entry that is a repository's root reaches its git hooks and
// config, the harness settings and a shell startup file at its root, and a home dotfile that links into it;
// each is in the built-in deny_write set, unenforced and built in, kept out of rt.FS, and named in an
// unenforced warning of its own at the write entry (ADR 0041 D1 (a), as deny_read names each entry Landlock
// cannot hold). Evaluate answers refused, under the target's rule, for a write to one in each enforcing tier's
// model. By default (fs.assurance best-effort) a tier with no kernel decision plane runs the table with the
// supervisor's best-effort refusal, which the warning and the printed table say.
func TestBuiltInDenyWriteSet(t *testing.T) {
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	gitRepo(t, f, work)
	if err := os.MkdirAll(filepath.Join(work, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.file(filepath.Join(work, ".claude", "settings.json"), "{}", 0o644)
	f.file(filepath.Join(work, ".mcp.json"), "{}", 0o644)
	f.file(filepath.Join(work, ".bashrc"), "", 0o644)
	f.file(filepath.Join(work, "gitconfig"), "[user]\n", 0o644)
	if err := os.Symlink(filepath.Join(work, "gitconfig"), filepath.Join(f.home, ".gitconfig")); err != nil {
		t.Fatal(err)
	}

	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
	want := []string{
		filepath.Join(f.home, ".gitconfig"),
		filepath.Join(work, ".bashrc"), filepath.Join(work, ".claude"),
		filepath.Join(work, ".git", "config"), filepath.Join(work, ".git", "hooks"), filepath.Join(work, ".mcp.json"),
	}
	slices.Sort(want)
	if got := denyWritePaths(rt); !slices.Equal(got, want) {
		t.Fatalf("deny_write set %v\nwant %v", got, want)
	}
	for _, r := range ordinaryDenyWriteRows(rt) {
		if r.Kind != FSDenyWrite || !r.BuiltIn || !r.Unenforced || r.RuleName() != "fs.deny_write["+r.Path+"]" {
			t.Errorf("%+v: want a built-in, unenforced deny_write rule named after its path", r)
		}
	}
	if r := ordinaryDenyWriteRows(rt)[slices.IndexFunc(ordinaryDenyWriteRows(rt), func(r FSRule) bool { return strings.HasSuffix(r.Path, ".gitconfig") })]; r.Resolved != filepath.Join(work, "gitconfig") {
		t.Errorf("a home dotfile is governed where it resolves: %+v", r)
	}
	for _, r := range rt.FS {
		if r.Kind == FSDenyWrite {
			t.Errorf("the set must stay out of rt.FS, which every enforcing component walks: %+v", r)
		}
	}
	var warned []Diagnostic
	for _, d := range ds {
		if d.Code == CodeUnenforced && strings.Contains(d.Message, "deny_write") {
			warned = append(warned, d)
		}
	}
	if len(warned) != len(presentDenyWriteRows(rt)) {
		t.Fatalf("want one warning per target (%d), have %d:\n%s", len(presentDenyWriteRows(rt)), len(warned), render(ds))
	}
	for _, r := range presentDenyWriteRows(rt) {
		i := slices.IndexFunc(warned, func(d Diagnostic) bool { return strings.Contains(d.Message, r.RuleName()) })
		if i < 0 || warned[i].Line == 0 || warned[i].IsError() || !strings.Contains(warned[i].Message, "best effort") ||
			!strings.Contains(warned[i].Message, BestEffortDenyWrite) || !strings.Contains(warned[i].Fix, "fs.assurance: kernel") {
			t.Errorf("%s: want a positioned best-effort warning of its own naming %s and the fs.assurance fix:\n%s",
				r.RuleName(), BestEffortDenyWrite, render(ds))
		}
	}
	if !strings.Contains(render(ds), filepath.Join(work, ".git", "hooks")+" (git hooks)") {
		t.Errorf("the warnings must say what each target is:\n%s", render(ds))
	}
	if rt.FilesystemAssurance() != FSAssuranceBestEffort {
		t.Errorf("fs assurance %q, want the default %q", rt.FilesystemAssurance(), FSAssuranceBestEffort)
	}
	hook := filepath.Join(work, ".git", "hooks", "pre-commit")
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup} {
		got := rt.Evaluate(Action{Kind: ActionFSWrite, Path: hook}, tier)
		if got.Verdict != VerdictRefused || got.Rule != "fs.deny_write["+filepath.Join(work, ".git", "hooks")+"]" {
			t.Errorf("%s: %+v: the enforcing policy refuses a hook write beneath a write entry; unsupported launch must refuse preparation", tier, got)
		}
	}
	var buf bytes.Buffer
	if err := PrintRuleTable(&buf, rt); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "deny_write") || !strings.Contains(buf.String(), "best-effort(supervisor; landlock: parent writable)") ||
		strings.Contains(buf.String(), "kernel-plane-required") || strings.Contains(buf.String(), "assurance kernel") {
		t.Errorf("compile's table must show the set:\n%s", buf.String())
	}
}

// TestBuiltInDenyWriteNames: the names are the set compile holds, each where the set looks for it. A repository that
// is the write entry and holds every name (a git directory's beneath its .git), with the home directory's names
// linking into it as a dotfiles repository's do, has each of them held and nothing else; and a caller that changes
// the list it was given changes no one else's.
func TestBuiltInDenyWriteNames(t *testing.T) {
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	gitRepo(t, f, work)
	for _, n := range BuiltInDenyWriteNames() {
		p := filepath.Join(work, n)
		if _, err := os.Lstat(p); err == nil {
			continue // .git/hooks and .git/config, which gitRepo made
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		f.file(p, "", 0o644)
	}
	for _, n := range slices.Concat(denyWriteInHome, denyWriteHomePlaces) {
		link := filepath.Join(f.home, n.name)
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(work, n.name), link); err != nil {
			t.Fatal(err)
		}
	}
	BuiltInDenyWriteNames()[0] = "changed by a caller"

	rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
	held := map[string]bool{}
	for _, r := range ordinaryDenyWriteRows(rt) {
		rel, err := filepath.Rel(work, r.Path)
		if err != nil || !filepath.IsLocal(rel) {
			rel, _ = filepath.Rel(f.home, r.Path)
		}
		held[filepath.ToSlash(rel)] = true
	}
	names := BuiltInDenyWriteNames()
	for _, n := range names {
		if !held[n] && n != ".git" {
			t.Errorf("BuiltInDenyWriteNames has %s, which compile does not hold: %v", n, denyWritePaths(rt))
		}
	}
	for n := range held {
		if !slices.Contains(names, n) {
			t.Errorf("compile holds %s, which BuiltInDenyWriteNames %v lacks", n, names)
		}
	}
	// .git is held where it is a file (or a symlink), which git reads to find the git directory; a .git directory,
	// which git writes on every commit, is not.
	if held[".git"] {
		t.Errorf("a .git directory is held whole: %v", denyWritePaths(rt))
	}
	wt := filepath.Join(f.project, "wt")
	if err := os.Mkdir(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	f.file(filepath.Join(wt, ".git"), "gitdir: "+filepath.Join(work, ".git")+"\n", 0o644)
	rt, _ = f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"wt/\"]\n"))
	if !slices.Contains(denyWritePaths(rt), filepath.Join(wt, ".git")) {
		t.Errorf("BuiltInDenyWriteNames has .git, and a .git file at a write entry's root is not held: %v", denyWritePaths(rt))
	}
}

// TestDenyWriteOptOut is R20's opt-out: naming a target in fs.write drops it from the set, and an entry
// inside a target keeps the target in the set; neither is reported as a redundant entry, which would tell
// the author to take the grant back.
func TestDenyWriteOptOut(t *testing.T) {
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	gitRepo(t, f, work)
	if err := os.MkdirAll(filepath.Join(work, ".claude", "commands"), 0o755); err != nil {
		t.Fatal(err)
	}
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\", \"work/.git/hooks\", \"work/.claude/commands\"]\n"))
	want := []string{filepath.Join(work, ".claude"), filepath.Join(work, ".git", "config")}
	if got := denyWritePaths(rt); !slices.Equal(got, want) {
		t.Fatalf("deny_write set %v, want %v", got, want)
	}
	if hasCode(ds, CodeRedundantRule) {
		t.Errorf("an entry that grants inside the set is not redundant:\n%s", render(ds))
	}
}

// TestDenyWriteGitLink: a repository whose .git is a symlink to its git directory is a repository like any other. Its
// git directory's hooks and config are in the set, whether the write entry is the repository or holds it.
func TestDenyWriteGitLink(t *testing.T) {
	for _, c := range []struct{ name, write, repo string }{
		{"the write entry is the repository", "work/repo/", "work/repo"},
		{"the repository lies beneath the write entry", "work/", "work/repo"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			// The git directory lies beneath a write entry of its own, deep in it.
			store := filepath.Join(f.project, "store", "a", "b", "c", "d", "e")
			gd := filepath.Join(store, "repo.git")
			gitRepo(t, f, filepath.Join(store, "tmp"))
			if err := os.Rename(filepath.Join(store, "tmp", ".git"), gd); err != nil {
				t.Fatal(err)
			}
			repo := filepath.Join(f.project, c.repo)
			if err := os.MkdirAll(repo, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(gd, filepath.Join(repo, ".git")); err != nil {
				t.Fatal(err)
			}
			rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"" + c.write + "\", \"store/\"]\n"))
			for _, want := range []string{filepath.Join(gd, "hooks"), filepath.Join(gd, "config")} {
				if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return r.Resolved == want }) {
					t.Errorf("%s is not in the set: %v\n%s", want, denyWritePaths(rt), render(ds))
				}
			}
		})
	}
}

// TestDenyWriteGitLinkLayouts: the layouts a .git symlink comes in. A checkout of the repo tool's, whose .git links to
// a git directory that shares its objects and hooks through links of their own: the git directory's config and hooks
// are held, the hooks link and the .git link at their own places. A .git link to a linked worktree's .git file, which
// git reads as that file: both are held, and the worktree's git directory's commondir. A repository nested in one whose
// .git is a link is searched as any other. And three hundred folders whose .git leads through a link refuse the
// compile, each walk charged to the link budget.
func TestDenyWriteGitLinkLayouts(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: ["
	mkdirs := func(t *testing.T, dirs ...string) {
		t.Helper()
		for _, d := range dirs {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	spelledThrough := func(rt *RuleTable, link, resolved string) bool {
		return slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool {
			return strings.HasPrefix(r.Path, link+"/") && r.Resolved == resolved
		})
	}
	t.Run("a repo tool checkout", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		gd := filepath.Join(work, ".repo", "projects", "p.git")
		objdir := filepath.Join(work, ".repo", "project-objects", "p.git")
		mkdirs(t, filepath.Join(gd, "refs"), filepath.Join(objdir, "objects"), filepath.Join(objdir, "hooks"), filepath.Join(work, "p"))
		f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
		f.file(filepath.Join(gd, "config"), "[core]\n", 0o644)
		mustSymlink(t, "../../project-objects/p.git/objects", filepath.Join(gd, "objects"))
		mustSymlink(t, "../../project-objects/p.git/hooks", filepath.Join(gd, "hooks"))
		dot := filepath.Join(work, "p", ".git")
		mustSymlink(t, "../.repo/projects/p.git", dot)
		rt, ds := f.compile(f.load(head + "\"work/\"]\n"))
		if !spelledThrough(rt, dot, filepath.Join(gd, "config")) || !spelledThrough(rt, dot, filepath.Join(objdir, "hooks")) {
			t.Errorf("the checkout's config and hooks are not held through its .git link: %v\n%s", denyWritePaths(rt), render(ds))
		}
		if !slices.Contains(denyWritePaths(rt), filepath.Join(gd, "hooks")) {
			t.Errorf("the git directory's hooks link is not held at its own place: %v", denyWritePaths(rt))
		}
		if slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return strings.HasPrefix(r.Resolved, filepath.Join(objdir, "objects")) }) {
			t.Errorf("the objects git writes on every commit are held: %v", denyWritePaths(rt))
		}
	})
	t.Run("a .git link to a worktree's .git file", func(t *testing.T) {
		f := newFixture(t)
		main := filepath.Join(f.project, "main")
		gitRepo(t, f, main)
		admin := filepath.Join(main, ".git", "worktrees", "wt")
		wt := filepath.Join(f.project, "work", "wt")
		mkdirs(t, admin, wt)
		f.file(filepath.Join(admin, "HEAD"), "ref: refs/heads/wt\n", 0o644)
		f.file(filepath.Join(admin, "commondir"), "../..\n", 0o644)
		f.file(filepath.Join(wt, ".git"), "gitdir: "+admin+"\n", 0o644)
		dot := filepath.Join(f.project, "work", "alias", ".git")
		mkdirs(t, filepath.Dir(dot))
		mustSymlink(t, filepath.Join(wt, ".git"), dot)
		rt, ds := f.compile(f.load(head + "\"work/\", \"main/\"]\n"))
		if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return r.Path == dot && r.Resolved == filepath.Join(wt, ".git") }) {
			t.Errorf("the .git link to a .git file is not held, with the file: %v\n%s", denyWritePaths(rt), render(ds))
		}
		if !slices.Contains(denyWritePaths(rt), filepath.Join(admin, "commondir")) {
			t.Errorf("the worktree's git directory, read through the link, is not taken up: %v", denyWritePaths(rt))
		}
	})
	t.Run("a repository nested in one whose .git is a link", func(t *testing.T) {
		f := newFixture(t)
		gd := filepath.Join(f.project, "store", "p.git")
		plantGitDir(t, f, gd, func(int) string { return "none" })
		outer := filepath.Join(f.project, "work", "p")
		mkdirs(t, outer)
		mustSymlink(t, gd, filepath.Join(outer, ".git"))
		inner := filepath.Join(outer, "vendor", "q")
		gitRepo(t, f, inner)
		rt, ds := f.compile(f.load(head + "\"work/\", \"store/\"]\n"))
		if !slices.Contains(denyWritePaths(rt), filepath.Join(inner, ".git", "hooks")) {
			t.Errorf("the repository nested in the linked one is not in the set: %v\n%s", denyWritePaths(rt), render(ds))
		}
	})
	t.Run(".git links through a link, past the budget", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		shared := filepath.Join(f.root, "shared")
		plantGitDir(t, f, filepath.Join(shared, "x.git"), func(int) string { return "none" })
		mkdirs(t, work)
		mustSymlink(t, shared, filepath.Join(work, "l"))
		for i := 0; i < 300; i++ {
			d := filepath.Join(work, "d"+strconv.Itoa(i))
			mkdirs(t, d)
			mustSymlink(t, "../l/x.git", filepath.Join(d, ".git"))
		}
		rt, ds, err := Compile(f.load(head+"\"work/\"]\n"), f.machine, f.opts()...)
		if err == nil || rt != nil || !slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.IsError() && strings.Contains(d.Message, "walks through a symlink")
		}) {
			t.Fatalf("300 .git links through a link compiled (table %v, error %v)\n%s", rt != nil, err, render(ds))
		}
	})
}

// TestDenyWritePointersGitReads: the files git reads to choose a repository's git directory and its common
// directory are in the set beside the hooks and config they lead to: a linked worktree's .git file and its git
// directory's commondir, a .git that is a symlink (held at its own place, by a spelling through it), and a commondir in
// a .git directory, whose common directory's hooks and config are then the repository's. The back-pointer a linked
// worktree's git directory keeps (gitdir), which git reads only to prune and repair, is not.
func TestDenyWritePointersGitReads(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: ["
	refused := func(t *testing.T, rt *RuleTable, kind ActionKind, p string) {
		t.Helper()
		if got := rt.Evaluate(Action{Kind: kind, Path: p}, backend.TierLandlock); got.Verdict != VerdictRefused {
			t.Errorf("%s of %s: %+v, want it refused", kind, p, got)
		}
	}
	t.Run("a linked worktree", func(t *testing.T) {
		f := newFixture(t)
		main := filepath.Join(f.project, "main")
		gitRepo(t, f, main)
		admin := filepath.Join(main, ".git", "worktrees", "wt")
		if err := os.MkdirAll(admin, 0o755); err != nil {
			t.Fatal(err)
		}
		wt := filepath.Join(f.project, "wt")
		if err := os.Mkdir(wt, 0o755); err != nil {
			t.Fatal(err)
		}
		f.file(filepath.Join(admin, "HEAD"), "ref: refs/heads/wt\n", 0o644)
		f.file(filepath.Join(admin, "commondir"), "../..\n", 0o644)
		f.file(filepath.Join(admin, "gitdir"), filepath.Join(wt, ".git")+"\n", 0o644)
		f.file(filepath.Join(wt, ".git"), "gitdir: "+admin+"\n", 0o644)
		rt, ds := f.compile(f.load(head + "\"wt/\", \"main/\"]\n"))
		for _, want := range []string{filepath.Join(wt, ".git"), filepath.Join(admin, "commondir")} {
			if !slices.Contains(denyWritePaths(rt), want) {
				t.Errorf("%s is not in the set: %v\n%s", want, denyWritePaths(rt), render(ds))
			}
		}
		if slices.Contains(denyWritePaths(rt), filepath.Join(admin, "gitdir")) {
			t.Errorf("the worktree's back-pointer, which git does not read to find its directory, is in the set")
		}
		refused(t, rt, ActionFSWrite, filepath.Join(wt, ".git"))
		refused(t, rt, ActionFSDelete, filepath.Join(wt, ".git"))
		refused(t, rt, ActionFSWrite, filepath.Join(admin, "commondir"))
	})
	t.Run("a commondir in a .git directory", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		gitRepo(t, f, work)
		// The common directory lies beneath the write entry, deep in it.
		cd := filepath.Join(work, "a", "b", "c", "d", "x", "c")
		plantGitDir(t, f, cd, func(int) string { return "none" })
		f.file(filepath.Join(work, ".git", "commondir"), "../a/b/c/d/x/c\n", 0o644)
		rt, ds := f.compile(f.load(head + "\"work/\"]\n"))
		for _, want := range []string{filepath.Join(work, ".git", "commondir"), filepath.Join(cd, "hooks"), filepath.Join(cd, "config")} {
			if !slices.Contains(denyWritePaths(rt), want) {
				t.Errorf("%s is not in the set: %v\n%s", want, denyWritePaths(rt), render(ds))
			}
		}
	})
	t.Run("a .git symlink", func(t *testing.T) {
		f := newFixture(t)
		store := filepath.Join(f.project, "store", "a", "b", "c", "d", "e")
		gd := filepath.Join(store, "repo.git")
		plantGitDir(t, f, gd, func(int) string { return "none" })
		repo := filepath.Join(f.project, "work", "repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		mustSymlink(t, gd, filepath.Join(repo, ".git"))
		rt, ds := f.compile(f.load(head + "\"work/\", \"store/\"]\n"))
		// A row spelled through the link: the plane keys each name on that spelling at its own inode, the link's too.
		if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool {
			return strings.HasPrefix(r.Path, filepath.Join(repo, ".git")+"/") && strings.HasPrefix(r.Resolved, gd+"/")
		}) {
			t.Errorf("no target is spelled through %s: %v\n%s", filepath.Join(repo, ".git"), denyWritePaths(rt), render(ds))
		}
		// The link is held by its name in the repository's folder: removing it, renaming it, and making that name again
		// (a folder, or a new link or file there) are refused in every column, and git's own writes into the git directory
		// stay the write entry's.
		dot := filepath.Join(repo, ".git")
		if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool {
			return slices.ContainsFunc(r.Names, func(n HeldName) bool { return n.Path == dot && !n.Missing })
		}) {
			t.Errorf("%s is no held name of any row: %+v", dot, rt.DenyWrite)
		}
		for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
			for _, a := range []Action{
				{Kind: ActionFSDelete, Path: dot},
				{Kind: ActionFSRename, Path: dot, DestPath: filepath.Join(repo, "old")},
				{Kind: ActionFSRename, Path: filepath.Join(repo, "x"), DestPath: dot},
				{Kind: ActionFSMkdir, Path: dot},
				{Kind: ActionFSLink, Path: filepath.Join(repo, "x"), DestPath: dot},
			} {
				if got := rt.Evaluate(a, tier); got.Verdict != VerdictRefused {
					t.Errorf("%s: %s of %s (to %s): %+v, want it refused", tier, a.Kind, a.Path, a.DestPath, got)
				}
			}
			for _, p := range []string{filepath.Join(gd, "objects", "ab"), filepath.Join(gd, "index"), filepath.Join(repo, "main.go")} {
				if got := rt.Evaluate(Action{Kind: ActionFSWrite, Path: p}, tier); got.Verdict == VerdictRefused {
					t.Errorf("%s: a write of %s, which git or the agent makes, is refused: %+v", tier, p, got)
				}
			}
		}
	})
	t.Run("a .git symlink to a git directory that holds only what git needs", func(t *testing.T) {
		f := newFixture(t)
		gd := filepath.Join(f.project, "store", "repo.git")
		for _, d := range []string{"objects", "refs"} {
			if err := os.MkdirAll(filepath.Join(gd, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
		repo := filepath.Join(f.project, "work", "repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		dot := filepath.Join(repo, ".git")
		mustSymlink(t, gd, dot)
		rt, ds := f.compile(f.load(head + "\"work/\", \"store/\"]\n"))
		for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
			for _, a := range []Action{{Kind: ActionFSDelete, Path: dot}, {Kind: ActionFSMkdir, Path: dot},
				{Kind: ActionFSMkdir, Path: filepath.Join(gd, "hooks")}, {Kind: ActionFSWrite, Path: filepath.Join(gd, "config")}} {
				if got := rt.Evaluate(a, tier); got.Verdict != VerdictRefused {
					t.Errorf("%s: %s of %s: %+v, want it refused\n%v\n%s", tier, a.Kind, a.Path, got, rt.DenyWrite, render(ds))
				}
			}
		}
	})
}

// TestDenyWriteGitLayouts covers the other places a write entry reaches git's hooks and config: a bare
// repository named directly, and a .git file (a submodule or linked worktree) whose gitdir lies under
// another write entry, the .git file held beside them. A gitdir outside every write entry is left out, since
// nothing there is writable, and a write entry with no repository and no dotfile at its root adds nothing and warns
// nothing.
func TestDenyWriteGitLayouts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	bare := filepath.Join(f.project, "bare.git")
	for _, d := range []string{"objects", "refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(bare, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.file(filepath.Join(bare, "HEAD"), "ref: refs/heads/main\n", 0o644)
	f.file(filepath.Join(bare, "config"), "[core]\n\tbare = true\n", 0o644)

	sub := filepath.Join(f.project, "sub")
	modules := filepath.Join(f.project, "modules")
	gitdir := filepath.Join(modules, "sub")
	for _, d := range []string{sub, filepath.Join(gitdir, "hooks")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.file(filepath.Join(gitdir, "config"), "[core]\n", 0o644)
	f.file(filepath.Join(sub, ".git"), "gitdir: ../modules/sub\n", 0o644)

	rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"bare.git/\", \"sub/\", \"modules/\"]\n"))
	want := []string{filepath.Join(bare, "config"), filepath.Join(bare, "hooks"), filepath.Join(gitdir, "config"), filepath.Join(gitdir, "hooks"),
		filepath.Join(sub, ".git")}
	if got := denyWritePaths(rt); !slices.Equal(got, want) {
		t.Fatalf("deny_write set %v, want %v", got, want)
	}

	rt, _ = f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"sub/\"]\n"))
	if got := denyWritePaths(rt); !slices.Equal(got, []string{filepath.Join(sub, ".git")}) {
		t.Errorf("a gitdir outside every write entry is not writable, so only the .git file naming it is in the set: %v", got)
	}
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"out/\"]\n"))
	if len(presentDenyWriteRows(rt)) != 0 || strings.Contains(render(ds), "deny_write") {
		t.Errorf("out/ reaches nothing in the set:\n%v\n%s", denyWritePaths(rt), render(ds))
	}
}

// TestDenyWritePlantedPointers is I6 for the files R20 reads from where the agent can write: a .git file
// naming a gitdir the agent also controls, whose commondir is a FIFO or a link to /dev/zero, and a .git file
// that is a sparse file of several gigabytes with no newline. Read line by line, the FIFO blocked the
// operator's next compile for ever and the other two grew one string until the process ran out of memory.
// Each must now compile promptly, the planted pointer read as no pointer at all, and the gitdir the .git
// file names still found where it is an ordinary one.
func TestDenyWritePlantedPointers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		plant func(t *testing.T, f *fixture, work, gd string)
		// wantGitdir says the .git file is still read as a pointer, so the gitdir's hooks are in the set.
		wantGitdir bool
	}{
		{"commondir is a FIFO", func(t *testing.T, f *fixture, work, gd string) {
			if err := syscall.Mkfifo(filepath.Join(gd, "commondir"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"commondir links to /dev/zero", func(t *testing.T, f *fixture, work, gd string) {
			if err := os.Symlink("/dev/zero", filepath.Join(gd, "commondir")); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"a sparse multi-gigabyte .git file", func(t *testing.T, f *fixture, work, gd string) {
			if err := os.Truncate(filepath.Join(work, ".git"), 8<<30); err != nil {
				t.Skipf("the filesystem under the test's temp dir holds no sparse file this large: %v", err)
			}
		}, false},
		{"a .git file over the bound", func(t *testing.T, f *fixture, work, gd string) {
			f.file(filepath.Join(work, ".git"), "gitdir: x"+strings.Repeat("y", maxGitFile), 0o644)
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			work := filepath.Join(f.project, "work")
			gd := filepath.Join(work, "x")
			if err := os.MkdirAll(filepath.Join(gd, "hooks"), 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(filepath.Join(work, ".git"), "gitdir: x", 0o644)
			tc.plant(t, f, work, gd)
			rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
			hooks := filepath.Join(gd, "hooks")
			if got := slices.Contains(denyWritePaths(rt), hooks); got != tc.wantGitdir {
				t.Errorf("gitdir hooks in the set = %v, want %v: %v", got, tc.wantGitdir, denyWritePaths(rt))
			}
		})
	}
}

// TestReadSmall pins the bounded read R20's pointers and configs go through: a regular file within the bound
// is read, and a file over it, a FIFO, a device, a directory and (unless asked) a final symlink are not; nor
// is a file on a file system not known to store data, or one its owner holds a write lease on.
func TestReadSmall(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small")
	if err := os.WriteFile(small, []byte("gitdir: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), 65), 0o644); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(small, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path   string
		follow bool
		ok     bool
	}{
		{small, false, true},
		{big, false, false},
		{fifo, false, false},
		{"/dev/zero", true, false},
		{dir, false, false},
		{link, false, false},
		{link, true, true},
	} {
		data, ok := readSmall(tc.path, 64, tc.follow)
		if ok != tc.ok || (ok && string(data) != "gitdir: x\n") {
			t.Errorf("readSmall(%s, follow %v) = %q, %v; want ok %v", tc.path, tc.follow, data, ok, tc.ok)
		}
	}
	// Regular files of the kernel's own interfaces are refused by their file system before one is opened for
	// reading, as root too, where /proc/kmsg is one whose read waits for the next kernel message. Under a
	// config's bound fstat passes each (procfs reports size 0, sysfs a page), and ostype and uevent_seqnum are
	// readable by every user, so only the file-system check refuses them.
	for _, p := range []string{"/proc/sys/kernel/ostype", "/sys/kernel/uevent_seqnum", "/proc/kmsg"} {
		if data, ok := readSmall(p, maxGitConfig, true); ok {
			t.Errorf("readSmall(%s) = %q: a kernel interface file was read", p, data)
		}
	}
	// The file systems read are a list of those that store data, not a list of those to skip: a message
	// queue's file on mqueue, which no list of kernel interface file systems named, reads as its statistics.
	if mq := mqueueFile(t); mq != "" {
		if data, ok := readSmall(mq, maxGitConfig, true); ok {
			t.Errorf("readSmall(a message queue) = %q: a file system not known to store data was read", data)
		}
	}
	// A file under a write lease: the reopen for reading is O_NONBLOCK, so the lease answers EWOULDBLOCK at
	// once; without it, the open waited for the lease-break time, 45 s by default, on every such file.
	if lease := leased(t, []byte("gitdir: x\n")); lease != "" {
		within(t, "readSmall(a file under a write lease)", func() {
			if data, ok := readSmall(lease, 64, false); ok {
				t.Errorf("readSmall(a file under a write lease) = %q: read without breaking the lease", data)
			}
		})
	}
}

// TestDenyWriteHooksPath is R20's core.hooksPath: git runs a repository's hooks from the directory it names
// instead of the git directory's hooks/, so that directory is in the set when it lies beneath a write entry.
// Husky 9 sets .husky/_, whose scripts run the hook of the same name in .husky, where the hooks a user edits
// are, so .husky is the target; Husky 5 to 8 set .husky itself, and a .githooks directory is the other common
// layout. A hooksPath in the user's global git config applies to every repository, relative to its root.
func TestDenyWriteHooksPath(t *testing.T) {
	t.Parallel()
	const repoConfig, worktreeConfig, globalConfig = ".git/config", ".git/config.worktree", "~/.gitconfig"
	cases := []struct {
		name, config, dir, want string
		file                    string
	}{
		{"Husky 9", "[core]\n\thooksPath = .husky/_\n", ".husky/_", ".husky", repoConfig},
		{"Husky 8", "[core]\n\thooksPath = .husky\n", ".husky", ".husky", repoConfig},
		{".githooks, quoted and commented", "[Core]\n\tHooksPath = \".githooks\" # team hooks\n", ".githooks", ".githooks", repoConfig},
		{"one-line section", "[core] hooksPath=.githooks\n", ".githooks", ".githooks", repoConfig},
		{"in the global config", "[core]\n\thooksPath = .githooks\n", ".githooks", ".githooks", globalConfig},
		// A linked worktree with extensions.worktreeConfig reads config.worktree after config.
		{"in config.worktree", "[core]\n\thooksPath = .githooks\n", ".githooks", ".githooks", worktreeConfig},
		// Git uses the last assignment; many earlier ones must not push it out of what is read.
		{"the last of many", decoys(3*maxHooksValues) + "[core]\n\thooksPath = .githooks\n", ".githooks", ".githooks", repoConfig},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			work := filepath.Join(f.project, "work")
			gitRepo(t, f, work)
			if err := os.MkdirAll(filepath.Join(work, tc.dir), 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(filepath.Join(work, tc.want, "pre-commit"), "#!/bin/sh\n", 0o755)
			switch tc.file {
			case globalConfig:
				f.file(filepath.Join(f.home, ".gitconfig"), tc.config, 0o644)
			default:
				f.file(filepath.Join(work, tc.file), tc.config, 0o644)
			}
			rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
			target := filepath.Join(work, tc.want)
			if !slices.Contains(denyWritePaths(rt), target) {
				t.Fatalf("deny_write set %v lacks the core.hooksPath directory %s", denyWritePaths(rt), target)
			}
			if tc.want != tc.dir && slices.Contains(denyWritePaths(rt), filepath.Join(work, tc.dir)) {
				t.Errorf("%s is beneath %s, which covers it", tc.dir, tc.want)
			}
			if !strings.Contains(render(ds), target+" (git hooks (core.hooksPath))") {
				t.Errorf("the warning must name the hooks directory:\n%s", render(ds))
			}
		})
	}
	// An absolute core.hooksPath in the global config is in the set wherever it lies beneath a write entry,
	// whether or not a repository is found there.
	f := newFixture(t)
	shared := filepath.Join(f.project, "tools", "hooks")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	f.file(filepath.Join(f.home, ".gitconfig"), "[core]\n\thooksPath = "+shared+"\n", 0o644)
	rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"tools/\"]\n"))
	if !slices.Contains(denyWritePaths(rt), shared) {
		t.Errorf("deny_write set %v lacks the global hooks directory %s", denyWritePaths(rt), shared)
	}
}

// TestDenyWriteValuesAsGitWalksThem: a core.hooksPath value, and the gitdir and commondir a .git file and a git
// directory name, are taken where the kernel's walk of them lands, which is where git finds them: a ".." after a
// symlink goes up from where the link leads, not from the link's own folder. Each layout has a folder at both places,
// the one the walk reaches deep beneath the write entry, and the set holds that one.
func TestDenyWriteValuesAsGitWalksThem(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\""
	mkdirs := func(t *testing.T, dirs ...string) {
		t.Helper()
		for _, d := range dirs {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	// linked makes the link at l lead to work/a/b/c/d/x/y, so l/.. is work/a/b/c/d/x, returned.
	linked := func(t *testing.T, work, l string) string {
		t.Helper()
		x := filepath.Join(work, "a", "b", "c", "d", "x")
		mkdirs(t, filepath.Join(x, "y"))
		mustSymlink(t, filepath.Join(x, "y"), l)
		return x
	}
	hooksValue := func(value func(work string) string) func(t *testing.T, f *fixture) (string, string, []CompileOption) {
		return func(t *testing.T, f *fixture) (string, string, []CompileOption) {
			work := filepath.Join(f.project, "work")
			gitRepo(t, f, work)
			x := linked(t, work, filepath.Join(work, "l"))
			mkdirs(t, filepath.Join(work, "h"), filepath.Join(x, "h"))
			f.file(filepath.Join(work, ".git", "config"), "[core]\n\thooksPath = "+value(work)+"\n", 0o644)
			return filepath.Join(x, "h"), "", nil
		}
	}
	for _, c := range []struct {
		name string
		// link is the agent's link the value walks before its "..", relative to work/: held by its name, so the run can
		// neither remove nor replace it. "" for a layout whose only link is the operator's.
		link  string
		plant func(t *testing.T, f *fixture) (want, writes string, extra []CompileOption)
	}{
		{"a relative core.hooksPath", "l", hooksValue(func(string) string { return "l/../h" })},
		{"an absolute core.hooksPath", "l", hooksValue(func(work string) string { return work + "/l/../h" })},
		{"an include path", "l", func(t *testing.T, f *fixture) (string, string, []CompileOption) {
			work := filepath.Join(f.project, "work")
			gitRepo(t, f, work)
			x := linked(t, work, filepath.Join(work, "l"))
			f.file(filepath.Join(work, ".git", "config"), "[include]\n\tpath = ../l/../inc\n", 0o644)
			for _, dir := range []string{work, x} {
				f.file(filepath.Join(dir, "inc"), "[core]\n", 0o644)
			}
			return filepath.Join(x, "inc"), "", nil
		}},
		{"a core.hooksPath from a linked home", "", func(t *testing.T, f *fixture) (string, string, []CompileOption) {
			// The home is a link to a folder two levels deeper, so ~/../../w/h is r/w/h, which a write entry holds.
			work := filepath.Join(f.project, "work")
			gitRepo(t, f, work)
			deeper := filepath.Join(f.root, "r", "s", "home")
			mkdirs(t, filepath.Join(f.root, "r", "w", "h"), filepath.Join(f.root, "w", "h"), deeper)
			home := filepath.Join(f.root, "linkedhome")
			mustSymlink(t, deeper, home)
			f.file(filepath.Join(work, ".git", "config"), "[core]\n\thooksPath = ~/../../w/h\n", 0o644)
			return filepath.Join(f.root, "r", "w", "h"), ", " + strconv.Quote(filepath.Join(f.root, "r", "w")+"/"), []CompileOption{WithHome(home)}
		}},
		{"a gitdir", "l", func(t *testing.T, f *fixture) (string, string, []CompileOption) {
			work := filepath.Join(f.project, "work")
			x := linked(t, work, filepath.Join(work, "l"))
			for _, gd := range []string{filepath.Join(work, "g"), filepath.Join(x, "g")} {
				plantGitDir(t, f, gd, func(int) string { return "none" })
			}
			f.file(filepath.Join(work, ".git"), "gitdir: l/../g\n", 0o644)
			return filepath.Join(x, "g", "hooks"), "", nil
		}},
		{"a commondir", "gd/l", func(t *testing.T, f *fixture) (string, string, []CompileOption) {
			work := filepath.Join(f.project, "work")
			gd := filepath.Join(work, "gd")
			plantGitDir(t, f, gd, func(int) string { return "none" })
			x := linked(t, work, filepath.Join(gd, "l"))
			for _, cd := range []string{filepath.Join(gd, "c"), filepath.Join(x, "c")} {
				plantGitDir(t, f, cd, func(int) string { return "none" })
			}
			f.file(filepath.Join(gd, "commondir"), "l/../c\n", 0o644)
			f.file(filepath.Join(work, ".git"), "gitdir: gd\n", 0o644)
			return filepath.Join(x, "c", "hooks"), "", nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			want, writes, extra := c.plant(t, f)
			rt, ds := f.compile(f.load(head+writes+"]\n"), extra...)
			if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return r.Resolved == want }) {
				t.Errorf("%s, where git's walk lands, is not in the set: %v\n%s", want, denyWritePaths(rt), render(ds))
			}
			if c.link == "" {
				return
			}
			l := filepath.Join(f.project, "work", c.link)
			for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
				for _, a := range []Action{{Kind: ActionFSDelete, Path: l}, {Kind: ActionFSRename, Path: l, DestPath: l + ".old"},
					{Kind: ActionFSMkdir, Path: l}} {
					if got := rt.Evaluate(a, tier); got.Verdict != VerdictRefused {
						t.Errorf("%s: %s of %s, the link the value walks before its \"..\": %+v, want it refused", tier, a.Kind, l, got)
					}
				}
			}
		})
	}
}

// decoys is n distinct core.hooksPath assignments, each in its own [core] section.
func decoys(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString("[core]\n\thooksPath = decoy" + strconv.Itoa(i) + "\n")
	}
	return b.String()
}

// TestHooksPathsParse pins the part of git's config syntax hooksPaths reads.
func TestHooksPathsParse(t *testing.T) {
	for _, tc := range []struct {
		config string
		want   []string
	}{
		{"[core]\n\thooksPath = a\n", []string{"a"}},
		{"[core]\nhookspath=\"b c\"\n", []string{"b c"}},
		{"[core]\n\thooksPath = d ; comment\n", []string{"d"}},
		{"[core]\n\thooksPath = \"e;f\"\n", []string{"e;f"}},
		{"[core]\n\thooksPath = g\\\\h\n", []string{"g\\h"}},
		{"[core \"x\"]\n\thooksPath = no\n", nil},
		{"[user]\n\thooksPath = no\n[core]\n\teditor = vi\n", nil},
		{"[core]\n\thooksPath = one\n[core]\n\thooksPath = two\n", []string{"one", "two"}},
		{"# [core]\n\thooksPath = no\n", nil},
		// A value the kernel refuses as a path name runs no hook, and is not a candidate.
		{"[core]\n\thooksPath = " + strings.Repeat("l/", pathMax/2-1) + "xy\n", nil},
		{"[core]\n\thooksPath = " + strings.Repeat("l/", pathMax/2-1) + "x\n", []string{strings.Repeat("l/", pathMax/2-1) + "x"}},
	} {
		if got := hooksPaths([]byte(tc.config)); !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.config, got, tc.want)
		}
	}
}

// TestDenyWriteOtherHarnessSettings is R20 for the project settings of the other harnesses and of an
// editor: Cursor's .cursor/mcp.json (CVE-2025-54135/54136), Codex's .codex, Gemini's .gemini, Pi's .pi (its
// extensions are loaded into the next session's process) and VS Code's .vscode/tasks.json each name commands the
// user's next session runs, at a write entry's root and at a repository's found beneath one; so do the skills of
// .agents, which Pi and Codex load, and AGENTS.override.md, which both read in place of AGENTS.md. .idea, .gitmodules
// and AGENTS.md itself are R20's accepted residuals and stay writable.
func TestDenyWriteOtherHarnessSettings(t *testing.T) {
	f := newFixture(t)
	src := filepath.Join(f.project, "src")
	repo := filepath.Join(src, "a")
	gitRepo(t, f, repo)
	names := []string{".cursor", ".codex", ".gemini", ".pi", ".agents", ".vscode"}
	const override = "AGENTS.override.md"
	for _, dir := range []string{src, repo} {
		for _, n := range append(slices.Clone(names), ".idea") {
			if err := os.MkdirAll(filepath.Join(dir, n), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		f.file(filepath.Join(dir, ".gitmodules"), "", 0o644)
		f.file(filepath.Join(dir, override), "", 0o644)
		f.file(filepath.Join(dir, "AGENTS.md"), "", 0o644)
	}

	rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"))
	want := []string{filepath.Join(repo, ".git", "config"), filepath.Join(repo, ".git", "hooks")}
	for _, dir := range []string{src, repo} {
		for _, n := range append(slices.Clone(names), override) {
			want = append(want, filepath.Join(dir, n))
		}
	}
	slices.Sort(want)
	if got := denyWritePaths(rt); !slices.Equal(got, want) {
		t.Fatalf("deny_write set %v\nwant %v", got, want)
	}
}

// TestDenyWriteNestedRepositories is R20 for a write entry above repositories rather than at one (fs.write:
// ["~/src"]): each repository found beneath it, to maxRepoDepth levels, contributes its git hooks and config
// and the harness settings at its root, and a submodule's git directory under a repository's .git/modules
// contributes its own. The search stops at its bounds and the warning says so.
func TestDenyWriteNestedRepositories(t *testing.T) {
	f := newFixture(t)
	src := filepath.Join(f.project, "src")
	a := filepath.Join(src, "a")
	deep := filepath.Join(src, "org", "team", "b")
	gitRepo(t, f, a)
	gitRepo(t, f, deep)
	if err := os.MkdirAll(filepath.Join(a, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	mod := filepath.Join(a, ".git", "modules", "lib", "x")
	for _, d := range []string{"objects", "refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(mod, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.file(filepath.Join(mod, "HEAD"), "ref: refs/heads/main\n", 0o644)
	f.file(filepath.Join(mod, "config"), "[core]\n", 0o644)
	tooDeep := filepath.Join(src, "1", "2", "3", "4", "c")
	gitRepo(t, f, tooDeep)
	// A package manager's tree is not searched: node_modules holds thousands of directories, and a package
	// checked out with its .git is the package's, not the author's.
	gitRepo(t, f, filepath.Join(src, "node_modules", "pkg"))

	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"))
	want := []string{
		filepath.Join(a, ".claude"),
		filepath.Join(a, ".git", "config"), filepath.Join(a, ".git", "hooks"),
		filepath.Join(mod, "config"), filepath.Join(mod, "hooks"),
		filepath.Join(deep, ".git", "config"), filepath.Join(deep, ".git", "hooks"),
	}
	slices.Sort(want)
	if got := denyWritePaths(rt); !slices.Equal(got, want) {
		t.Fatalf("deny_write set %v\nwant %v", got, want)
	}
	if !strings.Contains(render(ds), "stops at 4 levels") {
		t.Errorf("a search that left a directory unsearched must say so:\n%s", render(ds))
	}
}

// TestSearchDepthIsNamedOnlyWhereItSaysSomething: nearly every project's tree goes deeper than the search, so its depth
// is no warning for an entry inside a repository, nor beneath a folder of installed packages, which `tego claude` lets
// every project's agent write: a second start said it of the cache the first one had filled. For any other folder it is,
// as a note on how the level holds the set.
func TestSearchDepthIsNamedOnlyWhereItSaysSomething(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, write string
		repository  bool // work/ is one
		deep        string
		named       bool
	}{
		{"an entry inside a repository", `"work/src/"`, true, "work/src/main/java/com/shop/app", false},
		{"the cache of package managers", `"work/", "work/.tego/cache/"`, false, "work/.tego/cache/npm/_cacache/content-v2/sha512/ab/cd", false},
		{"the cache alone, in a repository", `"work/.tego/cache/"`, true, "work/.tego/cache/npm/_cacache/content-v2/sha512/ab/cd", false},
		{"a Python environment", `"work/", "work/.venv/"`, false, "work/.venv/lib/python3.12/site-packages/idna/a/b", false},
		{"a folder of the person's own", `"work/"`, false, "work/src/main/java/com/shop/app", true},
		{"a folder that only sounds like the cache", `"work/"`, false, "work/cache/npm/_cacache/content-v2/sha512/ab/cd", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			if c.repository {
				gitRepo(t, f, filepath.Join(f.project, "work"))
			}
			mkdir(t, filepath.Join(f.project, c.deep))
			_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [" + c.write + "]\n"))
			i := slices.IndexFunc(ds, func(d Diagnostic) bool { return strings.Contains(d.Message, "stops at 4 levels") })
			if (i >= 0) != c.named {
				t.Fatalf("the depth is named: %v, want %v:\n%s", i >= 0, c.named, render(ds))
			}
			if c.named && !ds[i].LevelNote() {
				t.Errorf("the depth alone is a note, one line at a start on a terminal: %+v", ds[i])
			}
		})
	}
}

// TestSearchCutUnderAssuranceKernel: a count limit that cuts the built-in deny_write search (the depth, an entry's
// budget) leaves what lies past it without a row, so under fs.assurance: kernel the cut refuses the compile, at the entry
// and naming the limit; by default it stays the entry's warning.
func TestSearchCutUnderAssuranceKernel(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"
	g := newFixture(t)
	gitRepo(t, g, filepath.Join(g.project, "src", "a"))
	if _, ds, err := Compile(g.load(head+"  assurance: kernel\n"), g.machine, g.opts()...); err != nil {
		t.Fatalf("under fs.assurance: kernel a search with no cut refused: %v\n%s", err, render(ds))
	}
	for _, c := range []struct {
		name, limit string
		plant       func(t *testing.T, f *fixture, src string)
	}{
		{"the depth", "stops at 4 levels", func(t *testing.T, f *fixture, src string) {
			gitRepo(t, f, filepath.Join(src, "1", "2", "3", "4", "c"))
		}},
		{"an entry's budget", "ran out of its budget", func(t *testing.T, f *fixture, src string) {
			for i := 0; i <= maxSearchDirs; i++ {
				mkdir(t, filepath.Join(src, "j"+strconv.Itoa(i)))
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			src := filepath.Join(f.project, "src")
			gitRepo(t, f, filepath.Join(src, "a"))
			c.plant(t, f, src)
			cut := func(ds []Diagnostic, sev string) bool {
				return slices.ContainsFunc(ds, func(d Diagnostic) bool {
					return d.Severity == sev && d.Code == CodeUnenforced && strings.Contains(d.Message, `fs.write "src/"`) && strings.Contains(d.Message, c.limit)
				})
			}
			_, ds := f.compile(f.load(head))
			if !cut(ds, SeverityWarning) {
				t.Fatalf("by default the cut is the entry's warning:\n%s", render(ds))
			}
			rt, ds, err := Compile(f.load(head+"  assurance: kernel\n"), f.machine, f.opts()...)
			if err == nil || rt != nil || !cut(ds, SeverityError) {
				t.Fatalf("under fs.assurance: kernel a cut of the built-in search compiled (table %v, error %v), or was refused "+
					"without naming the limit at the entry:\n%s", rt != nil, err, render(ds))
			}
		})
	}
}

// TestDenyWriteSearchGoesBeneathRepositories: a folder holding a .git directory, whatever it holds, is searched
// beneath like any other folder, at a write entry's root and in the walk beneath one: each
// repository found under it has its hooks and config in the set. A write entry whose root holds a .git directory
// keeps the targets of the repository it lies in too, whose hooks git runs for a commit made from that repository's
// root.
func TestDenyWriteSearchGoesBeneathRepositories(t *testing.T) {
	t.Parallel()
	outerGit := func(t *testing.T, f *fixture, dir string, repository bool) {
		t.Helper()
		if repository {
			gitRepo(t, f, dir)
			return
		}
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, outer string
		repository  bool
	}{
		{"git's folder at the entry's root, layout 1", "work", false},
		{"git's folder at the entry's root, layout 2", "work", true},
		{"git's folder a level down, layout 1", "work/a", false},
		{"git's folder a level down, layout 2", "work/a", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			outer := filepath.Join(f.project, c.outer)
			outerGit(t, f, outer, c.repository)
			inner := filepath.Join(outer, "lib", "inner")
			gitRepo(t, f, inner)
			rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
			for _, want := range []string{filepath.Join(inner, ".git", "config"), filepath.Join(inner, ".git", "hooks")} {
				if !slices.Contains(denyWritePaths(rt), want) {
					t.Errorf("%s is not in the set: %v\n%s", want, denyWritePaths(rt), render(ds))
				}
			}
		})
	}
	for _, repository := range []bool{false, true} {
		t.Run(fmt.Sprintf("the enclosing repository's hooks, a .git at the entry's root a repository %v", repository), func(t *testing.T) {
			f := newFixture(t)
			mono := filepath.Join(f.project, "mono")
			gitRepo(t, f, mono)
			f.file(filepath.Join(mono, ".git", "config"), "[core]\n\thooksPath = frontend/.husky/_\n", 0o644)
			husky := filepath.Join(mono, "frontend", ".husky")
			if err := os.MkdirAll(filepath.Join(husky, "_"), 0o755); err != nil {
				t.Fatal(err)
			}
			outerGit(t, f, filepath.Join(mono, "frontend"), repository)
			rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"mono/frontend/\"]\n"))
			if !slices.Contains(denyWritePaths(rt), husky) {
				t.Errorf("%s is not in the set: %v\n%s", husky, denyWritePaths(rt), render(ds))
			}
		})
	}
	// A repository's own tree is searched after the folders beside it, so a wide one cannot spend the budget before a
	// repository three levels down beside it is found; and its depth past the limit is no cut the warning names.
	t.Run("a wide repository beside a deep one", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		wide := filepath.Join(work, "a")
		gitRepo(t, f, wide)
		for i := 0; i <= maxSearchDirs; i++ {
			if err := os.Mkdir(filepath.Join(wide, "d"+strconv.Itoa(i)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		deep := filepath.Join(work, "x", "y", "z")
		gitRepo(t, f, deep)
		rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
		if !slices.Contains(denyWritePaths(rt), filepath.Join(deep, ".git", "hooks")) {
			t.Errorf("the repository beside a wide one is not in the set: %v\n%s", denyWritePaths(rt), render(ds))
		}
		if !strings.Contains(render(ds), "ran out of its budget") {
			t.Errorf("the wide repository's tree spent the budget, and the warning does not say so:\n%s", render(ds))
		}
	})
	t.Run("a repository's deep tree", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		gitRepo(t, f, work)
		nested := filepath.Join(work, "vendor", "lib")
		gitRepo(t, f, nested)
		if err := os.MkdirAll(filepath.Join(work, "src", "a", "b", "c", "d", "e"), 0o755); err != nil {
			t.Fatal(err)
		}
		rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
		if !slices.Contains(denyWritePaths(rt), filepath.Join(nested, ".git", "hooks")) {
			t.Errorf("the repository nested in the entry's is not in the set: %v\n%s", denyWritePaths(rt), render(ds))
		}
		if strings.Contains(render(ds), "did not search everything") {
			t.Errorf("a repository's tree deeper than the limit is named as a cut:\n%s", render(ds))
		}
	})
	// The repositories' own trees are searched after every entry's walk outside them and the submodules of what that walk
	// found: a wide tree spends no budget a submodule of its own repository, or another entry's repository, needs.
	// wideRepo makes a repository at dir whose tree holds more folders than one entry's budget examines, two levels
	// deep, so its walk spends that budget whole.
	wideRepo := func(t *testing.T, f *fixture, dir string) {
		t.Helper()
		gitRepo(t, f, dir)
		for i := 0; i < 64; i++ {
			for j := 0; j <= maxSearchDirs/64; j++ {
				if err := os.MkdirAll(filepath.Join(dir, "d"+strconv.Itoa(i), "e"+strconv.Itoa(j)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	t.Run("a wide repository's submodule", func(t *testing.T) {
		f := newFixture(t)
		wide := filepath.Join(f.project, "work", "a")
		wideRepo(t, f, wide)
		sub := filepath.Join(wide, ".git", "modules", "sub")
		plantGitDir(t, f, sub, func(int) string { return "none" })
		rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
		if !slices.Contains(denyWritePaths(rt), filepath.Join(sub, "hooks")) {
			t.Errorf("the submodule of a repository whose tree is wide is not in the set: %v\n%s", denyWritePaths(rt), render(ds))
		}
	})
	t.Run("a later entry's repository beside wide ones", func(t *testing.T) {
		f := newFixture(t)
		var writes []string
		for i := 0; i < maxSearchWhole; i++ {
			name := "wide" + strconv.Itoa(i)
			wideRepo(t, f, filepath.Join(f.project, name))
			writes = append(writes, strconv.Quote(name+"/"))
		}
		later := filepath.Join(f.project, "later", "x")
		gitRepo(t, f, later)
		writes = append(writes, strconv.Quote("later/"))
		rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [" + strings.Join(writes, ", ") + "]\n"))
		if !slices.Contains(denyWritePaths(rt), filepath.Join(later, ".git", "hooks")) {
			t.Errorf("a repository beneath a later entry, beside entries whose repositories are wide, is not in the set: %v\n%s",
				denyWritePaths(rt), render(ds))
		}
	})
}

// TestReadDirBounded pins the listing R20 uses beneath directories the agent can write: at most max
// entries, more reported, and nothing from a FIFO or through a link standing where a directory was expected.
func TestReadDirBounded(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if es, more := readDirBounded(dir, 3); len(es) != 3 || !more {
		t.Errorf("max 3 of 5: %d entries, more %v", len(es), more)
	}
	if es, more := readDirBounded(dir, 5); len(es) != 5 || more || es[0].Name() != "a" || es[4].Name() != "e" {
		t.Errorf("all 5, sorted: %v, more %v", es, more)
	}
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{fifo, link, "/dev/zero"} {
		if es, _ := readDirBounded(p, 3); es != nil {
			t.Errorf("%s: listed %v", p, es)
		}
	}
}

// TestReadBoundedRefusesEAGAIN pins readSmall's read loop: a descriptor with nothing to read yet answers
// EAGAIN, which must refuse the file at once. Read through an *os.File, Go's poller parks the goroutine on
// EAGAIN until the descriptor is readable, which for /proc/kmsg as root is the next kernel message; a
// non-blocking pipe whose writer stays open and silent is the same wait without root.
func TestReadBoundedRefusesEAGAIN(t *testing.T) {
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_NONBLOCK|syscall.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(p[0]) })
	within(t, "readBounded of a pipe that answers EAGAIN", func() {
		if _, err := readBounded(p[0], 0, 64); err == nil {
			t.Error("a read that answered EAGAIN was taken as the file's content")
		}
	})
	// Within the bound, content is read to its end and nothing more; one byte past it, refused.
	if _, err := syscall.Write(p[1], []byte("gitdir: x\n")); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Close(p[1])
	if data, err := readBounded(p[0], 0, 64); err != nil || string(data) != "gitdir: x\n" {
		t.Errorf("readBounded = %q, %v; want the pipe's content", data, err)
	}
	var q [2]int
	if err := syscall.Pipe2(q[:], syscall.O_NONBLOCK|syscall.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(q[0]) })
	if _, err := syscall.Write(q[1], bytes.Repeat([]byte("a"), 65)); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Close(q[1])
	if data, err := readBounded(q[0], 0, 64); !errors.Is(err, errOverBound) {
		t.Errorf("65 bytes read under a bound of 64: %q, %v; want errOverBound", data, err)
	}
}

// TestDenyWriteKernelFileLinks is the case that hung the operator's next compile as root: a git config, a
// commondir and a global git config linked to /proc/kmsg, which the agent can plant in any write entry (and
// in the home directory when it is one). /proc/kmsg is a regular file of size 0, so the O_PATH and fstat
// checks passed it, and Go's poller parked the read on its EAGAIN. Compile must return promptly for every
// user; the case itself needs root, since only root opens /proc/kmsg for reading, and runs in the KVM guest
// (test/vm/kvm-run.sh).
func TestDenyWriteKernelFileLinks(t *testing.T) {
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	gitRepo(t, f, work)
	if err := os.Remove(filepath.Join(work, ".git", "config")); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{filepath.Join(work, ".git", "config"), filepath.Join(f.home, ".gitconfig")} {
		if err := os.Symlink("/proc/kmsg", link); err != nil {
			t.Fatal(err)
		}
	}
	linked := filepath.Join(f.project, "linked")
	gd := filepath.Join(linked, "gd")
	if err := os.MkdirAll(filepath.Join(gd, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.file(filepath.Join(linked, ".git"), "gitdir: gd\n", 0o644)
	if err := os.Symlink("/proc/kmsg", filepath.Join(gd, "commondir")); err != nil {
		t.Fatal(err)
	}
	rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\", \"linked/\"]\n"))
	for _, want := range []string{filepath.Join(work, ".git", "hooks"), filepath.Join(gd, "hooks")} {
		if !slices.Contains(denyWritePaths(rt), want) {
			t.Errorf("deny_write set %v lacks %s", denyWritePaths(rt), want)
		}
	}
}

// TestDenyWriteCandidateLeadingNowhereIsDisclosed: a candidate that is a symlink leading nowhere yet (.git/hooks ->
// ../hk, hk not made) keeps the link in the set, and the place it leads to, which the run could make beneath its write
// entry and fill with hooks git then runs, is held by its name (ADR 0177): compile no longer needs to name it as a
// place no tier holds. A link whose target is there is held where it leads, and one leading nowhere outside every write
// entry is named by no warning either, since the run cannot make its target.
func TestDenyWriteCandidateLeadingNowhereIsDisclosed(t *testing.T) {
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	gitRepo(t, f, work)
	hooks := filepath.Join(work, ".git", "hooks")
	if err := os.RemoveAll(hooks); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../hk", hooks); err != nil {
		t.Fatal(err)
	}
	hk := filepath.Join(work, "hk")
	c := f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n")
	disclosed := func(ds []Diagnostic, place string) bool {
		return countDiagnostics(ds, func(d Diagnostic) bool {
			return d.Code == CodeUnenforced && strings.Contains(d.Message, "a symlink to "+place) &&
				strings.Contains(d.Message, "not there yet") && strings.Contains(d.Fix, place)
		}) == 1
	}
	rt, ds := f.compile(c)
	if disclosed(ds, hk) {
		t.Errorf("a hooks link leading nowhere whose target the set holds by name is still named as held by no tier:\n%s", render(ds))
	}
	if r, ok := heldRow(rt, hooks); !ok || r.Resolved != hk || !r.Missing || !slices.Equal(r.Names, []HeldName{{Path: hk, Missing: true}}) {
		t.Errorf("the link %s: row %+v (found %v), want it held, with %s held by name", hooks, r, ok, hk)
	}
	if _, held := rt.DenyWriteNameTarget(filepath.Join(hk, "pre-commit")); !held {
		t.Errorf("making a hook where the link leads is not refused")
	}
	if err := os.Mkdir(hk, 0o755); err != nil {
		t.Fatal(err)
	}
	rt, ds = f.compile(c)
	if disclosed(ds, hk) {
		t.Errorf("a hooks link whose target is there is disclosed as leading nowhere:\n%s", render(ds))
	}
	if !slices.ContainsFunc(ordinaryDenyWriteRows(rt), func(r FSRule) bool { return r.Resolved == hk }) {
		t.Errorf("deny_write set %v does not hold %s, where the link leads", ordinaryDenyWriteRows(rt), hk)
	}
	outside := filepath.Join(f.root, "outside", "hk")
	if err := os.Remove(hooks); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, hooks); err != nil {
		t.Fatal(err)
	}
	if _, ds := f.compile(c); disclosed(ds, outside) {
		t.Errorf("a hooks link leading nowhere outside every write entry is disclosed:\n%s", render(ds))
	}
}

// plantSharedGitDir lays out, beneath work, what an agent plants to multiply the search's work: a git
// directory work/shared whose modules/ holds modules empty directories, and repos directories each holding
// a .git file that names it, every other one of the first eighty through a link of its own (work/l<i>), so neither
// the path nor the text of the pointer says two of them are the same git directory.
func plantSharedGitDir(t *testing.T, f *fixture, work string, repos, modules int) string {
	t.Helper()
	shared := filepath.Join(work, "shared")
	for _, d := range []string{"objects", "refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(shared, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.file(filepath.Join(shared, "HEAD"), "ref: refs/heads/main\n", 0o644)
	f.file(filepath.Join(shared, "config"), "[core]\n", 0o644)
	for i := 0; i < modules; i++ {
		if err := os.MkdirAll(filepath.Join(shared, "modules", "m"+strconv.Itoa(i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < repos; i++ {
		name := "d" + strconv.Itoa(i)
		if err := os.Mkdir(filepath.Join(work, name), 0o755); err != nil {
			t.Fatal(err)
		}
		target := "../shared"
		// Forty of them through a link: a search meets at most maxSearchLinks paths through links before it refuses
		// the compile (TestDenyWriteSearchLinkBudget), and the dedupe is the same for one spelling as for many.
		if i%2 == 1 && i < 80 {
			if err := os.Symlink("shared", filepath.Join(work, "l"+strconv.Itoa(i))); err != nil {
				t.Fatal(err)
			}
			target = "../l" + strconv.Itoa(i)
		}
		f.file(filepath.Join(work, name, ".git"), "gitdir: "+target+"\n", 0o644)
	}
	return shared
}

// TestDenyWriteSharedGitDirPlant is the search's budget and its identity dedupe: thousands of directories
// beneath a write entry, each holding a .git file that names one git directory, forty of them through a link
// of their own, whose modules/ is as wide. Each .git file made the search read that git directory's configs
// and walk its modules/ again, so compile's cost grew with the square of what the agent planted (minutes at
// a few thousand, a second's work to plant). It must now compile within seconds, name the shared git
// directory's hooks, and say the budget cut the search: the directories the search for repositories
// examines (2501) and those the walk of modules/ examines (2500) are each under 4096, and together over
// the one budget the write entry has. A second write entry has a budget of its own, so the plant does not
// hide the repository beneath it.
func TestDenyWriteSharedGitDirPlant(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	shared := plantSharedGitDir(t, f, work, 2500, 2500)
	other := filepath.Join(f.project, "other", "r")
	gitRepo(t, f, other)
	c := f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\", \"other/\"]\n")
	// The budget counts directories, and the fixture's compile has the search's guard out of reach: what the search
	// covers is the count's to decide, however long a starved machine takes over it.
	start := time.Now()
	rt, ds := f.compile(c)
	t.Logf("compiled in %s", time.Since(start))
	for _, want := range []string{filepath.Join(shared, "hooks"), filepath.Join(other, ".git", "hooks")} {
		if !slices.Contains(denyWritePaths(rt), want) {
			t.Errorf("deny_write set %v lacks %s", denyWritePaths(rt), want)
		}
	}
	if !strings.Contains(render(ds), "ran out of its budget") {
		t.Errorf("the warning must say the budget cut the search:\n%s", render(ds))
	}

	// Within the budget, the git directory is walked once, however many paths name it: 300 .git files, half
	// through links, over a modules/ of 50 cost about 350 directories examined, where walking it again for
	// each path, or for each distinct path, cost thousands and ran out of the budget.
	g := newFixture(t)
	work = filepath.Join(g.project, "work")
	shared = plantSharedGitDir(t, g, work, 300, 50)
	rt, ds = g.compile(g.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
	if !slices.Contains(denyWritePaths(rt), filepath.Join(shared, "hooks")) || strings.Contains(render(ds), "budget") {
		t.Errorf("one git directory named by 300 paths is walked once, within the budget: %v\n%s", denyWritePaths(rt), render(ds))
	}
}

// TestDenyWriteSearchBudgets pins the rest of the write entry's one budget, each spent by a layout that stays
// under every per-call bound: directory entries read across listings, bytes read across git configs, and
// candidate paths probed across repositories. Each ends the search with the warning saying so.
func TestDenyWriteSearchBudgets(t *testing.T) {
	t.Parallel()
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"
	cases := []struct {
		name  string
		plant func(t *testing.T, f *fixture, work string)
	}{
		{"entries: 17 directories of 4000 names", func(t *testing.T, f *fixture, work string) {
			gitRepo(t, f, filepath.Join(work, "repo"))
			for i := 0; i < 17; i++ {
				dir := filepath.Join(work, "wide"+strconv.Itoa(i))
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				one := filepath.Join(dir, "0")
				f.file(one, "", 0o644)
				for j := 1; j < 4000; j++ {
					if err := os.Link(one, filepath.Join(dir, strconv.Itoa(j))); err != nil {
						t.Fatal(err)
					}
				}
			}
		}},
		{"bytes: 70 repositories with a 256 KiB config", func(t *testing.T, f *fixture, work string) {
			for i := 0; i < 70; i++ {
				repo := filepath.Join(work, "r"+strconv.Itoa(i))
				gitRepo(t, f, repo)
				if err := os.Truncate(filepath.Join(repo, ".git", "config"), maxGitConfig); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"paths: 2000 repositories under 8 global hooks paths", func(t *testing.T, f *fixture, work string) {
			f.file(filepath.Join(f.home, ".gitconfig"), decoys(maxHooksValues), 0o644)
			gd := filepath.Join(work, "g")
			for _, d := range []string{"objects", "refs"} {
				if err := os.MkdirAll(filepath.Join(gd, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
			for i := 0; i < 2000; i++ {
				repo := filepath.Join(work, "r"+strconv.Itoa(i))
				if err := os.Mkdir(repo, 0o755); err != nil {
					t.Fatal(err)
				}
				f.file(filepath.Join(repo, ".git"), "gitdir: ../g\n", 0o644)
			}
			if err := os.MkdirAll(filepath.Join(work, "r0", ".claude"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			work := filepath.Join(f.project, "work")
			if err := os.Mkdir(work, 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(filepath.Join(work, ".bashrc"), "", 0o644) // a target, so the entry has a warning to say it in
			tc.plant(t, f, work)
			// The budgets count operations, and the fixture's compile has the search's guard out of reach: the count is
			// what this test asks for, however long a starved machine takes to reach it.
			c := f.load(contract)
			start := time.Now()
			_, ds := f.compile(c)
			t.Logf("compiled in %s", time.Since(start))
			if !strings.Contains(render(ds), "ran out of its budget") {
				t.Errorf("the search must spend the write entry's budget and say so:\n%s", render(ds))
			}
		})
	}
}

// TestDenyWriteEnclosingRepository is R20 for a write entry inside a repository rather than at or above one:
// git, run in the entry, uses the enclosing repository, whose core.hooksPath can name a directory beneath the
// entry. Husky's documented monorepo setup (`cd .. && husky frontend/.husky`) sets frontend/.husky/_ in the
// repository's config, and fs.write: ["./"] run from frontend/ left frontend/.husky writable and unnamed. A
// relative core.hooksPath in the global config is taken from the enclosing repository's root as well.
func TestDenyWriteEnclosingRepository(t *testing.T) {
	f := newFixture(t)
	mono := filepath.Join(f.project, "mono")
	gitRepo(t, f, mono)
	f.file(filepath.Join(mono, ".git", "config"), "[core]\n\thooksPath = frontend/.husky/_\n", 0o644)
	if err := os.MkdirAll(filepath.Join(mono, "frontend", ".husky", "_"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mono, "backend", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.file(filepath.Join(f.home, ".gitconfig"), "[core]\n\thooksPath = backend/hooks\n", 0o644)

	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"mono/frontend/\", \"mono/backend/\"]\n"))
	want := []string{filepath.Join(mono, "backend", "hooks"), filepath.Join(mono, "frontend", ".husky")}
	if got := denyWritePaths(rt); !slices.Equal(got, want) {
		t.Fatalf("deny_write set %v\nwant %v", got, want)
	}
	if !strings.Contains(render(ds), filepath.Join(mono, "frontend", ".husky")+" (git hooks (core.hooksPath))") {
		t.Errorf("the warning must name the enclosing repository's hooks directory:\n%s", render(ds))
	}
}

// denyWriteCompile is the contract the deny_write compile tests vary: a pin (or none) and an fs.assurance line (or
// none) over a write entry that is a repository, two targets (.git/hooks, .git/config).
const denyWriteCompile = "version: 0\nname: t\ncommand: [\"python\"]\n%sfs:\n  write: [\"work/\"]\n%s"

// denyWriteFinding is a deny_write target's compile finding.
func denyWriteFinding(d Diagnostic) bool {
	return d.Code == CodeUnenforced && strings.Contains(d.Message, "fs.deny_write[")
}

// countDiagnostics is how many of ds match.
func countDiagnostics(ds []Diagnostic, match func(Diagnostic) bool) int {
	n := 0
	for _, d := range ds {
		if match(d) {
			n++
		}
	}
	return n
}

// TestCompileDenyWriteErrorsAtPinnedLandlock is ADR 0041 D8's "compile and run agree" under
// fs.assurance: kernel, the one value D1 (a) leaves the launch refusal to: a run no decision plane decides is
// refused, so at a tier landlock the contract pins or the machine config holds each target is a compile error with
// the fix, as setuid: true is there; an auto contract, one a landlock-only build caps there, and a pin to tier
// cgroup keep a warning per target, since the machine decides whether a plane loads (the auto case names the tiers
// its build holds, as tego compile does). Before D8, compile only warned while every run exited 125.
func TestCompileDenyWriteErrorsAtPinnedLandlock(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	gitRepo(t, f, filepath.Join(f.project, "work"))
	const kernel = "  assurance: kernel\n"
	held := *f.machine
	held.Tier = tierCeil(backend.TierLandlock)
	for _, tc := range []struct {
		name, tier string
		m          *config.Machine
	}{{"pinned landlock", "tier: landlock\n", f.machine}, {"machine-held landlock", "", &held}} {
		_, ds, err := Compile(f.load(fmt.Sprintf(denyWriteCompile, tc.tier, kernel)), tc.m, f.opts()...)
		isError := func(d Diagnostic) bool {
			return denyWriteFinding(d) && d.IsError() && d.Line != 0 && strings.Contains(d.Message, "fs.assurance: kernel") &&
				strings.Contains(d.Fix, "decision plane") && strings.Contains(d.Fix, "fs.assurance: kernel")
		}
		if err == nil || countDiagnostics(ds, isError) != 2 {
			t.Errorf("%s: want one error per target with the fix (err %v):\n%s", tc.name, err, render(ds))
		}
	}
	for _, tc := range []struct {
		name  string
		tier  string
		extra []CompileOption
	}{
		{"auto", "", []CompileOption{WithTiers(backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM)}},
		{"landlock-only build", "", []CompileOption{WithTiers(backend.TierLandlock)}},
		{"pinned cgroup", "tier: cgroup\n", nil},
	} {
		rt, ds := f.compile(f.load(fmt.Sprintf(denyWriteCompile, tc.tier, kernel)), tc.extra...)
		if !rt.DenyWriteNeedsPlane() || countDiagnostics(ds, func(d Diagnostic) bool {
			return denyWriteFinding(d) && !d.IsError() && strings.Contains(d.Message, "fs.assurance: kernel")
		}) != 2 {
			t.Errorf("%s: want a warning per target, not an error:\n%s", tc.name, render(ds))
		}
	}
}

// TestCompileDenyWriteBestEffortByDefault is ADR 0041 D1 (a) at compile: by default (fs.assurance best-effort) a
// non-empty built-in deny_write set runs at every tier, below a decision plane on the supervisor's best-effort
// refusal, so even a contract pinned to, or held at, tier landlock compiles with one unenforced warning per
// target and no error (from D8 until D1 it was an error there; from 82a723b3 every such run exited 125). An auto
// contract and a pin to tier cgroup warn the same; a pin to tier bpflsm, where the plane always decides, warns
// nothing under either value.
func TestCompileDenyWriteBestEffortByDefault(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	gitRepo(t, f, filepath.Join(f.project, "work"))
	held := *f.machine
	held.Tier = tierCeil(backend.TierLandlock)
	for _, tc := range []struct {
		name, tier string
		m          *config.Machine
	}{{"pinned landlock", "tier: landlock\n", f.machine}, {"machine-held landlock", "", &held}, {"auto", "", f.machine},
		{"pinned cgroup", "tier: cgroup\n", f.machine}} {
		rt, ds, err := Compile(f.load(fmt.Sprintf(denyWriteCompile, tc.tier, "")), tc.m, f.opts()...)
		if err != nil || len(presentDenyWriteRows(rt)) != 2 || countDiagnostics(ds, func(d Diagnostic) bool {
			return denyWriteFinding(d) && !d.IsError() && strings.Contains(d.Message, "best effort")
		}) != 2 || countDiagnostics(ds, func(d Diagnostic) bool { return denyWriteFinding(d) && d.IsError() }) != 0 {
			t.Errorf("%s: want it to compile with one best-effort warning per target (err %v):\n%s", tc.name, err, render(ds))
			continue
		}
		if rt.FilesystemAssurance() != FSAssuranceBestEffort || rt.DenyWriteNeedsPlane() {
			t.Errorf("%s: assurance %q, needs a plane %v", tc.name, rt.FilesystemAssurance(), rt.DenyWriteNeedsPlane())
		}
	}
	for _, a := range []string{"", "  assurance: kernel\n"} {
		if _, ds := f.compile(f.load(fmt.Sprintf(denyWriteCompile, "tier: bpflsm\n", a))); countDiagnostics(ds, denyWriteFinding) != 0 {
			t.Errorf("pinned bpflsm (%q): the plane decides every target there, so nothing is to warn:\n%s", a, render(ds))
		}
	}
}

// TestAFoldersConfigThatIsNoFileIsNotNoted: the search asks every folder it examines whether its config makes it a git
// directory (repositoryConfig). A config there that is a link leading nowhere, a link to a folder or a file past the read
// bound is no repository's, so the entry's warning does not say it could not be read.
func TestAFoldersConfigThatIsNoFileIsNotNoted(t *testing.T) {
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	nowhere, folder, large := filepath.Join(work, "a", "config"), filepath.Join(work, "b", "config"), filepath.Join(work, "c", "config")
	for _, d := range []string{filepath.Dir(nowhere), filepath.Join(work, "b", "settings"), filepath.Dir(large)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("missing", nowhere); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("settings", folder); err != nil {
		t.Fatal(err)
	}
	f.file(large, "[core]\n\trepositoryformatversion = 0\n"+strings.Repeat("#\n", maxGitConfig), 0o644)
	_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [" + strconv.Quote(work) + "]\n"))
	for _, p := range []string{nowhere, folder, large} {
		for _, d := range ds {
			if strings.Contains(d.Message, p+" (") {
				t.Errorf("a diagnostic notes %s, no repository's config, as unread: %s", p, d.Message)
			}
		}
	}
}

// ordinaryDenyWriteRows keeps the pre-ADR-0113 R20 and contractual-target
// assertions focused on those targets. C40's immutable rows have no opt-out and
// are tested independently, including when no write entry overlaps them.
func ordinaryDenyWriteRows(rt *RuleTable) []FSRule {
	var rows []FSRule
	for _, r := range rt.DenyWrite {
		if r.BuiltinRule == "" {
			rows = append(rows, r)
		}
	}
	return rows
}
