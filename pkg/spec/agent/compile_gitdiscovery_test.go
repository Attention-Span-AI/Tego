// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// bareRepo lays out a bare repository at dir, as git init --bare does.
func bareRepo(t *testing.T, f *fixture, dir string) {
	t.Helper()
	for _, d := range []string{"objects", "refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.file(filepath.Join(dir, "HEAD"), "ref: refs/heads/main\n", 0o644)
	f.file(filepath.Join(dir, "config"), "[core]\n\trepositoryformatversion = 0\n\tbare = true\n", 0o644)
}

// TestTheNamesGitLooksForAreHeld: the set holds the names git's search for a repository reads (setup.c), while they are
// not there: the HEAD at a repository's root and the .git and HEAD in each folder above it a write entry covers, at a
// bare repository's root its .git, and in the working folder and each folder between it and its repository's root
// both; a HEAD there that git would take keeps the commondir, objects and refs beside it held too. Checkout keeps
// working (the git directory's own HEAD is not held), nothing is held above a repository whose .git is a file, and a
// name beside the held ones is not refused.
func TestTheNamesGitLooksForAreHeld(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q]\n"
	held := func(t *testing.T, rt *RuleTable, paths ...string) {
		t.Helper()
		for _, p := range paths {
			if r, ok := heldRow(rt, p); !ok || !slices.Equal(r.Names, []HeldName{{Path: p, Missing: true}}) {
				t.Errorf("%s is not held by its name: %+v %v", p, r, ok)
			}
			if _, ok := rt.DenyWriteNameTarget(p); !ok {
				t.Errorf("making %s is not refused", p)
			}
		}
	}
	notHeld := func(t *testing.T, rt *RuleTable, paths ...string) {
		t.Helper()
		for _, p := range paths {
			if r, ok := rt.DenyWriteTarget(p, true); ok {
				t.Errorf("a write or rename of %s is refused by %s", p, r.RuleName())
			}
		}
	}
	t.Run("the write entry is the repository", func(t *testing.T) {
		f := newFixture(t)
		repo := filepath.Join(f.project, "repo")
		gitRepo(t, f, repo)
		rt, _ := f.compile(f.load(fmt.Sprintf(head, repo)))
		held(t, rt, filepath.Join(repo, "HEAD"))
		notHeld(t, rt, filepath.Join(repo, ".git", "HEAD"), filepath.Join(repo, ".git", "HEAD.lock"), filepath.Join(repo, "README"))
	})
	t.Run("a write entry above the repository", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		repo := filepath.Join(work, "a", "repo")
		gitRepo(t, f, repo)
		rt, _ := f.compile(f.load(fmt.Sprintf(head, work)))
		held(t, rt, filepath.Join(repo, "HEAD"), filepath.Join(work, "a", ".git"), filepath.Join(work, "a", "HEAD"),
			filepath.Join(work, ".git"), filepath.Join(work, "HEAD"))
		notHeld(t, rt, filepath.Join(repo, ".git", "HEAD"), filepath.Join(work, "a", "notes"))
		if _, ok := heldRow(rt, filepath.Join(f.project, ".git")); ok {
			t.Error("a .git above the write entry, where the run can make none, is held")
		}
	})
	t.Run("a bare repository", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		bare := filepath.Join(work, "srv", "x.git")
		bareRepo(t, f, bare)
		rt, _ := f.compile(f.load(fmt.Sprintf(head, work)))
		held(t, rt, filepath.Join(bare, ".git"), filepath.Join(work, "srv", ".git"), filepath.Join(work, "srv", "HEAD"))
		notHeld(t, rt, filepath.Join(bare, "HEAD"))
	})
	t.Run("a repository whose .git is a file", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		gd := filepath.Join(f.project, "store", "wt")
		bareRepo(t, f, gd)
		wt := filepath.Join(work, "wt")
		if err := os.MkdirAll(wt, 0o755); err != nil {
			t.Fatal(err)
		}
		f.file(filepath.Join(wt, ".git"), "gitdir: "+gd+"\n", 0o644)
		rt, _ := f.compile(f.load(fmt.Sprintf(head, work)))
		for _, p := range []string{filepath.Join(wt, "HEAD"), filepath.Join(work, "HEAD")} {
			if _, ok := heldRow(rt, p); ok {
				t.Errorf("%s is held, where git stops at the repository's .git file", p)
			}
		}
	})
	t.Run("a HEAD the repository's root tracks", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		takes, other := filepath.Join(work, "takes"), filepath.Join(work, "other")
		gitRepo(t, f, takes)
		gitRepo(t, f, other)
		f.file(filepath.Join(takes, "HEAD"), "ref: refs/heads/main\n", 0o644)
		f.file(filepath.Join(other, "HEAD"), "a file of the project\n", 0o644)
		rt, _ := f.compile(f.load(fmt.Sprintf(head, work)))
		for _, root := range []string{takes, other} {
			if r, ok := heldRow(rt, filepath.Join(root, "HEAD")); !ok || r.Missing {
				t.Errorf("the HEAD %s tracks is no target: %+v %v", root, r, ok)
			}
		}
		held(t, rt, filepath.Join(takes, "commondir"), filepath.Join(takes, "objects"), filepath.Join(takes, "refs"))
		for _, n := range []string{"commondir", "objects", "refs"} {
			if _, ok := heldRow(rt, filepath.Join(other, n)); ok {
				t.Errorf("%s is held beside a HEAD git's test does not take", filepath.Join(other, n))
			}
		}
	})
	t.Run("the working folder in a repository's subfolder", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		app := filepath.Join(work, "app")
		gitRepo(t, f, app)
		cwd := filepath.Join(app, "src", "x")
		if err := os.MkdirAll(cwd, 0o755); err != nil {
			t.Fatal(err)
		}
		rt, _ := f.compile(f.load(fmt.Sprintf(head, work)), WithCwd(cwd))
		held(t, rt, filepath.Join(cwd, ".git"), filepath.Join(cwd, "HEAD"), filepath.Join(app, "src", ".git"),
			filepath.Join(app, "src", "HEAD"), filepath.Join(app, "HEAD"), filepath.Join(work, ".git"), filepath.Join(work, "HEAD"))
		notHeld(t, rt, filepath.Join(app, ".git", "HEAD"), filepath.Join(cwd, "main.go"))
	})
}
