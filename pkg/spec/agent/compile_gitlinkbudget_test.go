// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestDenyWriteSearchLinkBudgetCountsProbesThroughAGitLink: a .git link whose text walks a link of its own costs what
// its chain makes it on each probe the search makes through it, not once: sixty repositories whose .git leads through a
// link into one shared git directory, each probed through its link for the git directory's four names, pass the link
// budget and refuse the compile.
func TestDenyWriteSearchLinkBudgetCountsProbesThroughAGitLink(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	shared := filepath.Join(f.root, "shared")
	plantGitDir(t, f, filepath.Join(shared, "x.git"), func(int) string { return "none" })
	mkdir(t, work)
	mustSymlink(t, shared, filepath.Join(work, "l"))
	for i := 0; i < 60; i++ {
		d := filepath.Join(work, "d"+strconv.Itoa(i))
		mkdir(t, d)
		mustSymlink(t, "../l/x.git", filepath.Join(d, ".git"))
	}
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"), f.machine, f.opts()...)
	if err == nil || rt != nil || !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.IsError() && strings.Contains(d.Message, "walks through a symlink")
	}) {
		t.Fatalf("60 .git links through a link, each probed four times through it, compiled (table %v, error %v)\n%s", rt != nil, err, render(ds))
	}
}

// TestRepoToolCheckoutsCostNoLinkWalks: the repo tool's checkouts, whose .git links into .repo/projects and whose git
// directories link hooks and objects into .repo/project-objects, each link's text walking no other link, cost the
// search's link budget nothing: two hundred of them beneath one write entry compile, each held through its .git link.
func TestRepoToolCheckoutsCostNoLinkWalks(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	const checkouts = 200
	for i := 0; i < checkouts; i++ {
		name := "p" + strconv.Itoa(i)
		gd := filepath.Join(work, ".repo", "projects", name+".git")
		objects := filepath.Join(work, ".repo", "project-objects", name+".git")
		for _, d := range []string{filepath.Join(gd, "refs"), filepath.Join(objects, "objects"), filepath.Join(objects, "hooks"), filepath.Join(work, name)} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
		f.file(filepath.Join(gd, "config"), "[core]\n", 0o644)
		mustSymlink(t, "../../project-objects/"+name+".git/objects", filepath.Join(gd, "objects"))
		mustSymlink(t, "../../project-objects/"+name+".git/hooks", filepath.Join(gd, "hooks"))
		mustSymlink(t, "../.repo/projects/"+name+".git", filepath.Join(work, name, ".git"))
	}
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"), f.machine, f.opts()...)
	if err != nil || rt == nil {
		t.Fatalf("%d repo tool checkouts refused the compile: %v\n%s", checkouts, err, render(ds))
	}
	for i := 0; i < checkouts; i++ {
		dot := filepath.Join(work, "p"+strconv.Itoa(i), ".git")
		config := filepath.Join(work, ".repo", "projects", "p"+strconv.Itoa(i)+".git", "config")
		if !slices.ContainsFunc(rt.DenyWrite, func(r FSRule) bool { return strings.HasPrefix(r.Path, dot+"/") && r.Resolved == config }) {
			t.Errorf("checkout %d's config is not held through its .git link: %v", i, denyWritePaths(rt))
			break
		}
	}
}
