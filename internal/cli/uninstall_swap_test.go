// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// afterPlan runs swap once, when the removal starts its first step: the plan is made by then and no step has run.
func (r *uninstallRig) afterPlan(swap func()) {
	inner, done := r.env.systemctl, false
	r.env.systemctl = func(ctx context.Context, args ...string) (string, error) {
		if args[0] == "stop" && !done {
			done = true
			swap()
		}
		return inner(ctx, args...)
	}
}

const changedWhileRunning = "changed while this ran: not removed"

// A program that can write the folder above a project swaps the project for a link to the home after the plan: the
// home's own .tego, with the records, must not go.
func TestUninstallEverythingNeverRemovesTheHomesTegoThroughASwappedProjectFolder(t *testing.T) {
	r := newRig(t)
	write(t, r.path("work/proj/.tego/cache/x"), "cache")
	// the home's .tego holds run scratch only, so the project step's own check would let it go
	if err := os.RemoveAll(r.path(".tego")); err != nil {
		t.Fatal(err)
	}
	write(t, r.path(".tego/cache/marker"), "records")
	rigList(r, createdThing{Kind: createdProject, Path: r.path("work/proj/.tego")})
	r.afterPlan(func() {
		if err := os.Rename(r.path("work/proj"), r.path("work/proj-moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(r.home, r.path("work/proj")); err != nil {
			t.Fatal(err)
		}
	})
	// yes to the removal, no to deleting the records, yes to what else Tego made
	r.env.everything, r.env.yes, r.env.interactive, r.env.deleteRecords = false, false, true, false
	if code := r.run("y\nn\ny\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if !r.exists(".tego/cache/marker") {
		t.Errorf("the home's .tego was removed through the swapped project folder:\n%s", r.out)
	}
	if !r.exists("work/proj-moved/.tego/cache/x") {
		t.Errorf("the project's own .tego was removed although the folder had changed")
	}
	if !strings.Contains(r.out.String(), "~/work/proj/.tego: "+changedWhileRunning) {
		t.Errorf("the last screen does not name the folder:\n%s", r.out)
	}
}

// The same swap to another project's folder: that folder's .tego (empty of anything of theirs) survives too.
func TestUninstallEverythingKeepsAnotherProjectsTegoWhenTheProjectIsSwapped(t *testing.T) {
	r := newRig(t)
	write(t, r.path("proj-a/.tego/cache/x"), "cache")
	write(t, r.path("proj-b/.tego/cache/y"), "cache")
	rigList(r, createdThing{Kind: createdProject, Path: r.path("proj-a/.tego")})
	r.afterPlan(func() {
		if err := os.Rename(r.path("proj-a"), r.path("proj-a-moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(r.path("proj-b"), r.path("proj-a")); err != nil {
			t.Fatal(err)
		}
	})
	r.everythingYes()
	if !r.exists("proj-b/.tego/cache/y") {
		t.Errorf("another project's .tego was removed through the swapped folder:\n%s", r.out)
	}
	if !strings.Contains(r.out.String(), "~/proj-a/.tego: "+changedWhileRunning) {
		t.Errorf("the last screen does not name the folder:\n%s", r.out)
	}
}

// The .tego folder itself replaced by a link after the plan.
func TestUninstallEverythingKeepsATegoFolderReplacedByALinkAfterThePlan(t *testing.T) {
	r := newRig(t)
	outside := t.TempDir()
	write(t, filepath.Join(outside, "precious"), "keep\n")
	write(t, r.path("proj/.tego/cache/x"), "cache")
	rigList(r, createdThing{Kind: createdProject, Path: r.path("proj/.tego")})
	r.afterPlan(func() {
		if err := os.RemoveAll(r.path("proj/.tego")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, r.path("proj/.tego")); err != nil {
			t.Fatal(err)
		}
	})
	r.everythingYes()
	if r.read2(filepath.Join(outside, "precious")) != "keep\n" {
		t.Errorf("a file behind the link was removed")
	}
	if st, err := os.Lstat(r.path("proj/.tego")); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was removed or replaced:\n%s", r.out)
	}
	if !strings.Contains(r.out.String(), "~/proj/.tego: "+changedWhileRunning) {
		t.Errorf("the last screen does not name the folder:\n%s", r.out)
	}
}

// A project's .tego that is one folder and stays one folder still goes, the unchanged case.
func TestUninstallEverythingStillRemovesAnUnchangedProjectTegoFolder(t *testing.T) {
	r := newRig(t)
	write(t, r.path("proj/.tego/cache/x"), "cache")
	write(t, r.path("proj/.tego/tmp/y"), "tmp")
	rigList(r, createdThing{Kind: createdProject, Path: r.path("proj/.tego")})
	r.afterPlan(func() {})
	r.everythingYes()
	if r.exists("proj/.tego") || !r.exists("proj") {
		t.Errorf("an unchanged project .tego stayed, or its project went:\n%s", r.out)
	}
	if strings.Contains(r.out.String(), changedWhileRunning) {
		t.Errorf("an unchanged folder was reported as changed:\n%s", r.out)
	}
}

// The sample project swapped for a link to another folder after the plan: its .tego scratch and its files are not
// touched there.
func TestUninstallEverythingKeepsTheFolderBehindASwappedSample(t *testing.T) {
	r := newRig(t)
	th := rigSample(r)
	th.Dirs = append(th.Dirs, ".tego")
	write(t, r.path("tego-sample/.tego/cache/x"), "cache")
	other := r.path("other")
	write(t, filepath.Join(other, ".tego/cache/z"), "cache")
	write(t, filepath.Join(other, "package.json"), rigSampleFiles["package.json"])
	rigList(r, th)
	r.afterPlan(func() {
		if err := os.Rename(r.path("tego-sample"), r.path("tego-sample-moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, r.path("tego-sample")); err != nil {
			t.Fatal(err)
		}
	})
	r.everythingYes()
	if !r.exists("other/.tego/cache/z") || !r.exists("other/package.json") {
		t.Errorf("the folder behind the swapped sample was touched:\n%s", r.out)
	}
	if !strings.Contains(r.out.String(), "~/tego-sample: "+changedWhileRunning) {
		t.Errorf("the last screen does not name the sample:\n%s", r.out)
	}
}
