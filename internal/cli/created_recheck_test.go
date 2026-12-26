// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// The list is checked again when it is used (ADR 0172): a line somebody else wrote into created.json must not be able to name
// something outside what Tego could have made.

const notOneTegoWrote = "not removed: the list's entry is not one Tego could have written"

// A file or folder name inside a sample entry that leaves the sample's folder is refused, and the entry is named.
func TestUninstallEverythingRefusesNamesThatLeaveTheSampleFolder(t *testing.T) {
	victim := "console.log('mine')\n"
	for name, th := range map[string]func(r *uninstallRig) createdThing{
		"dot-dot file": func(r *uninstallRig) createdThing {
			return createdThing{Kind: createdSample, Path: r.path("tego-sample"), MadeDir: true,
				Files: map[string]string{"../work/src/main.go": sha256Hex([]byte(victim))}}
		},
		"nested dot-dot file": func(r *uninstallRig) createdThing {
			return createdThing{Kind: createdSample, Path: r.path("tego-sample"), MadeDir: true,
				Files: map[string]string{"src/../../work/src/main.go": sha256Hex([]byte(victim))}}
		},
		"absolute file": func(r *uninstallRig) createdThing {
			return createdThing{Kind: createdSample, Path: r.path("tego-sample"), MadeDir: true,
				Files: map[string]string{r.path("work/src/main.go"): sha256Hex([]byte(victim))}}
		},
		"dot-dot folder": func(r *uninstallRig) createdThing {
			return createdThing{Kind: createdSample, Path: r.path("tego-sample"), MadeDir: true, Dirs: []string{"../work/src"}}
		},
		"unclean file": func(r *uninstallRig) createdThing {
			return createdThing{Kind: createdSample, Path: r.path("tego-sample"), MadeDir: true,
				Files: map[string]string{"./a//b": sha256Hex([]byte(victim))}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			write(t, r.path("work/src/main.go"), victim)
			if err := os.MkdirAll(r.path("tego-sample"), 0o700); err != nil {
				t.Fatal(err)
			}
			rigList(r, th(r))
			if code := r.everythingYes(); code != identity.ExitOK {
				t.Fatalf("exit %d\n%s", code, r.out)
			}
			if r.read("work/src/main.go") != victim {
				t.Errorf("a file outside the sample folder was removed")
			}
			if !r.exists("work/src") {
				t.Errorf("a folder outside the sample folder was removed")
			}
			if out := r.out.String(); !strings.Contains(out, "~/tego-sample: "+notOneTegoWrote) {
				t.Errorf("the entry that was skipped is not named:\n%s", out)
			}
			if !r.exists(".config/tego/created.json") {
				t.Errorf("the list went although it names something that was not removed")
			}
		})
	}
}

// A project-state path must be clean, under the home after resolving, named .tego, and not Tego's own ~/.tego.
func TestUninstallRefusesProjectStatePathsThatAreNotWhatTegoWrote(t *testing.T) {
	r := newRig(t)
	write(t, r.path("proj/.tego/cache/x"), "cache")
	outside := t.TempDir()
	write(t, filepath.Join(outside, "proj/.tego/cache/y"), "cache")
	if err := os.Symlink(outside, r.path("link")); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"unclean":         r.home + "/./proj/.tego",
		"dot-dot":         r.home + "/proj/../proj/.tego",
		"owns own folder": r.home + "/./.tego",
	}
	for name, path := range cases {
		list := &createdList{Version: 1, Things: []createdThing{{Kind: createdProject, Path: path}}}
		p := &uninstallPlan{}
		r.env.planProjectStates(p, list)
		if len(p.steps) != 0 {
			t.Errorf("%s: %q was planned for removal", name, path)
		}
		if len(p.left) != 1 || !strings.Contains(p.left[0], notOneTegoWrote) {
			t.Errorf("%s: %q is not named as one Tego did not write: %q", name, path, p.left)
		}
	}
	// A project outside the home is one Tego worked in: its folder is named, never removed, and one that is gone is not named.
	for path, left := range map[string]int{filepath.Join(outside, "proj/.tego"): 1, filepath.Join(outside, "gone/.tego"): 0} {
		p := &uninstallPlan{}
		r.env.planProjectStates(p, &createdList{Version: 1, Things: []createdThing{{Kind: createdProject, Path: path}}})
		if len(p.steps) != 0 || len(p.left) != left || left == 1 && !strings.Contains(p.left[0], "this project is outside your home folder") {
			t.Errorf("%s: %d steps, left %q", path, len(p.steps), p.left)
		}
	}
	// Behind a link out of the home only the place the list names is Tego's: the one it made it in.
	behind := createdThing{Kind: createdProject, Path: r.path("link/proj/.tego")}
	for at, steps := range map[string]int{"": 0, "/elsewhere/proj/.tego": 0, filepath.Join(outside, "proj/.tego"): 1} {
		p := &uninstallPlan{}
		behind.At = at
		r.env.planProjectStates(p, &createdList{Version: 1, Things: []createdThing{behind}})
		if len(p.steps) != steps || len(p.left) != 1-steps {
			t.Errorf("listed at %q: %d steps, left %q", at, len(p.steps), p.left)
		}
	}
	// and the clean one is still planned
	p := &uninstallPlan{}
	r.env.planProjectStates(p, &createdList{Version: 1, Things: []createdThing{{Kind: createdProject, Path: r.path("proj/.tego")}}})
	if len(p.steps) != 1 || len(p.left) != 0 {
		t.Errorf("a clean project path is not planned: %d steps, left %q", len(p.steps), p.left)
	}
}

// TestARemovalForgetsTheProjectsItCanDoNothingFor: a project that is gone is dropped from the list, and one outside the home,
// which is named once and never removed, does not keep the list.
func TestARemovalForgetsTheProjectsItCanDoNothingFor(t *testing.T) {
	r := newRig(t)
	outside := filepath.Join(t.TempDir(), "proj/.tego")
	write(t, filepath.Join(outside, "cache/y"), "cache")
	rigList(r, createdThing{Kind: createdProject, Path: outside}, createdThing{Kind: createdProject, Path: r.path("gone/.tego")})
	if code := r.run("y\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if got := r.list().of(createdProject); len(got) != 1 || got[0].Path != outside {
		t.Errorf("after a plain removal the list names %+v, want the folder that is there alone", got)
	}
	r = newRig(t)
	rigList(r, createdThing{Kind: createdProject, Path: outside})
	if code := r.everythingYes(); code != identity.ExitOK || !strings.Contains(r.out.String(), outside+": not removed: this project is outside your home folder") {
		t.Errorf("exit %d\n%s", code, r.out)
	}
	if r.exists(createdRel) {
		t.Errorf("the list stays for a folder no removal takes:\n%s", r.out)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("a folder outside the home was removed: %v", err)
	}
}

// The same through the whole command: the symlinked parent's folder stays.
func TestUninstallEverythingKeepsAProjectFolderBehindALinkedParent(t *testing.T) {
	r := newRig(t)
	outside := t.TempDir()
	write(t, filepath.Join(outside, "proj/.tego/cache/y"), "cache")
	if err := os.Symlink(outside, r.path("link")); err != nil {
		t.Fatal(err)
	}
	rigList(r, createdThing{Kind: createdProject, Path: r.path("link/proj/.tego")})
	r.everythingYes()
	if _, err := os.Stat(filepath.Join(outside, "proj/.tego/cache/y")); err != nil {
		t.Errorf("a folder behind a linked parent was removed:\n%s", r.out)
	}
	if !strings.Contains(r.out.String(), "~/link/proj/.tego: not removed: a link leads out of your home") {
		t.Errorf("not named:\n%s", r.out)
	}
}

// Many of Tego's own steps write a line at the same moment (two setups, a run that adopts the installer's note): every
// line stays.
func TestNoLineIsLostBesideOthers(t *testing.T) {
	home := t.TempDir()
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			if err := listCreated(home, createdThing{Kind: createdFolder, Path: filepath.Join(home, fmt.Sprint(i))}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	c, err := loadCreated(home)
	if err != nil || len(c.Things) != 40 {
		t.Errorf("%d lines of 40 (%v)", len(c.Things), err)
	}
}

// A list of 50 MB is not read into memory.
func TestTheListIsReadWithASizeCap(t *testing.T) {
	r := newRig(t)
	big := make([]byte, 50<<20)
	for i := range big {
		big[i] = ' '
	}
	copy(big, `{"version":1,"things":[]}`)
	write(t, r.path(createdRel), string(big))
	if _, err := loadCreated(r.home); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("a 50 MB list was read: %v", err)
	}
	// the removal says so and goes on with what can be shown to be Tego's
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if !strings.Contains(r.out.String(), "Could not read the list of what Tego made") {
		t.Errorf("an unreadable list is not said:\n%s", r.out)
	}
}
