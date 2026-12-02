// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"strings"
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
		"unclean":          r.home + "/./proj/.tego",
		"dot-dot":          r.home + "/proj/../proj/.tego",
		"owns own folder":  r.home + "/./.tego",
		"symlinked parent": r.path("link/proj/.tego"),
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
	// and the clean one is still planned
	p := &uninstallPlan{}
	r.env.planProjectStates(p, &createdList{Version: 1, Things: []createdThing{{Kind: createdProject, Path: r.path("proj/.tego")}}})
	if len(p.steps) != 1 || len(p.left) != 0 {
		t.Errorf("a clean project path is not planned: %d steps, left %q", len(p.steps), p.left)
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
	if !strings.Contains(r.out.String(), notOneTegoWrote) {
		t.Errorf("not named:\n%s", r.out)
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
