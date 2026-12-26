// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// heldPlan previews a contract for a new project folder whose setup makes one folder, "made", and returns the fixture,
// the request and the plan; registry says whether it is saved to the user registry rather than as agent.yaml.
func heldPlan(t *testing.T, registry bool) (*fixture, NewReq, *NewPlan) {
	t.Helper()
	f := newFixture(t)
	dir := f.newProject(t, "held")
	if registry {
		f.s.Machine = config.Builtin()
		f.s.Machine.Home = f.s.Home
		f.s.Machine.Registry.Value = filepath.Join(f.dir, "registry")
	}
	text := []byte("version: 0\nname: held\ncommand: [sh]\n")
	req := NewReq{Dir: dir, Name: "held", Text: text, Session: "viewer", Registry: registry, PrepareDirectories: registry}
	res := &setup.Result{Contract: text, MakeDirs: []string{filepath.Join(dir, "made")}, Ignore: []string{"made/"}}
	req.Draft = f.s.keepDraft(req.Session, res, &NewPlan{Dir: dir, Name: req.Name, Registry: registry})
	p, err := f.s.PlanNew(context.Background(), req)
	if err != nil || !p.OK {
		t.Fatalf("preview: %v %v", err, p.Problems)
	}
	req.PrepareDirectories = false
	return f, req, p
}

// replaceFolder moves the folder at dir aside (to dir.reviewed) and makes another real folder at dir, as a process
// that can write dir's parent could; it returns the moved folder's path.
func replaceFolder(t *testing.T, dir string) string {
	t.Helper()
	moved := dir + ".reviewed"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return moved
}

func emptyFolder(t *testing.T, dir, what string) {
	t.Helper()
	if es, err := os.ReadDir(dir); err != nil || len(es) != 0 {
		t.Errorf("%s holds %v (%v); want it empty", what, es, err)
	}
}

// TestNewRefusesAProjectFolderReplacedSinceTheReview: the project folder replaced by another real folder (no link)
// between the review and Save is refused as stale, and nothing is made in the replacement or in the reviewed folder.
// The review and Save are two requests, so the device and inode recorded at the review, bound in its acknowledgement,
// are what Save checks the folder it opens against. For the registry, before, only the registry's own folder was
// bound: Save made the plan's folders in the replacement and left them.
func TestNewRefusesAProjectFolderReplacedSinceTheReview(t *testing.T) {
	for _, registry := range []bool{false, true} {
		t.Run(map[bool]string{false: "agent.yaml", true: "registry"}[registry], func(t *testing.T) {
			f, req, p := heldPlan(t, registry)
			moved := replaceFolder(t, req.Dir)
			if _, err := f.s.CreateNew(context.Background(), req, p.Base); !errors.Is(err, ErrStale) {
				t.Fatalf("CreateNew in a replaced folder = %v; want ErrStale", err)
			}
			emptyFolder(t, req.Dir, "the replacement")
			emptyFolder(t, moved, "the reviewed folder")
			if registry {
				if _, err := os.Lstat(filepath.Join(f.dir, "registry", "agents", "held.yaml")); err == nil {
					t.Error("the registry entry was saved for a replaced project folder")
				}
			}
		})
	}
}

// recordingCreator is a Writer whose Create records whether the replacement folder held the plan's folder when the
// contract was to be written, and refuses.
type recordingCreator struct {
	Writer
	replacement string
	asked       *bool
	sawMade     *bool
}

func (w recordingCreator) Create(context.Context, string, []byte, rulefile.Change) (*rulefile.Entry, error) {
	*w.asked = true
	if _, err := os.Lstat(filepath.Join(w.replacement, "made")); err == nil {
		*w.sawMade = true
	}
	return nil, errors.New("refused by the test writer")
}

// TestNewChecksTheFolderItOpensAgainstTheReview: the folder replaced after Save loaded the review and before it opened
// the project folder (newStep "before-hold") is refused before anything is made: no folder appears in the
// replacement, even for a moment, and the contract's writer is never asked. Before, Save checked the folder by path,
// then made the folders by path again, in the replacement, and removed them only after the writer refused.
func TestNewChecksTheFolderItOpensAgainstTheReview(t *testing.T) {
	f, req, p := heldPlan(t, false)
	var moved string
	newStep = func(stage string) {
		if stage == "before-hold" {
			moved = replaceFolder(t, req.Dir)
		}
	}
	t.Cleanup(func() { newStep = nil })
	asked, sawMade := false, false
	f.s.Writer = recordingCreator{Writer: localWriter{f.s.guard()}, replacement: req.Dir, asked: &asked, sawMade: &sawMade}
	if _, err := f.s.CreateNew(context.Background(), req, p.Base); !errors.Is(err, ErrStale) {
		t.Fatalf("CreateNew = %v; want ErrStale", err)
	}
	if asked || sawMade {
		t.Errorf("the writer was asked (%v) and saw the plan's folder in the replacement (%v)", asked, sawMade)
	}
	emptyFolder(t, req.Dir, "the replacement")
	emptyFolder(t, moved, "the reviewed folder")
}

// TestNewWritesInTheFolderItHolds: once Save has opened the project folder and found it the one reviewed
// (newStep "held"), the path is never resolved again: the folder replaced then does not take the plan's folder or
// agent.yaml, which land in the reviewed folder, wherever it was moved.
func TestNewWritesInTheFolderItHolds(t *testing.T) {
	f, req, p := heldPlan(t, false)
	var moved string
	newStep = func(stage string) {
		if stage == "held" {
			moved = replaceFolder(t, req.Dir)
		}
	}
	t.Cleanup(func() { newStep = nil })
	out, err := f.s.CreateNew(context.Background(), req, p.Base)
	if err != nil {
		t.Fatalf("CreateNew = %v", err)
	}
	if !slices.Equal(out.Made, []string{"made"}) {
		t.Errorf("made %q", out.Made)
	}
	emptyFolder(t, req.Dir, "the replacement")
	for _, name := range []string{"made", NewFile} {
		if _, err := os.Lstat(filepath.Join(moved, name)); err != nil {
			t.Errorf("%s is not in the reviewed folder: %v", name, err)
		}
	}
}
