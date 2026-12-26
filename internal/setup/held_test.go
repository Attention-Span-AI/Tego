// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/presets"
)

// composedPi is the rules file tego setup writes for Pi, composed for a new project folder.
func composedPi(t *testing.T) (dir string, res *Result) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// src/ and not the project: these rules are checked as a file inside it, which a run may not write.
	if err := os.Mkdir(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err = Compose(Options{Presets: []string{"no-secrets,no-prod,repo-only-writes"}, Agent: "pi", Name: "pi", Dir: dir,
		Home: t.TempDir(), Interactive: true, Writes: []string{"src/"}, MemoryBytes: 16 << 30})
	if err != nil {
		t.Fatal(err)
	}
	return dir, res
}

// piPath puts an empty program named pi on a PATH of its own, so the rules compile.
func piPath(t *testing.T) CheckEnv {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "pi"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return CheckEnv{Options: []agent.CompileOption{agent.WithPATH(bin + ":/usr/bin:/bin")}}
}

// TestPiRulesHoldWhatPiLoadsLater: the rules Tego writes for Pi let a run write Pi's own folder and refuse every place
// of it Pi loads at its next start; Tego makes each place, and what Pi writes for itself stays open.
func TestPiRulesHoldWhatPiLoadsLater(t *testing.T) {
	dir, res := composedPi(t)
	env := piPath(t)
	// The folder above the write entry only: a run makes that entry itself, and the held places before it compiles.
	if err := os.Mkdir(filepath.Join(dir, ".tego"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ds, ok := Check(res.Contract, dir, env); !ok {
		t.Fatalf("the rules do not pass a check before their places are made: %v", ds)
	}
	if err := os.Remove(filepath.Join(dir, ".tego")); err != nil {
		t.Fatal(err)
	}
	made, ds, ok, err := Apply(res, dir, env)
	if err != nil || !ok {
		t.Fatalf("Apply: %v %v", err, ds)
	}
	c, _, err := agent.LoadBytes("pi.yaml", res.Contract, (&agent.ProfileChain{}).WithBuiltin(presets.Source{}))
	if err != nil {
		t.Fatal(err)
	}
	// No WithMadeAtStart: as a run compiles them, every place there.
	rt, cds, err := agent.Compile(c, config.Builtin(), append([]agent.CompileOption{agent.Offline(), agent.WithCwd(dir)}, env.Options...)...)
	if err != nil {
		t.Fatalf("compile: %v %v", err, cds)
	}
	refused := func(rel string) bool {
		return slices.ContainsFunc(rt.DenyWrite, func(r agent.FSRule) bool {
			return !r.BuiltIn && agent.Covers(r.Canonical(), filepath.Join(dir, rel))
		})
	}
	held := agentknow.ByProgram("pi").Needs.Held
	if len(held) < 16 {
		t.Fatalf("only %d held places", len(held))
	}
	for _, h := range held {
		rel := ".tego/pi/" + h.Name
		if !refused(filepath.Clean(rel)) || h.Folder() && !refused(rel+"planted") {
			t.Errorf("%s: no fs.deny_write row holds it", rel)
		}
		if !slices.Contains(made, filepath.Clean(rel)) {
			t.Errorf("%s was not made (made: %v)", rel, made)
		}
		st, err := os.Lstat(filepath.Join(dir, rel))
		if err != nil || st.IsDir() != h.Folder() {
			t.Errorf("%s: %v, folder %v", rel, err, h.Folder())
			continue
		}
		if !h.Folder() {
			text, err := os.ReadFile(filepath.Join(dir, rel))
			if err != nil || string(text) != h.Text || st.Mode().Perm() != 0o600 {
				t.Errorf("%s holds %q (mode %v, %v), want %q and 0600", rel, text, st.Mode(), err, h.Text)
			}
		}
	}
	for _, rel := range []string{".tego/pi/sessions/x.jsonl", ".tego/pi/models-store.json", ".tego/pi/settings.json.lock", ".tego/pi/auth.json.lock"} {
		if refused(rel) {
			t.Errorf("%s is refused, and Pi writes it itself", rel)
		}
	}
	if !strings.Contains(string(res.Contract), "/login") {
		t.Error("the file does not say how to sign in")
	}
	Remove(made, dir)
	if _, err := os.Lstat(filepath.Join(dir, ".tego")); !os.IsNotExist(err) {
		t.Errorf("taking back what was made left .tego: %v", err)
	}
}

// TestMakeHeldLeavesWhatIsThere: a person's own file, or a link, at a held place stays as it is; taking back removes
// nothing that changed since; and nothing is made through a link on the way.
func TestMakeHeldLeavesWhatIsThere(t *testing.T) {
	dir, res := composedPi(t)
	own := filepath.Join(dir, ".tego/pi")
	elsewhere := t.TempDir()
	for _, err := range []error{os.MkdirAll(own, 0o755), os.WriteFile(filepath.Join(own, "settings.json"), []byte(`{"theme":"mine"}`), 0o644),
		os.WriteFile(filepath.Join(own, "CLAUDE.md"), []byte("mine"), 0o644), os.Symlink(elsewhere, filepath.Join(own, "skills"))} {
		if err != nil {
			t.Fatal(err)
		}
	}
	made, err := CreateContext(t.Context(), res, dir)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(made, ".tego/pi/settings.json") || slices.Contains(made, ".tego/pi/skills") {
		t.Errorf("made over what was there: %v", made)
	}
	if said := StandsBefore(dir, made); len(said) != 1 || !strings.Contains(said[0], "CLAUDE.md") {
		t.Errorf("StandsBefore = %q, want one line naming CLAUDE.md, which Pi no longer reads", said)
	}
	if err := os.WriteFile(filepath.Join(own, "models.json"), []byte(`{"providers":{"x":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	Remove(made, dir)
	for name, there := range map[string]bool{"settings.json": true, "CLAUDE.md": true, "skills": true, "models.json": true, "auth.json": false, "bin": false} {
		if _, err := os.Lstat(filepath.Join(own, name)); (err == nil) != there {
			t.Errorf("after taking back, %s there = %v, want %v", name, err == nil, there)
		}
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Errorf("something was made through the link: %v", ents)
	}

	linked, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(linked, ".tego")); err != nil {
		t.Fatal(err)
	}
	root, err := beneath.Root(linked)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if made, err := MakeHeldAt(t.Context(), root, linked, []string{".tego/pi/auth.json", "src/other"}); err == nil || len(made) != 0 {
		t.Errorf("made %v through a link (%v)", made, err)
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Errorf("something was made through the link: %v", ents)
	}
}

// TestAHeldFileIsMadeWhole: a disk that is full while Tego writes a held file leaves nothing at its name, and the next run
// makes it. An empty one stayed for good: the agent could not read its settings, and no run may repair them.
//
// The size limit that stands in for the full disk is the process's, so a child sets it for itself.
func TestAHeldFileIsMadeWhole(t *testing.T) {
	const child = "TEGO_TEST_HELD_FILE_CHILD"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAHeldFileIsMadeWhole$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS: TestAHeldFileIsMadeWhole")) {
			t.Fatalf("the child: %v\n%s", err, out)
		}
		return
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := beneath.Root(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	const held = ".tego/pi/auth.json"
	made, err := MakeHeldAt(t.Context(), root, dir, []string{held})
	if e := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); e != nil {
		t.Fatal(e)
	}
	if err == nil || slices.Contains(made, held) {
		t.Errorf("a write that failed made %v (%v)", made, err)
	}
	if ents, err := os.ReadDir(filepath.Join(dir, ".tego/pi")); err != nil || len(ents) != 0 {
		t.Errorf("a write that failed left %v (%v)", ents, err)
	}
	if made, err := MakeHeldAt(t.Context(), root, dir, []string{held}); err != nil || !slices.Contains(made, held) {
		t.Errorf("the next run made %v (%v)", made, err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, held)); err != nil || string(got) != "{}\n" {
		t.Errorf("%s holds %q (%v)", held, got, err)
	}
}

// TestUnmakeableSeesTheFolderOfAHeldPlace: a run makes an agent's held places before it compiles, so a link where the
// folder of one is expected stops the write, and Unmakeable says so for the preview, with no folder of MakeDirs on
// the way.
func TestUnmakeableSeesTheFolderOfAHeldPlace(t *testing.T) {
	dir, res := composedPi(t)
	held := &Result{Held: res.Held}
	if err := Unmakeable(held, dir); err != nil {
		t.Fatalf("nothing is on the way yet: %v", err)
	}
	link := filepath.Join(dir, ".tego")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if err := Unmakeable(held, dir); err == nil || !strings.Contains(err.Error(), link+" is a symbolic link") {
		t.Errorf("Unmakeable = %v; want it to name the link %s", err, link)
	}
}

// TestHeldPlacesAreOfTheProject: only an entry that names a held place of the project the run starts in is made.
func TestHeldPlacesAreOfTheProject(t *testing.T) {
	got := HeldPlaces("/w/p", []string{"./.tego/pi/extensions/", "/w/p/.tego/pi/auth.json", "./secrets/", "/w/q/.tego/pi/bin", "../p/.tego/pi/bin",
		"~/.tego/pi/bin", ".tego/pi/sessions", ".tego/pi/extensions/x"})
	if want := []string{".tego/pi/extensions", ".tego/pi/auth.json"}; !slices.Equal(got, want) {
		t.Errorf("HeldPlaces = %v, want %v", got, want)
	}
}
