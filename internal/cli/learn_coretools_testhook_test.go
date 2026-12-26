// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks

package cli

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
)

// gnuCoreutilsMarkers are the strings agent's dispatcherKind recognises GNU's single-binary coreutils by.
const gnuCoreutilsMarkers = "\x00--coreutils-prog=\x00--coreutils-prog-shebang=\x00%s: unknown program %s\n\x00Execute the PROGRAM_NAME built-in program with the given PARAMETERS.\n\x00"

// rustCoreutilsMarkers are the strings agent's dispatcherKind recognises the Rust core tools by.
const rustCoreutilsMarkers = "\x00uucore\x00coreutils 0.13.0 (multi-call binary)\x00"

// TestLearnProposesEachRustToolByName (ADR 0174 D23): a run that started mkdir, rm and ls from the Rust core tools' one
// file (NixOS's uutils-coreutils-noprefix: one file under the profile's link names) learns each tool by its name, never
// the store path of coreutils; a start of the file as coreutils itself is left out with its reason; and the learned
// contract, compiled as tego run compiles it, admits each of those starts and refuses a tool the run did not start.
func TestLearnProposesEachRustToolByName(t *testing.T) {
	h := newNixLearnHost(t)
	core := h.storeFile("uuuu4444uuuu4444uuuu4444uuuu4444-uutils-coreutils-noprefix-0.13.0/bin/coreutils", string(elfStatic())+rustCoreutilsMarkers)
	for _, n := range []string{"mkdir", "rm", "ls", "cat"} {
		if err := syscall.Symlink("coreutils", filepath.Join(filepath.Dir(core), n)); err != nil {
			t.Fatal(err)
		}
		h.link(n, filepath.Join(filepath.Dir(core), n))
	}
	h.link("coreutils", core)
	sys := func(n string) string { return filepath.Join(h.sys, n) }
	dirs := []string{h.sys}
	starts := []ranExec{{sys("mkdir"), "mkdir"}, {sys("rm"), "rm"}, {sys("ls"), "ls"}}
	out := h.learned(dirs, []string{"bash", "-c", "make"}, ranExec{h.sysBash, "bash"}, append(starts, ranExec{core, "coreutils"})...)
	for _, l := range strings.Split(execSection(out), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "- ") && strings.Contains(l, h.store) {
			t.Errorf("a store path is an entry: %s", l)
		}
	}
	if !strings.Contains(out, core+" as coreutils") || !strings.Contains(out, "the Rust core tools as one program file, whose path would admit every program it holds, so it is not written (ADR 0174 D23)") {
		t.Errorf("the start of coreutils itself is not listed as left out:\n%s", out)
	}
	for _, n := range []string{"mkdir", "rm", "ls"} {
		if entryLine(out, n) == "" {
			t.Errorf("no entry %q:\n%s", n, out)
		}
	}
	for _, n := range []string{"coreutils", "cat"} {
		if l := entryLine(out, n); l != "" {
			t.Errorf("%s, which the run did not start as a tool, is an entry: %s", n, l)
		}
	}
	rt := h.compiled(out, dirs)
	var st syscall.Stat_t
	if err := syscall.Stat(core, &st); err != nil {
		t.Fatal(err)
	}
	start := func(path, argv0 string) *execmatch.Facts {
		return &execmatch.Facts{Requested: filepath.Base(path), Path: path, Image: "coreutils", ID: execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}, //nolint:unconvert // Dev's type differs by platform
			HasID: true, Links: 1, Argv: []string{argv0}, Argv0: argv0, ArgvComplete: true, HardlinksProtected: true}
	}
	if rt.ExecCommands == nil {
		t.Fatalf("the learned contract has no command rules, so every tool of the file starts:\n%s", out)
	}
	for _, s := range starts {
		if rt.ExecCommands.Index.Decide(start(s.path, s.argv0)).Outcome == execmatch.OutcomeRefused {
			t.Errorf("the learned contract refuses %s started as %s:\n%s", s.path, s.argv0, out)
		}
	}
	if rt.ExecCommands.Index.Decide(start(sys("cat"), "cat")).Outcome != execmatch.OutcomeRefused {
		t.Errorf("the learned contract starts cat, which the run never started:\n%s", out)
	}
}

// TestLearnProposesEachCoreToolByName is condition 8 of ADR 0174 D18's review: a NixOS run of a build that started
// mkdir, rm and cp (one GNU coreutils file under the profile's link names), and ls started as cat (`exec -a cat ls`, which
// GNU runs as cat), learns each program GNU ran by its name, never the store path of coreutils, and the learned contract,
// compiled as tego run compiles it, admits every one of those starts by the name it was started under.
func TestLearnProposesEachCoreToolByName(t *testing.T) {
	h := newNixLearnHost(t)
	core := h.storeFile("xrb636k3qhq1zp44466r4ira4hz8wirg-coreutils-full-9.12/bin/coreutils", string(elfStatic())+gnuCoreutilsMarkers)
	for _, n := range []string{"mkdir", "rm", "cp", "ls", "cat"} {
		if err := syscall.Symlink("coreutils", filepath.Join(filepath.Dir(core), n)); err != nil {
			t.Fatal(err)
		}
		h.link(n, filepath.Join(filepath.Dir(core), n))
	}
	// NixOS links coreutils-full's own file as coreutils into the profile, so the name reaches the file on the recorded PATH.
	h.link("coreutils", core)
	sys := func(n string) string { return filepath.Join(h.sys, n) }
	dirs := []string{h.sys}
	starts := []ranExec{{sys("mkdir"), "mkdir"}, {sys("rm"), "rm"}, {sys("cp"), "cp"}, {sys("ls"), "ls"}, {sys("ls"), "cat"}}
	// The store's file started as coreutils itself (coreutils --coreutils-prog=rm): no name on the PATH reaches it, and its
	// path would admit every program it holds, so it is left out with its reason, never written.
	out := h.learned(dirs, []string{"bash", "-c", "make"}, ranExec{h.sysBash, "bash"}, append(starts, ranExec{core, "coreutils"}, ranExec{core, ""})...)
	for _, l := range strings.Split(execSection(out), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "- ") && strings.Contains(l, h.store) {
			t.Errorf("a store path is an entry: %s", l)
		}
	}
	for _, as := range []string{core + " as coreutils", core + " as "} {
		if !strings.Contains(out, as) {
			t.Errorf("the start %q is not listed as left out:\n%s", as, out)
		}
	}
	if !strings.Contains(out, "GNU's core tools as one program file, whose path would admit every program it holds, so it is not written (ADR 0174 D18)") {
		t.Errorf("the start of coreutils itself is not listed as left out:\n%s", out)
	}
	for _, n := range []string{"mkdir", "rm", "cp", "ls", "cat"} {
		if entryLine(out, n) == "" {
			t.Errorf("no entry %q:\n%s", n, out)
		}
	}
	if l := entryLine(out, "coreutils"); l != "" {
		t.Errorf("coreutils, which keeps the whole file, is an entry: %s", l)
	}
	rt := h.compiled(out, dirs)
	var st syscall.Stat_t
	if err := syscall.Stat(core, &st); err != nil {
		t.Fatal(err)
	}
	for _, s := range starts {
		f := &execmatch.Facts{Requested: filepath.Base(s.path), Path: s.path, Image: "coreutils", ID: execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}, //nolint:unconvert // Dev's type differs by platform
			HasID: true, Links: 1, Argv: []string{s.argv0}, Argv0: s.argv0, ArgvComplete: true}
		if rt.ExecCommands != nil && rt.ExecCommands.Index.Decide(f).Outcome == execmatch.OutcomeRefused {
			t.Errorf("the learned contract refuses %s started as %s:\n%s", s.path, s.argv0, out)
		}
	}
}
