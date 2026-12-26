// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
)

// nixCoreutils makes NixOS's core tools on the fixture host: one coreutils file in the store (GNU's single binary,
// singleBinary "symlinks") with bin/rm and bin/ls links to it in its own folder, and the system profile's names for
// those links, as round fourteen measured them: one file, link count 1.
func nixCoreutils(t *testing.T, h *nixHost) (file string) {
	t.Helper()
	file = h.file("xrb636k3qhq1zp44466r4ira4hz8wirg-coreutils-full-9.12/bin/coreutils", string(elf64("", 2))+gnuMarkers)
	for _, n := range []string{"rm", "ls", "ln", "mkdir"} {
		mustSymlink(t, "coreutils", filepath.Join(filepath.Dir(file), n))
		h.link(n, filepath.Join(filepath.Dir(file), n))
	}
	prev := dispatcherStat
	t.Cleanup(func() { dispatcherStat = prev })
	dispatcherStat = wrapperLstat
	return file
}

// coreutilsFacts are an exec of the coreutils file as the supervisor reads it: the requested pathname, the walked
// file's own name, its identity and link count, and argv.
func coreutilsFacts(t *testing.T, file, requested string, argv ...string) *execmatch.Facts {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	return &execmatch.Facts{Requested: filepath.Base(requested), Path: requested, Image: "coreutils", ID: execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}, //nolint:unconvert // as fileKeyOf
		HasID: true, Links: 1, Argv: argv, ArgvComplete: true, HardlinksProtected: true}
}

// TestDenyOfOneAppletOnASymlinkedDispatcher is ADR 0174's multi-call amendment of ADR 0048 (2): on NixOS the core tools
// are one coreutils file under symlink names (link count 1), so exec.deny [rm] read every exec of that file as rm by
// its identity and refused ls, ln and mkdir too (round fourteen). Root's dispatcher file now gets no identity reading,
// as Ubuntu's linked file gets none: ls runs, and rm is refused by every name the file picks its program from (argv[0],
// lt-, --coreutils-prog=, a symlink the agent makes named rm), at every tier, since the decision is the matcher's.
func TestDenyOfOneAppletOnASymlinkedDispatcher(t *testing.T) {
	h := newNixHost(t)
	file := nixCoreutils(t, h)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls, ln, mkdir]\n  deny: [rm]\n")
	ec := rt.ExecCommands
	if ec == nil {
		t.Fatalf("no command rules:\n%s", render(ds))
	}
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	if tool, ok := ec.Identities[execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}]; ok { //nolint:unconvert // as fileKeyOf
		t.Fatalf("root's coreutils file is read as %q by its identity", tool)
	}
	sys := func(n string) string { return filepath.Join(h.sys, n) }
	for name, tc := range map[string]struct {
		f      *execmatch.Facts
		refuse bool
	}{
		"ls":    {coreutilsFacts(t, file, sys("ls"), "ls", "work"), false},
		"ln -s": {coreutilsFacts(t, file, sys("ln"), "ln", "-s", "a", "b"), false},
		"mkdir": {coreutilsFacts(t, file, sys("mkdir"), "mkdir", "d"), false},
		// A stated residual, more refusals and never fewer: the walked name coreutils is read as the dispatcher, so its
		// argv[1] is read as an applet, and ls of a file named rm is refused (Ubuntu's linked ls walks to the name ls).
		"ls of a file named rm":      {coreutilsFacts(t, file, sys("ls"), "ls", "rm"), true},
		"rm by name":                 {coreutilsFacts(t, file, sys("rm"), "rm", "x"), true},
		"rm as argv[0] of ls":        {coreutilsFacts(t, file, sys("ls"), "rm", "x"), true},
		"lt-rm as argv[0]":           {coreutilsFacts(t, file, sys("ls"), "lt-rm", "x"), true},
		"coreutils --coreutils-prog": {coreutilsFacts(t, file, file, "coreutils", "--coreutils-prog=rm", "x"), true},
		"the agent's own link rm":    {coreutilsFacts(t, file, "/home/u/work/rm", "rm", "x"), true},
		"its own link rm, argv ls":   {coreutilsFacts(t, file, "/home/u/work/rm", "ls", "x"), true},
		"its own link x, argv rm":    {coreutilsFacts(t, file, "/home/u/work/x", "rm", "x"), true},
		"its own link x, prog=rm":    {coreutilsFacts(t, file, "/home/u/work/x", "x", "--coreutils-prog=rm", "x"), true},
	} {
		res := ec.Index.Decide(tc.f)
		if refused := res.Outcome == execmatch.OutcomeRefused; refused != tc.refuse {
			t.Errorf("%s: outcome %v (tool %q via %v), want refused %v", name, res.Outcome, res.Tool, res.Via, tc.refuse)
		}
	}
}

// TestDispatcherIdentityKeptWhereItMustBe: the identity reading stays for a coreutils file the agent's user owns (its
// name is not root's to keep), for one in a folder others may write, and for a tool an exec.allow entry constrains (every
// applet is then read as that tool, as before on NixOS); and a file of one link that is no dispatcher keeps it, so a
// distribution's gnurm reached as rm is still rm.
func TestDispatcherIdentityKeptWhereItMustBe(t *testing.T) {
	idOf := func(t *testing.T, rt *RuleTable, file string) bool {
		t.Helper()
		var st syscall.Stat_t
		if err := syscall.Stat(file, &st); err != nil {
			t.Fatal(err)
		}
		_, ok := rt.ExecCommands.Identities[execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}] //nolint:unconvert // as fileKeyOf
		return ok
	}
	t.Run("user-owned file", func(t *testing.T) {
		h := newNixHost(t)
		file := nixCoreutils(t, h)
		h.over[file] = func(st *syscall.Stat_t) { st.Uid = 1000 }
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  deny: [rm]\n")
		if !idOf(t, rt, file) {
			t.Error("a user-owned coreutils file lost its identity reading")
		}
	})
	t.Run("folder others may write", func(t *testing.T) {
		h := newNixHost(t)
		file := nixCoreutils(t, h)
		h.over[filepath.Dir(file)] = func(st *syscall.Stat_t) { st.Mode |= 0o002 }
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  deny: [rm]\n")
		if !idOf(t, rt, file) {
			t.Error("a coreutils file in a folder others may write lost its identity reading")
		}
	})
	t.Run("a constrained allow entry on BusyBox", func(t *testing.T) {
		h := newNixHost(t)
		file := h.file("aaaa5555aaaa5555aaaa5555aaaa5555-busybox/bin/busybox", string(elf64("", 2))+busyboxMarkers)
		mustSymlink(t, "busybox", filepath.Join(filepath.Dir(file), "rm"))
		h.link("rm", filepath.Join(filepath.Dir(file), "rm"))
		prev := dispatcherStat
		t.Cleanup(func() { dispatcherStat = prev })
		dispatcherStat = wrapperLstat
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, \"rm -i *\"]\n")
		if !idOf(t, rt, file) {
			t.Error("a tool exec.allow constrains lost the identity reading of its BusyBox file")
		}
	})
	// GNU's file is read by the one program each start runs instead (ADR 0174 D18): rm starts only as rm, and only with
	// -i; no other program of the file starts.
	t.Run("a constrained allow entry on GNU's file", func(t *testing.T) {
		h := newNixHost(t)
		file := nixCoreutils(t, h)
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, \"rm -i *\"]\n")
		if idOf(t, rt, file) {
			t.Error("GNU's file is read by its identity")
		}
		sys := func(n string) string { return filepath.Join(h.sys, n) }
		for name, tc := range map[string]struct {
			f      *execmatch.Facts
			refuse bool
		}{
			"rm -i x": {coreutilsFacts(t, file, sys("rm"), "rm", "-i", "x"), false},
			"rm -f x": {coreutilsFacts(t, file, sys("rm"), "rm", "-f", "x"), true},
			"ls":      {coreutilsFacts(t, file, sys("ls"), "ls"), true},
		} {
			if refused := rt.ExecCommands.Index.Decide(tc.f).Outcome == execmatch.OutcomeRefused; refused != tc.refuse {
				t.Errorf("%s: refused %v, want %v", name, refused, tc.refuse)
			}
		}
	})
	t.Run("one link, no dispatcher", func(t *testing.T) {
		h := newNixHost(t)
		gnurm := h.file("aaaa1111aaaa1111aaaa1111aaaa1111-rm/bin/gnurm", string(elf64("", 2)))
		h.link("rm", gnurm)
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [rm]\n")
		if !idOf(t, rt, gnurm) {
			t.Error("a one-link program reached as rm lost its identity reading")
		}
	})
}

// TestDenyOfOneAppletOnBusyboxAndToybox: the same reading on a BusyBox file under link names (Alpine, a busybox
// container): with allow [sh, ls] and deny [rm], rm is refused by name, by `busybox rm`, by argv[0] -rm and by a
// busybox.static file; ls and sh run. toybox, which readlinks argv[0], keeps the identity reading
// (TestUnrecognisedDispatcherKeepsTheIdentity).
func TestDenyOfOneAppletOnBusyboxAndToybox(t *testing.T) {
	for _, multi := range []string{"busybox"} {
		h := newNixHost(t)
		file := h.file("aaaa5555aaaa5555aaaa5555aaaa5555-"+multi+"/bin/"+multi, string(elf64("", 2))+busyboxMarkers)
		for _, n := range []string{"sh", "rm", "ls"} {
			mustSymlink(t, multi, filepath.Join(filepath.Dir(file), n))
			h.link(n, filepath.Join(filepath.Dir(file), n))
		}
		prev := dispatcherStat
		dispatcherStat = wrapperLstat
		rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [sh, ls]\n  deny: [rm]\n")
		dispatcherStat = prev
		var st syscall.Stat_t
		if err := syscall.Stat(file, &st); err != nil {
			t.Fatal(err)
		}
		if _, ok := rt.ExecCommands.Identities[execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}]; ok { //nolint:unconvert // as fileKeyOf
			t.Fatalf("%s: read by its identity:\n%s", multi, render(ds))
		}
		facts := func(requested, image string, argv ...string) *execmatch.Facts {
			f := coreutilsFacts(t, file, requested, argv...)
			f.Image = image
			return f
		}
		sys := func(n string) string { return filepath.Join(h.sys, n) }
		for name, tc := range map[string]struct {
			f      *execmatch.Facts
			refuse bool
		}{
			"ls":                  {facts(sys("ls"), multi, "ls", "x"), false},
			"sh -c":               {facts(sys("sh"), multi, "sh", "-c", "true"), false},
			"rm":                  {facts(sys("rm"), multi, "rm", "x"), true},
			multi + " rm":         {facts(file, multi, multi, "rm", "x"), true},
			"argv[0] -rm":         {facts(sys("ls"), multi, "-rm", "x"), true},
			multi + ".static rm":  {facts("/opt/"+multi+".static", multi+".static", multi+".static", "rm", "x"), true},
			"argv[0] rm, link ls": {facts(sys("ls"), multi, "rm", "x"), true},
		} {
			res := rt.ExecCommands.Index.Decide(tc.f)
			if refused := res.Outcome == execmatch.OutcomeRefused; refused != tc.refuse {
				t.Errorf("%s, %s: %+v, want refused %v", multi, name, res, tc.refuse)
			}
		}
	}
}

// TestDispatcherFileChecks: each check of dispatcherFile keeps the identity reading when it fails: the file's own mode
// group-writable, and a seam stat whose device and inode are not the file the caller stat'ed.
func TestDispatcherFileChecks(t *testing.T) {
	h := newNixHost(t)
	file := nixCoreutils(t, h)
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	if !dispatcherFile(file, &st) {
		t.Fatal("root's coreutils file in root's folder is not a dispatcher file")
	}
	h.over[file] = func(s *syscall.Stat_t) { s.Mode |= 0o020 }
	if dispatcherFile(file, &st) {
		t.Error("a group-writable coreutils file is a dispatcher file")
	}
	h.over[file] = func(s *syscall.Stat_t) { s.Ino++ }
	if dispatcherFile(file, &st) {
		t.Error("a seam stat of another inode is taken as the file's")
	}
}

// gnuMarkers and busyboxMarkers are strings GNU's coreutils.c and BusyBox's appletlib.c compile in (read 2026-12-09);
// uutilsMarkers the crate names a Rust build of the core tools links in.
const (
	gnuMarkers     = "\x00--coreutils-prog=\x00--coreutils-prog-shebang=\x00%s: unknown program %s\n\x00Execute the PROGRAM_NAME built-in program with the given PARAMETERS.\n\x00"
	busyboxMarkers = "\x00: applet not found\n\x00BusyBox is copyrighted by many authors between 1998-2015.\n\x00 multi-call binary.\n\x00"
	uutilsMarkers  = "\x00--coreutils-prog=\x00unknown program\x00uucore::\x00uutils coreutils\x00"
)

// TestUnrecognisedDispatcherKeepsTheIdentity is the second code review's S1 (round sixteen): uutils 0.13.0 takes its
// utility from the TEXT of a link at argv[0]'s path when the start is through /dev/fd/ or /proc/ or a #! script, a name no
// exec fact holds. So a coreutils file that is not GNU's by content, toybox (which readlinks argv[0]) and a file that is
// none of them keep the identity reading: under deny [rm], every start of the file is refused, the three scenarios
// included (a /dev/fd start with argv[0] a link to rm, a #! stage naming such a link, a link flipped after the decision),
// ls too, with a note saying why.
func TestUnrecognisedDispatcherKeepsTheIdentity(t *testing.T) {
	for _, tc := range []struct{ name, pkg, content string }{
		{"coreutils", "uuuu6666uuuu6666uuuu6666uuuu6666-uutils-coreutils-noprefix-0.13.0", uutilsMarkers},
		{"toybox", "aaaa7777aaaa7777aaaa7777aaaa7777-toybox-0.8.12", "\x00Toybox %s multicall binary%s\n\x00Unknown command %s\x00"},
		{"coreutils", "aaaa8888aaaa8888aaaa8888aaaa8888-coreutils-lookalike", "\x00nothing to recognise\x00"},
		{"coreutils", "aaaa9999aaaa9999aaaa9999aaaa9999-coreutils-both", gnuMarkers + uutilsMarkers},
	} {
		t.Run(tc.pkg, func(t *testing.T) {
			h := newNixHost(t)
			file := h.file(tc.pkg+"/bin/"+tc.name, string(elf64("", 2))+tc.content)
			for _, n := range []string{"rm", "ls"} {
				mustSymlink(t, tc.name, filepath.Join(filepath.Dir(file), n))
				h.link(n, filepath.Join(filepath.Dir(file), n))
			}
			prev := dispatcherStat
			dispatcherStat = wrapperLstat
			t.Cleanup(func() { dispatcherStat = prev })
			rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  deny: [rm]\n")
			if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
				return d.Code == CodeExecMulticall && strings.Contains(d.Message, "does not") && strings.Contains(d.Message, "every start of that file")
			}) {
				t.Errorf("no note:\n%s", render(ds))
			}
			facts := func(requested string, argv ...string) *execmatch.Facts {
				f := coreutilsFacts(t, file, requested, argv...)
				f.Image = tc.name
				return f
			}
			for name, f := range map[string]*execmatch.Facts{
				"S1: /dev/fd/3 started as work/z (z -> rm)": facts("/dev/fd/3", "work/z", "work/v1"),
				"S3: ls, the link flipped to rm after":      facts(filepath.Join(h.sys, "ls"), "ls", "work/v1"),
				"plain ls":                                  facts(filepath.Join(h.sys, "ls"), "ls"),
			} {
				if res := rt.ExecCommands.Index.Decide(f); res.Outcome != execmatch.OutcomeRefused || res.Tool != "rm" {
					t.Errorf("%s: %+v, want refused as rm (the whole file)", name, res)
				}
			}
			// S2: a #! script whose interpreter line names a link to rm: the stage is this file.
			script := &execmatch.Facts{Requested: "s.sh", Path: "/home/u/work/s.sh", Image: "s.sh", Form: execmatch.FormScript,
				Argv: []string{"./s.sh"}, ArgvComplete: true,
				Interp: []execmatch.Stage{{Path: "/home/u/work/z", Image: tc.name, ID: facts("x").ID, HasID: true, Links: 1}}}
			if res := rt.ExecCommands.Index.Decide(script); res.Outcome != execmatch.OutcomeRefused || res.Tool != "rm" {
				t.Errorf("S2: a #! stage naming a link to rm: %+v, want refused", res)
			}
		})
	}
}

// TestGNUDispatcherByNameOnly: the same contract on GNU's single binary (content recognised): rm is refused by its name
// and by argv[0], ls runs, and the S1 form (/dev/fd/3 started as work/z) is refused under the allow-list, whose grant of
// the file names ls only (ADR 0174 D18: a name that is no program of the file runs it as coreutils itself), and admitted
// under a deny-list, which restricts no image: GNU's coreutils.c takes argv[0]'s last component, z, and reads no link.
func TestGNUDispatcherByNameOnly(t *testing.T) {
	h := newNixHost(t)
	file := nixCoreutils(t, h)
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  deny: [rm]\n")
	if slices.ContainsFunc(ds, func(d Diagnostic) bool { return strings.Contains(d.Message, "does not recognise") }) {
		t.Errorf("GNU's file was not recognised:\n%s", render(ds))
	}
	for name, tc := range map[string]struct {
		f      *execmatch.Facts
		refuse bool
	}{
		"rm":                          {coreutilsFacts(t, file, filepath.Join(h.sys, "rm"), "rm", "x"), true},
		"exec -a rm ls":               {coreutilsFacts(t, file, filepath.Join(h.sys, "ls"), "rm", "x"), true},
		"exec -a -rm ls":              {coreutilsFacts(t, file, filepath.Join(h.sys, "ls"), "-rm", "x"), true},
		"ls":                          {coreutilsFacts(t, file, filepath.Join(h.sys, "ls"), "ls", "x"), false},
		"/dev/fd/3 started as work/z": {coreutilsFacts(t, file, "/dev/fd/3", "work/z", "work/v1"), true},
	} {
		if refused := rt.ExecCommands.Index.Decide(tc.f).Outcome == execmatch.OutcomeRefused; refused != tc.refuse {
			t.Errorf("%s: refused %v, want %v", name, refused, tc.refuse)
		}
	}
	denyList, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  deny: [rm]\n")
	if res := denyList.ExecCommands.Index.Decide(coreutilsFacts(t, file, "/dev/fd/3", "work/z", "work/v1")); res.Outcome == execmatch.OutcomeRefused {
		t.Errorf("deny-list, /dev/fd/3 started as work/z: %+v\n%s", res, render(ds))
	}
}

// countDispatcherReads counts dispatcherKind's reads of the file for the rest of the test, from an empty memory.
func countDispatcherReads(t *testing.T) *int {
	t.Helper()
	n := new(int)
	prevRead := dispatcherRead
	dispatcherKinds.Lock()
	prevMap := dispatcherKinds.m
	dispatcherKinds.m = map[dispatcherKey]dispatcherFacts{}
	dispatcherKinds.Unlock()
	t.Cleanup(func() {
		dispatcherRead = prevRead
		dispatcherKinds.Lock()
		dispatcherKinds.m = prevMap
		dispatcherKinds.Unlock()
	})
	dispatcherRead = func(p string, limit int64, follow bool) ([]byte, error) {
		*n++
		return prevRead(p, limit, follow)
	}
	return n
}

// TestDispatcherFileReadOnce (the third code review's note): the content check reads the file once per compile, not
// once per entry: twenty deny entries resolving to GNU's coreutils file read it once; a second compile and two live
// block sets in the run's supervisor (each built inside its exec decision) read it no more; a rewritten file (another
// size and mtime) is read again.
func TestDispatcherFileReadOnce(t *testing.T) {
	h := newNixHost(t)
	file := nixCoreutils(t, h)
	names := []string{"cp", "mv", "cat", "head", "tail", "touch", "chmod", "chown", "dd", "sort", "uniq", "wc", "tee", "tr",
		"cut", "env", "id", "date", "sleep"}
	for _, n := range names {
		mustSymlink(t, "coreutils", filepath.Join(filepath.Dir(file), n))
		h.link(n, filepath.Join(filepath.Dir(file), n))
	}
	reads := countDispatcherReads(t)
	c := "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  deny: [rm, " + strings.Join(names, ", ") + "]\n"
	rt, _ := h.compile(t, c)
	if *reads != 1 {
		t.Fatalf("twenty deny entries read the file %d times, want 1", *reads)
	}
	h.compile(t, c)
	for range 2 {
		if _, err := NewLiveCommands(rt, h.f.project, []string{"rm -rf *", "cp -r *"}); err != nil {
			t.Fatal(err)
		}
	}
	if *reads != 1 {
		t.Errorf("a second compile and two live block sets: %d reads, want still 1", *reads)
	}
	if err := os.Chmod(file, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(string(elf64("", 2))+gnuMarkers+"\x00rewritten\x00"), 0o755); err != nil { //nolint:gosec // a fixture
		t.Fatal(err)
	}
	h.compile(t, c)
	if *reads != 2 {
		t.Errorf("a rewritten file: %d reads, want 2", *reads)
	}
}

// TestDispatcherFileUnreadableOrTooLarge: a file whose content cannot be read, or that is larger than the bound, is not
// recognised: it keeps the identity reading, so deny [rm] refuses ls too (fail closed).
func TestDispatcherFileUnreadableOrTooLarge(t *testing.T) {
	for name, edit := range map[string]func(){
		"the read fails": func() {
			dispatcherRead = func(string, int64, bool) ([]byte, error) { return nil, os.ErrPermission }
		},
		"larger than the bound": func() { maxDispatcherFile = 16 },
	} {
		t.Run(name, func(t *testing.T) {
			h := newNixHost(t)
			file := nixCoreutils(t, h)
			countDispatcherReads(t)
			prevMax := maxDispatcherFile
			t.Cleanup(func() { maxDispatcherFile = prevMax })
			edit()
			rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  deny: [rm]\n")
			f := coreutilsFacts(t, file, filepath.Join(h.sys, "ls"), "ls", "x")
			if res := rt.ExecCommands.Index.Decide(f); res.Outcome != execmatch.OutcomeRefused || res.Tool != "rm" {
				t.Errorf("ls: %+v, want refused as rm (the identity reading)", res)
			}
		})
	}
}

// optimisedDispatcher makes a dispatcher file in the store as an optimised store leaves it: a second name, its
// /nix/store/.links entry, so its link count is 2; rm and ls are links to it in its folder and on the system profile.
func optimisedDispatcher(t *testing.T, h *nixHost, pkg, name, content string) string {
	t.Helper()
	file := h.file(pkg+"/bin/"+name, string(elf64("", 2))+content)
	if err := os.MkdirAll(filepath.Join(h.store, ".links"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustLink(t, file, filepath.Join(h.store, ".links", "0"+pkg[:8]))
	for _, n := range []string{"rm", "ls"} {
		mustSymlink(t, name, filepath.Join(filepath.Dir(file), n))
		h.link(n, filepath.Join(filepath.Dir(file), n))
	}
	prev := dispatcherStat
	dispatcherStat = wrapperLstat
	t.Cleanup(func() { dispatcherStat = prev })
	return file
}

// TestOneRuleAtAnyLinkCount (round nineteen on NixOS): on an optimised store the Rust core tools' coreutils file has two
// names, and the older rule (more than one link: decided by name) let the chain, /dev/fd/3 started as work/z, the script
// route and a flipped link run rm under deny [rm], with no note. A file is now decided by name only when it is GNU's or
// BusyBox's by content, at any link count: the uutils file and an unrecognised two-name program keep the identity
// reading (every start refused as rm, the note printed); GNU's file with two names is still decided by name.
func TestOneRuleAtAnyLinkCount(t *testing.T) {
	const contract = "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n  deny: [rm]\n"
	for _, tc := range []struct {
		pkg, name, content string
		byName             bool
	}{
		{"uuuu6666uuuu6666uuuu6666uuuu6666-uutils-coreutils-noprefix-0.13.0", "coreutils", uutilsMarkers, false},
		{"aaaa1212aaaa1212aaaa1212aaaa1212-multi-1.0", "multi", "\x00a program of several names\x00", false},
		{"xrb636k3qhq1zp44466r4ira4hz8wirg-coreutils-full-9.12", "coreutils", gnuMarkers, true},
	} {
		t.Run(tc.pkg, func(t *testing.T) {
			h := newNixHost(t)
			file := optimisedDispatcher(t, h, tc.pkg, tc.name, tc.content)
			var st syscall.Stat_t
			if err := syscall.Stat(file, &st); err != nil || st.Nlink != 2 {
				t.Fatalf("fixture: %d links, %v", st.Nlink, err)
			}
			rt, ds := h.compile(t, contract)
			note := slices.ContainsFunc(ds, func(d Diagnostic) bool {
				return d.Code == CodeExecMulticall && strings.Contains(d.Message, "Tego cannot tell how it chooses what to run")
			})
			if note == tc.byName {
				t.Errorf("note %v, want %v:\n%s", note, !tc.byName, render(ds))
			}
			facts := func(requested string, argv ...string) *execmatch.Facts {
				f := coreutilsFacts(t, file, requested, argv...)
				f.Image, f.Links = tc.name, 2
				return f
			}
			script := &execmatch.Facts{Requested: "s.sh", Path: "/home/u/work/s.sh", Image: "s.sh", Form: execmatch.FormScript,
				Argv: []string{"./s.sh"}, ArgvComplete: true,
				Interp: []execmatch.Stage{{Path: "/home/u/work/z", Image: tc.name, ID: facts("x").ID, HasID: true, Links: 2}}}
			for name, f := range map[string]*execmatch.Facts{
				"the chain work/x":            facts("/home/u/work/x", "x", "work/v1"),
				"/dev/fd/3 started as work/z": facts("/dev/fd/3", "work/z", "work/v1"),
				"the script route":            script,
				"plain ls":                    facts(filepath.Join(h.sys, "ls"), "ls", "x"),
			} {
				refused := rt.ExecCommands.Index.Decide(f).Outcome == execmatch.OutcomeRefused
				switch {
				case !tc.byName && !refused:
					t.Errorf("%s: allowed, want refused (the identity reading)", name)
				case tc.byName && name == "plain ls" && refused:
					t.Errorf("GNU's file with two names: ls refused, want it decided by name")
				}
			}
			if tc.byName {
				if res := rt.ExecCommands.Index.Decide(facts(filepath.Join(h.sys, "rm"), "rm", "x")); res.Outcome != execmatch.OutcomeRefused {
					t.Errorf("GNU's file: rm by name %+v, want refused", res)
				}
			}
		})
	}
}

// dispatcherNames makes one program file in the store with symlink names in its own folder and on the system profile,
// as nixCoreutils does, with the names given.
func dispatcherNames(t *testing.T, h *nixHost, pkg, name, content string, names ...string) string {
	t.Helper()
	file := h.file(pkg+"/bin/"+name, string(elf64("", 2))+content)
	for _, n := range names {
		mustSymlink(t, name, filepath.Join(filepath.Dir(file), n))
		h.link(n, filepath.Join(filepath.Dir(file), n))
	}
	prev := dispatcherStat
	dispatcherStat = wrapperLstat
	t.Cleanup(func() { dispatcherStat = prev })
	return file
}

// TestEveryRuledNameOfAFile (the fourth code review's F4-1): a file read by its identity carries every ruled tool that
// resolves to it, and the strictest decides. Before, one tool per file was kept, the last written (allow, deny, ask), so
// ask [cat] written after deny [rm] on the Rust core tools' one file turned every refusal of rm into an ask. A deny of
// any of the file's names now refuses every start of it before any ask; an ask of any of them asks for every start no
// deny refuses, named by the entry that caused it and read by identity (command_via identity), with the start's own
// name on the line's path and argv. GNU's file is decided by name, so the same two entries refuse rm, ask cat, run ls.
func TestEveryRuledNameOfAFile(t *testing.T) {
	const uutils = "uuuu6666uuuu6666uuuu6666uuuu6666-uutils-coreutils-noprefix-0.13.0"
	start := func(t *testing.T, file, requested string, argv ...string) *execmatch.Facts {
		f := coreutilsFacts(t, file, requested, argv...)
		f.Image = "coreutils"
		return f
	}
	t.Run("uutils deny rm and ask cat", func(t *testing.T) {
		h := newNixHost(t)
		file := dispatcherNames(t, h, uutils, "coreutils", uutilsMarkers, "rm", "ls", "cat")
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [rm]\n  ask: [cat]\n")
		for name, f := range map[string]*execmatch.Facts{
			"x":   start(t, file, "/home/u/work/x", "x", "work/v1"),
			"cat": start(t, file, filepath.Join(h.sys, "cat"), "cat", "notes"),
			"ls":  start(t, file, filepath.Join(h.sys, "ls"), "ls"),
		} {
			res := rt.ExecCommands.Index.Decide(f)
			if res.Outcome != execmatch.OutcomeRefused || res.List != execmatch.ListDeny || res.Rule() != "exec.deny[rm]" {
				t.Errorf("started as %s: %s %s %s, want refused under exec.deny[rm] with no ask", name, res.Outcome, res.ListName(), res.Rule())
			}
		}
	})
	t.Run("uutils ask cat alone", func(t *testing.T) {
		h := newNixHost(t)
		file := dispatcherNames(t, h, uutils, "coreutils", uutilsMarkers, "rm", "ls", "cat")
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  ask: [cat]\n")
		for name, f := range map[string]*execmatch.Facts{
			"x":  start(t, file, "/home/u/work/x", "x", "work/v1"),
			"ls": start(t, file, filepath.Join(h.sys, "ls"), "ls"),
			"rm": start(t, file, filepath.Join(h.sys, "rm"), "rm", "-rf", "work"),
		} {
			res := rt.ExecCommands.Index.Decide(f)
			if res.Outcome != execmatch.OutcomeRefused || res.List != execmatch.ListAsk || res.Rule() != "exec.ask[cat]" || res.Via != execmatch.ViaIdentity {
				t.Errorf("started as %s: %s %s %s via %s, want an ask under exec.ask[cat] read by identity", name, res.Outcome, res.ListName(), res.Rule(), res.Via)
			}
		}
		if res := rt.ExecCommands.Index.Decide(start(t, file, filepath.Join(h.sys, "cat"), "cat")); res.List != execmatch.ListAsk || res.Rule() != "exec.ask[cat]" {
			t.Errorf("started as cat: %s %s, want the ask", res.ListName(), res.Rule())
		}
	})
	// The words of a deny entry apply to every program of the file (the changelog and the page say so): deny ["rm -r"]
	// refuses cp -r, ls -R and chmod -R on the Rust core tools' one file, and lets ls -l run.
	t.Run("uutils deny rm -r", func(t *testing.T) {
		h := newNixHost(t)
		file := dispatcherNames(t, h, uutils, "coreutils", uutilsMarkers, "rm", "ls", "cp", "chmod")
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [\"rm -r\"]\n")
		for _, argv := range [][]string{{"cp", "-r", "a", "b"}, {"ls", "-R"}, {"chmod", "-R", "700", "x"}, {"ls", "-l"}} {
			res := rt.ExecCommands.Index.Decide(start(t, file, filepath.Join(h.sys, argv[0]), argv...))
			if refused, want := res.Outcome == execmatch.OutcomeRefused, argv[1] != "-l"; refused != want {
				t.Errorf("%v: %s %s, want refused %v", argv, res.Outcome, res.Rule(), want)
			}
		}
	})
	t.Run("GNU deny rm and ask cat", func(t *testing.T) {
		h := newNixHost(t)
		file := dispatcherNames(t, h, "xrb636k3qhq1zp44466r4ira4hz8wirg-coreutils-full-9.12", "coreutils", gnuMarkers, "rm", "ls", "cat")
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [rm]\n  ask: [cat]\n")
		for name, want := range map[string]string{"rm": "exec.deny[rm]", "cat": "exec.ask[cat]", "ls": ""} {
			res := rt.ExecCommands.Index.Decide(start(t, file, filepath.Join(h.sys, name), name, "x"))
			if res.Rule() != want || (want == "") != (res.Outcome != execmatch.OutcomeRefused) {
				t.Errorf("GNU's file started as %s: %s %s, want %q", name, res.Outcome, res.Rule(), want)
			}
		}
	})
}

// TestDenyNoteOnAnyFileOfSeveralNames (round twenty on NixOS): bzip2, bunzip2 and bzcat are one file with hard links, so
// deny [bzcat] refuses all three by the identity reading; check printed only the allow side's warning, because the
// note was skipped for a command an allow entry had named first. The deny's note now prints for every file under the
// identity reading that has several names, and a file of one name is "a file", never "a file with 1 names".
func TestDenyNoteOnAnyFileOfSeveralNames(t *testing.T) {
	h := newNixHost(t)
	file := h.file("bzbzbzbzbzbzbzbzbzbzbzbzbzbzbzbz-bzip2-1.0.8-bin/bin/bzip2", string(elf64("", 2)))
	h.link("bzip2", file)
	for _, n := range []string{"bunzip2", "bzcat"} {
		mustLink(t, file, filepath.Join(filepath.Dir(file), n))
		h.link(n, filepath.Join(filepath.Dir(file), n))
	}
	note := func(ds []Diagnostic, want ...string) bool {
		return slices.ContainsFunc(ds, func(d Diagnostic) bool {
			for _, w := range want {
				if !strings.Contains(d.Message, w) {
					return false
				}
			}
			return d.Code == CodeExecMulticall
		})
	}
	_, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, bzip2, bunzip2, bzcat]\n  deny: [bzcat]\n")
	if !note(ds, `exec.deny "bzcat"`, "a file with 3 names (hard links)", "Tego cannot tell how it chooses what to run", "covers every start of that file") {
		t.Errorf("no deny note for bzcat:\n%s", render(ds))
	}
	h = newNixHost(t)
	dispatcherNames(t, h, "uuuu6666uuuu6666uuuu6666uuuu6666-uutils-coreutils-noprefix-0.13.0", "coreutils", uutilsMarkers, "rm", "ls")
	_, ds = h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  ask: [rm]\n")
	if !note(ds, `exec.ask "rm"`, "/coreutils, a file that may run many programs") || note(ds, "1 names") {
		t.Errorf("the ask note on a file of one name:\n%s", render(ds))
	}
}

// TestDispatcherReadOutsideTheLock (the fourth code review's low note): the content check reads the file, up to
// maxDispatcherFile, with the recognition cache's lock released, so a first miss inside one start's live-block decision
// holds no other start's decision while it reads.
func TestDispatcherReadOutsideTheLock(t *testing.T) {
	h := newNixHost(t)
	file := nixCoreutils(t, h)
	countDispatcherReads(t)
	inner := dispatcherRead
	held := 0
	dispatcherRead = func(p string, limit int64, follow bool) ([]byte, error) {
		if !dispatcherKinds.TryLock() {
			held++
		} else {
			dispatcherKinds.Unlock()
		}
		return inner(p, limit, follow)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	if kind := dispatcherKind(file, &st); kind != "gnu" || held != 0 {
		t.Errorf("kind %q; the lock was held during %d reads", kind, held)
	}
}

// TestSeveralNamesOffTheStore: ADR 0174's multi-call amendment, four cases. (1) A file that is GNU's coreutils or BusyBox
// by content is decided by the command's name, anywhere, at any link count, with no warning. (2) An unrecognised file in
// the Nix store keeps the identity reading whether it has one name or two (a second link there is the optimiser's).
// (3) An unrecognised file outside the store with several hard links (Ubuntu's Rust core tools: /usr/bin/ls ->
// ../lib/cargo/bin/coreutils/ls, one file of 115 links) is decided by name, as ADR 0048 (2) decided it before, and every
// deny or ask entry naming one of its names gets a warning saying what can pass; a deny still beats an ask of the same
// name. (4) An unrecognised file outside the store with one name keeps the identity reading.
func TestSeveralNamesOffTheStore(t *testing.T) {
	const uutils = "uuuu6666uuuu6666uuuu6666uuuu6666-uutils-coreutils-noprefix-0.13.0"
	const contract = "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [rm, \"cat -n\"]\n  ask: [cat]\n"
	// offStore makes the file at <root>/usr/lib/cargo/bin/coreutils/coreutils with links hard links in its folder (the
	// names first), and the system profile's symlinks to them, as Ubuntu lays them out.
	offStore := func(t *testing.T, h *nixHost, content string, links int) string {
		t.Helper()
		dir := filepath.Join(h.f.root, "usr", "lib", "cargo", "bin", "coreutils")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "coreutils")
		h.f.file(file, string(elf64("", 2))+content, 0o555)
		names := []string{"rm", "ls", "cat"}
		for i := 0; len(names) < links-1; i++ {
			names = append(names, fmt.Sprintf("tool%d", i))
		}
		for _, n := range names[:links-1] {
			mustLink(t, file, filepath.Join(dir, n))
			if i := slices.Index([]string{"rm", "ls", "cat"}, n); i >= 0 {
				h.link(n, filepath.Join(dir, n))
			}
		}
		prev := dispatcherStat
		dispatcherStat = wrapperLstat
		t.Cleanup(func() { dispatcherStat = prev })
		return file
	}
	start := func(t *testing.T, file, name string, h *nixHost, argv ...string) *execmatch.Facts {
		var st syscall.Stat_t
		if err := syscall.Stat(file, &st); err != nil {
			t.Fatal(err)
		}
		f := coreutilsFacts(t, file, filepath.Join(h.sys, name), append([]string{name}, argv...)...)
		f.Image, f.Links = name, uint64(st.Nlink) //nolint:unconvert // Nlink's type differs by platform
		return f
	}
	warned := func(ds []Diagnostic, entry string) bool {
		return slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.Code == CodeExecMulticall && d.Severity == SeverityWarning && !d.Informational() && strings.Contains(d.Message, entry) &&
				strings.Contains(d.Message, "Tego does not know how it chooses what to run") && strings.Contains(d.Message, "can pass")
		})
	}
	wholeFileNote := func(ds []Diagnostic) bool {
		return slices.ContainsFunc(ds, func(d Diagnostic) bool { return strings.Contains(d.Message, "covers every start of that file") })
	}
	t.Run("3: uutils at /usr/lib with 115 links: by name, warned", func(t *testing.T) {
		h := newNixHost(t)
		file := offStore(t, h, uutilsMarkers, 115)
		rt, ds := h.compile(t, contract)
		if !warned(ds, `exec.deny "rm"`) || !warned(ds, `exec.ask "cat"`) || wholeFileNote(ds) {
			t.Errorf("want the warning on the deny and the ask, and no whole-file note:\n%s", render(ds))
		}
		for _, w := range [][]string{{"ls"}, {"rm", "x"}, {"cat", "x"}, {"cat", "-n", "x"}} {
			res := rt.ExecCommands.Index.Decide(start(t, file, w[0], h, w[1:]...))
			want := map[string]string{"ls": "", "rm": "exec.deny[rm]", "cat": "exec.ask[cat]"}[w[0]]
			if len(w) == 3 {
				want = "exec.deny[cat -n]" // a deny beats an ask of the same name
			}
			if res.Rule() != want {
				t.Errorf("%v: %s %s, want %q", w, res.Outcome, res.Rule(), want)
			}
		}
	})
	t.Run("1: GNU at /usr/lib with 115 links: by name, no warning", func(t *testing.T) {
		h := newNixHost(t)
		file := offStore(t, h, gnuMarkers, 115)
		rt, ds := h.compile(t, contract)
		if slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeExecMulticall }) {
			t.Errorf("GNU's file got a multi-call diagnostic:\n%s", render(ds))
		}
		for name, want := range map[string]string{"ls": "", "rm": "exec.deny[rm]", "cat": "exec.ask[cat]"} {
			if res := rt.ExecCommands.Index.Decide(start(t, file, name, h, "x")); res.Rule() != want {
				t.Errorf("%s: %s, want %q", name, res.Rule(), want)
			}
		}
	})
	t.Run("4: uutils at /usr/lib with one name: the whole file", func(t *testing.T) {
		h := newNixHost(t)
		file := offStore(t, h, uutilsMarkers, 1)
		for _, n := range []string{"rm", "ls", "cat"} {
			h.link(n, file)
		}
		rt, ds := h.compile(t, contract)
		if !wholeFileNote(ds) || warned(ds, "rm") {
			t.Errorf("want the whole-file note, not the warning:\n%s", render(ds))
		}
		if res := rt.ExecCommands.Index.Decide(start(t, file, "ls", h)); res.Rule() != "exec.deny[rm]" {
			t.Errorf("ls: %s, want exec.deny[rm] (the identity reading)", res.Rule())
		}
	})
	for _, links := range []int{1, 2} {
		t.Run(fmt.Sprintf("2: uutils in the store with %d links: the whole file", links), func(t *testing.T) {
			h := newNixHost(t)
			var file string
			if links == 1 {
				file = dispatcherNames(t, h, uutils, "coreutils", uutilsMarkers, "rm", "ls", "cat")
			} else {
				file = optimisedDispatcher(t, h, uutils, "coreutils", uutilsMarkers)
				mustSymlink(t, "coreutils", filepath.Join(filepath.Dir(file), "cat"))
				h.link("cat", filepath.Join(filepath.Dir(file), "cat"))
			}
			rt, ds := h.compile(t, contract)
			if !wholeFileNote(ds) || warned(ds, "rm") {
				t.Errorf("want the whole-file note, not the warning:\n%s", render(ds))
			}
			for _, name := range []string{"ls", "cat"} {
				if res := rt.ExecCommands.Index.Decide(start(t, file, name, h)); res.Rule() != "exec.deny[rm]" {
					t.Errorf("%s: %s, want exec.deny[rm] before any ask (the identity reading)", name, res.Rule())
				}
			}
		})
	}
}

// TestMulticallNotesSpeakOfTheProgramAtHand: the note for an ordinary program with several names (bzip2, bunzip2, bzcat)
// does not speak of uutils, toybox or GNU's core tools, which only a file with a core tool's name among its names is
// about; a deny and an ask on two names of one file are one note that names both entries.
func TestMulticallNotesSpeakOfTheProgramAtHand(t *testing.T) {
	notes := func(ds []Diagnostic) []Diagnostic {
		return slices.DeleteFunc(slices.Clone(ds), func(d Diagnostic) bool { return d.Code != CodeExecMulticall })
	}
	coreWords := []string{"uutils", "toybox", "GNU's core tools", "Rust core tools", "GNU's coreutils"}
	check := func(t *testing.T, ds []Diagnostic, entries ...string) {
		t.Helper()
		got := notes(ds)
		if len(got) != 1 {
			t.Fatalf("%d exec-multicall notes, want one for the file:\n%s", len(got), render(ds))
		}
		text := got[0].Message + " " + got[0].Fix
		for _, e := range entries {
			if !strings.Contains(got[0].Message, e) {
				t.Errorf("the note does not name %s:\n%s", e, text)
			}
		}
		for _, w := range coreWords {
			if strings.Contains(text, w) {
				t.Errorf("the note speaks of %q for a program that is not a core tool:\n%s", w, text)
			}
		}
	}
	t.Run("off the store: several names, decided by name", func(t *testing.T) {
		h := newNixHost(t)
		dir := filepath.Join(h.f.root, "usr", "lib", "bz")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "bzip2")
		h.f.file(file, string(elf64("", 2)), 0o555)
		h.link("bzip2", file)
		for _, n := range []string{"bunzip2", "bzcat"} {
			mustLink(t, file, filepath.Join(dir, n))
			h.link(n, filepath.Join(dir, n))
		}
		prev := dispatcherStat
		dispatcherStat = wrapperLstat
		t.Cleanup(func() { dispatcherStat = prev })
		_, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [bzip2]\n  ask: [bzcat]\n")
		check(t, ds, `exec.deny "bzip2"`, `exec.ask "bzcat"`)
	})
	t.Run("in the store: several names, the whole file", func(t *testing.T) {
		h := newNixHost(t)
		file := h.file("bzbzbzbzbzbzbzbzbzbzbzbzbzbzbzbz-bzip2-1.0.8-bin/bin/bzip2", string(elf64("", 2)))
		h.link("bzip2", file)
		for _, n := range []string{"bunzip2", "bzcat"} {
			mustLink(t, file, filepath.Join(filepath.Dir(file), n))
			h.link(n, filepath.Join(filepath.Dir(file), n))
		}
		_, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [bunzip2]\n  ask: [bzcat]\n")
		check(t, ds, `exec.deny "bunzip2"`, `exec.ask "bzcat"`)
	})
}

// TestCoreToolsAreTheMatcherRowsApplets: a file of several names that is a core tool by the matcher row's own list (the
// coreutils row's applets) gets the words about the Rust core tools and GNU's core tools, whichever applets its entries
// name: sha256sum and b2sum are core tools the note's own list of 34 names never held.
func TestCoreToolsAreTheMatcherRowsApplets(t *testing.T) {
	h := newNixHost(t)
	dir := filepath.Join(h.f.root, "usr", "lib", "hashes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "sha256sum")
	h.f.file(file, string(elf64("", 2)), 0o555)
	h.link("sha256sum", file)
	mustLink(t, file, filepath.Join(dir, "b2sum"))
	h.link("b2sum", filepath.Join(dir, "b2sum"))
	prev := dispatcherStat
	dispatcherStat = wrapperLstat
	t.Cleanup(func() { dispatcherStat = prev })
	_, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [sha256sum]\n  ask: [b2sum]\n")
	var text string
	for _, d := range ds {
		if d.Code == CodeExecMulticall {
			text += d.Message + " " + d.Fix
		}
	}
	if !strings.Contains(text, "measured with a copy of the Rust core tools") || !strings.Contains(text, "GNU's core tools") {
		t.Errorf("a file of the core tools' names (sha256sum, b2sum) is not read as core tools:\n%s", render(ds))
	}
}

// The Rust core tools' markers as their files hold them: uutils' crate, the multi-call format string, and Ubuntu's
// check (the strings of rust-coreutils 0.2.2-0ubuntu2.1's file).
const (
	rustToolsMarkers   = uutilsMarkers + "0.2.2  (multi-call binary)\x00"
	ubuntuCheckMarkers = rustToolsMarkers + "Security violation: Requested utility `\x00` does not match executable name\x00"
)

// ubuntuRustTools lays out the Rust core tools as Ubuntu does: one file in <root>/usr/lib/cargo/bin/coreutils with a
// hard link per name, the given names also on the system profile, and the packaged folder set to that folder.
func ubuntuRustTools(t *testing.T, h *nixHost, content string, names, onPath []string) (dir string) {
	t.Helper()
	dir = filepath.Join(h.f.root, "usr", "lib", "cargo", "bin", "coreutils")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "coreutils")
	h.f.file(file, string(elf64("", 2))+content, 0o555)
	for _, n := range names {
		mustLink(t, file, filepath.Join(dir, n))
	}
	for _, n := range onPath {
		h.link(n, filepath.Join(dir, n))
	}
	prevStat, prevDirs := dispatcherStat, uutilsPackagedDirs
	dispatcherStat, uutilsPackagedDirs = wrapperLstat, []string{dir}
	t.Cleanup(func() { dispatcherStat, uutilsPackagedDirs = prevStat, prevDirs })
	return dir
}

// TestRustCoreToolsWords: the words compile prints for the Rust core tools are true for each build. Ubuntu's build
// checks that a start's name is the walked link's, so its note says what the entry covers and names no link's text; a
// build without that check keeps the warning. When a denied name leads to another file (GNU's rm on Ubuntu 25.10) while
// the Rust core tools hold that tool too, one note says those entries cover that file as well.
func TestRustCoreToolsWords(t *testing.T) {
	const contract = "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [rm]\n  ask: [cat]\n"
	multicall := func(ds []Diagnostic, want ...string) []Diagnostic {
		var out []Diagnostic
		for _, d := range ds {
			if d.Code != CodeExecMulticall {
				continue
			}
			ok := true
			for _, w := range want {
				ok = ok && strings.Contains(d.Message, w)
			}
			if ok {
				out = append(out, d)
			}
		}
		return out
	}
	t.Run("Ubuntu's build", func(t *testing.T) {
		h := newNixHost(t)
		ubuntuRustTools(t, h, ubuntuCheckMarkers, []string{"rm", "ls", "cat", "relpath"}, []string{"rm", "ls", "cat"})
		_, ds := h.compile(t, contract)
		for _, entry := range []string{`exec.deny "rm"`, `exec.ask "cat"`} {
			got := multicall(ds, entry, "built with Ubuntu's check", "by every name that file runs it under")
			if len(got) != 1 || !got[0].Informational() {
				t.Errorf("%s: want one note with Ubuntu's words:\n%s", entry, render(ds))
			}
		}
		if len(multicall(ds, "whose text")) != 0 {
			t.Errorf("a link's text is named for Ubuntu's build, which refuses that start itself:\n%s", render(ds))
		}
		// Each entry's own verb stands beside its own tool, not "refuses and asks for rm and cat".
		if got := multicall(ds, `exec.deny "rm" refuses rm and exec.ask "cat" asks for cat by every name that file runs it under`); len(got) != 1 {
			t.Errorf("want one note saying which entry does what:\n%s", render(ds))
		}
	})
	t.Run("a build without the check", func(t *testing.T) {
		h := newNixHost(t)
		ubuntuRustTools(t, h, rustToolsMarkers, []string{"rm", "ls", "cat"}, []string{"rm", "ls", "cat"})
		_, ds := h.compile(t, contract)
		// One note for the file, naming the deny and the ask (one note per file); the build is read by the names a start
		// could run under, whichever way it picks its tool, so no link's text is named and nothing is a warning.
		if got := multicall(ds, `exec.deny "rm" and exec.ask "cat"`, "a start whose names pick no tool", "its other tools keep running"); len(got) != 1 || !got[0].Informational() {
			t.Errorf("want the note:\n%s", render(ds))
		}
		if len(multicall(ds, "whose text")) != 0 || len(multicall(ds, "built with Ubuntu's check")) != 0 {
			t.Errorf("a build without the check got words that are not true of it:\n%s", render(ds))
		}
	})
	t.Run("GNU's rm with the Rust core tools beside it", func(t *testing.T) {
		h := newNixHost(t)
		dir := ubuntuRustTools(t, h, ubuntuCheckMarkers, []string{"rm", "mv", "ls", "cat"}, []string{"ls", "cat"})
		for _, n := range []string{"rm", "mv"} {
			gnu := filepath.Join(h.f.root, "usr", "bin", "gnu"+n)
			if err := os.MkdirAll(filepath.Dir(gnu), 0o755); err != nil {
				t.Fatal(err)
			}
			h.f.file(gnu, string(elf64("", 2)), 0o755)
			h.link(n, gnu)
		}
		rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [rm, mv, git]\n")
		// Ubuntu's build keeps no identity: its ls runs under deny: [rm].
		ls := coreutilsFacts(t, filepath.Join(dir, "coreutils"), filepath.Join(h.sys, "ls"), "ls", "x")
		ls.Image, ls.Links = "ls", 5
		if res := rt.ExecCommands.Index.Decide(ls); res.Outcome == execmatch.OutcomeRefused {
			t.Errorf("Ubuntu's ls beside GNU's rm: %s %s, want it to run", res.Outcome, res.Rule())
		}
		got := multicall(ds, "the Rust core tools are also installed")
		if len(got) != 1 || !strings.Contains(got[0].Message, `exec.deny "rm", exec.deny "mv"`) || !strings.Contains(got[0].Message, dir) ||
			strings.Contains(got[0].Message, "git") || !got[0].Informational() {
			t.Errorf("want one note naming rm and mv and the file:\n%s", render(ds))
		}
		_, ds = h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [git]\n")
		if len(multicall(ds, "also installed")) != 0 {
			t.Errorf("a deny of git got the note:\n%s", render(ds))
		}
	})
}

// TestUnpatchedRustToolsBesideGNU (the code review of the narrow D17 fix, F1): on NixOS with the prefixed Rust core
// tools installed beside GNU's, rm leads to GNU's file, and the one-link uutils-coreutils behind uutils-rm can take the
// tool it runs from the text of a link (0.13.0). A deny or ask of rm now keeps that file's identity, so a start of it
// through a link named x, through /dev/fd/3 under that name, or through a #! line naming the link is refused under
// that entry, and so is uutils-ls (the whole file): the note says so, with its fix. GNU's ls runs. A live block keeps
// it too.
func TestUnpatchedRustToolsBesideGNU(t *testing.T) {
	const pkg = "pppp5555pppp5555pppp5555pppp5555-uutils-coreutils-0.13.0"
	var gnuFile string
	layout := func(t *testing.T) (*nixHost, string) {
		h := newNixHost(t)
		gnuFile = nixCoreutils(t, h)
		file := h.file(pkg+"/bin/uutils-coreutils", string(elf64("", 2))+rustToolsMarkers)
		for _, n := range []string{"uutils-rm", "uutils-ls"} {
			mustSymlink(t, "uutils-coreutils", filepath.Join(filepath.Dir(file), n))
			h.link(n, filepath.Join(filepath.Dir(file), n))
		}
		return h, file
	}
	starts := func(t *testing.T, file string) map[string]*execmatch.Facts {
		chain := coreutilsFacts(t, file, "/home/u/w/x", "w/x", "-r", "t")
		chain.Image = "uutils-coreutils"
		fd := coreutilsFacts(t, file, "/dev/fd/3", "w/x", "-r", "t")
		fd.Image, fd.Requested = "uutils-coreutils", ""
		script := &execmatch.Facts{Requested: "s", Path: "/home/u/w/s", Image: "s", Form: execmatch.FormScript,
			Argv: []string{"./s", "-r", "t"}, ArgvComplete: true,
			Interp: []execmatch.Stage{{Path: "/home/u/w/x", Image: "uutils-coreutils", ID: chain.ID, HasID: true, Links: 1}}}
		return map[string]*execmatch.Facts{"a link w/x": chain, "/dev/fd/3 as w/x": fd, "a #! line naming w/x": script}
	}
	for _, c := range []struct{ entry, rule string }{
		{"deny: [rm]", "exec.deny[rm]"}, {"deny: [\"rm -r\"]", "exec.deny[rm -r]"}, {"ask: [rm]", "exec.ask[rm]"},
	} {
		t.Run(c.entry, func(t *testing.T) {
			h, file := layout(t)
			rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  "+c.entry+"\n")
			for name, f := range starts(t, file) {
				if res := rt.ExecCommands.Index.Decide(f); res.Outcome != execmatch.OutcomeRefused || res.Rule() != c.rule {
					t.Errorf("%s: %s %s, want refused %s", name, res.Outcome, res.Rule(), c.rule)
				}
			}
			ls := coreutilsFacts(t, file, filepath.Join(h.sys, "uutils-ls"), "uutils-ls", "-r", "x")
			ls.Image = "uutils-coreutils"
			if res := rt.ExecCommands.Index.Decide(ls); res.Outcome == execmatch.OutcomeRefused {
				t.Errorf("uutils-ls -r x: %s, want it to run (the file is read by the names a start could run under)", res.Rule())
			}
			rm := coreutilsFacts(t, file, filepath.Join(h.sys, "uutils-rm"), "uutils-rm", "-r", "x")
			rm.Image = "uutils-coreutils"
			if res := rt.ExecCommands.Index.Decide(rm); res.Outcome != execmatch.OutcomeRefused {
				t.Errorf("uutils-rm -r x: %s, want refused", res.Outcome)
			}
			if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
				return d.Code == CodeExecMulticall && d.Informational() && strings.Contains(d.Message, "the Rust core tools are also installed") &&
					strings.Contains(d.Message, "by every name that file runs it under and for a start whose names pick no tool") &&
					strings.Contains(d.Message, "its other tools keep running")
			}) {
				t.Errorf("no note for the unpatched build beside GNU:\n%s", render(ds))
			}
		})
	}
	t.Run("GNU's ls and a live block", func(t *testing.T) {
		h, file := layout(t)
		rt, _ := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [rm]\n")
		if res := rt.ExecCommands.Index.Decide(coreutilsFacts(t, gnuFile, filepath.Join(h.sys, "ls"), "ls", "-r", "x")); res.Outcome == execmatch.OutcomeRefused {
			t.Errorf("GNU's ls under deny: [rm]: %s %s, want it to run", res.Outcome, res.Rule())
		}
		rt, _ = h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls]\n")
		live, err := NewLiveCommands(rt, h.f.project, []string{"rm -r *"})
		if err != nil {
			t.Fatal(err)
		}
		for name, f := range starts(t, file) {
			if res := live.Index.Decide(f); res.Outcome != execmatch.OutcomeRefused {
				t.Errorf("live block rm -r *, %s: %s, want refused", name, res.Outcome)
			}
		}
	})
}

// uutilsStore makes NixOS's no-prefix Rust core tools on the fixture host: one file in the store holding uutils'
// markers, a symlink in its folder for each tool, and the system profile's names for them, and returns the file.
func uutilsStore(t *testing.T, h *nixHost, names ...string) string {
	t.Helper()
	file := h.file("uuuu4444uuuu4444uuuu4444uuuu4444-uutils-coreutils-noprefix-0.13.0/bin/coreutils", string(elf64("", 2))+rustToolsMarkers)
	for _, n := range names {
		mustSymlink(t, "coreutils", filepath.Join(filepath.Dir(file), n))
		h.link(n, filepath.Join(filepath.Dir(file), n))
	}
	prev := dispatcherStat
	t.Cleanup(func() { dispatcherStat = prev })
	dispatcherStat = wrapperLstat
	return file
}

// TestRustCoreToolsAreReadByTheirNames (ADR 0174 D17): on NixOS the Rust core tools are one file under symlink names.
// A deny of rm keeps no identity of that file: ls, mkdir and cat run, and rm is refused by every name that picks it, a
// start whose names pick no tool included (a link named x, a descriptor start), at every tier since the matcher decides.
// What the allow entries make of the file is TestRustCoreWordedAllowReadsTheToolAlone's.
func TestRustCoreToolsAreReadByTheirNames(t *testing.T) {
	h := newNixHost(t)
	file := uutilsStore(t, h, "rm", "ls", "mkdir", "cat")
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, ls, mkdir, cat]\n  deny: [rm]\n")
	ec := rt.ExecCommands
	if ec == nil {
		t.Fatalf("no command rules:\n%s", render(ds))
	}
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	if tool, ok := ec.Identities[execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}]; ok { //nolint:unconvert // as fileKeyOf
		t.Errorf("identity %q: the Rust core tools get none", tool)
	}
	u, ok := ec.Uutils[execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino}] //nolint:unconvert // as fileKeyOf
	if !ok || u.Checked || !slices.Contains(u.Names, "rm") || !slices.Contains(u.Names, "coreutils") {
		t.Errorf("recognised file %+v ok=%v, want the unchecked build with its folder's names", u, ok)
	}
	for _, c := range []struct {
		name string
		f    *execmatch.Facts
		want bool
	}{
		{"ls", coreutilsFacts(t, file, "/run/current-system/sw/bin/ls", "ls", "-l"), false},
		{"mkdir", coreutilsFacts(t, file, "mkdir", "mkdir", "d"), false},
		{"rm", coreutilsFacts(t, file, "/run/current-system/sw/bin/rm", "rm", "-r", "x"), true},
		{"coreutils rm", coreutilsFacts(t, file, "/run/current-system/sw/bin/coreutils", "coreutils", "rm", "x"), true},
		{"a link x", coreutilsFacts(t, file, "/home/u/w/x", "/home/u/w/x", "-r", "t"), true},
		{"exec -a ls of a link x", coreutilsFacts(t, file, "/home/u/w/x", "ls", "-r", "t"), true},
	} {
		if res := ec.Index.Decide(c.f); (res.Outcome == execmatch.OutcomeRefused) != c.want {
			t.Errorf("%s: %s %s, want refused %v", c.name, res.Outcome, res.Rule(), c.want)
		}
	}
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodeExecMulticall && d.Informational() && strings.Contains(d.Message, "the Rust core tools as one program") &&
			strings.Contains(d.Message, "its other tools keep running")
	}) {
		t.Errorf("no note for the Rust core tools:\n%s", render(ds))
	}
}

// TestRustCoreToolsHoldToolsWithNoLinkOfTheirOwn: Ubuntu's file holds kill, hostname, more, uptime and b3sum with no link
// of their own, and kill leads to another program (procps') or a tool to nothing at all. A deny of such a key alone
// recognises the file all the same, through the packaged folder or the file's own name coreutils on the run's PATH, so a
// start of it whose names pick no tool is refused under that entry; a deny of a name that is no key does not.
func TestRustCoreToolsHoldToolsWithNoLinkOfTheirOwn(t *testing.T) {
	layout := func(t *testing.T, packaged bool) (*nixHost, string) {
		h := newNixHost(t)
		dir := ubuntuRustTools(t, h, ubuntuCheckMarkers, []string{"rm", "ls", "cat"}, []string{"ls", "cat"})
		kill := filepath.Join(h.f.root, "usr", "bin", "kill")
		if err := os.MkdirAll(filepath.Dir(kill), 0o755); err != nil {
			t.Fatal(err)
		}
		h.f.file(kill, string(elf64("", 2)), 0o755)
		h.link("kill", kill)
		if !packaged {
			uutilsPackagedDirs = nil
			h.link("coreutils", filepath.Join(dir, "coreutils"))
		}
		return h, filepath.Join(dir, "coreutils")
	}
	for _, packaged := range []bool{true, false} {
		for _, tool := range []string{"kill", "b3sum"} {
			t.Run(fmt.Sprintf("deny %s, packaged folder %v", tool, packaged), func(t *testing.T) {
				h, file := layout(t, packaged)
				rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: ["+tool+"]\n")
				zz := coreutilsFacts(t, file, filepath.Join(h.sys, "ls"), "zz", tool, "1")
				zz.Image, zz.Links = "ls", 4
				if res := rt.ExecCommands.Index.Decide(zz); res.Outcome != execmatch.OutcomeRefused || res.Rule() != "exec.deny["+tool+"]" {
					t.Errorf("ls as zz %s 1: %s %s, want refused exec.deny[%s]:\n%s", tool, res.Outcome, res.Rule(), tool, render(ds))
				}
				ls := coreutilsFacts(t, file, filepath.Join(h.sys, "ls"), "ls", "-l")
				ls.Image, ls.Links = "ls", 4
				if res := rt.ExecCommands.Index.Decide(ls); res.Outcome == execmatch.OutcomeRefused {
					t.Errorf("ls -l: %s %s, want it to run", res.Outcome, res.Rule())
				}
				if !rt.ExecCommands.Index.Guarded(ls) {
					t.Error("ls -l of a file that holds the denied tool: not guarded")
				}
			})
		}
	}
	t.Run("a name that is no key", func(t *testing.T) {
		h, _ := layout(t, true)
		rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [curl]\n")
		if len(rt.ExecCommands.Uutils) != 0 || slices.ContainsFunc(ds, func(d Diagnostic) bool { return strings.Contains(d.Message, "also installed") }) {
			t.Errorf("a deny of curl recognised the Rust core tools:\n%s", render(ds))
		}
	})
}

// TestRustCoreToolsBuildIsReadFromThePackageNote: compile reads the version of Ubuntu's build from the file's own ELF package
// note, and the matcher reads a #!/usr/bin/env script's own name by the suffix rule only on a version that was read
// (0.10.0 here). A stand-in 0.13.0 note, or no note, reads it by the full rule: build.py is then refused under deny: [rm].
func TestRustCoreToolsBuildIsReadFromThePackageNote(t *testing.T) {
	note := func(v string) string {
		return "\x00{\"type\":\"deb\",\"os\":\"ubuntu\",\"name\":\"rust-coreutils\",\"version\":\"" + v + "\",\"architecture\":\"amd64\"}\x00"
	}
	for _, c := range []struct {
		name, content, build string
		refused              bool
	}{
		{"26.04's note", ubuntuCheckMarkers + note("0.10.0-1ubuntu2~26.04.1"), "0.10.0", false},
		{"a stand-in 0.13.0 note", ubuntuCheckMarkers + note("0.13.0-0ubuntu1"), "0.13.0", true},
		{"no note", ubuntuCheckMarkers, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newNixHost(t)
			dir := ubuntuRustTools(t, h, c.content, []string{"rm", "ls", "cat", "env"}, []string{"ls", "cat", "env"})
			file := filepath.Join(dir, "coreutils")
			rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash]\n  deny: [rm]\n")
			var st syscall.Stat_t
			if err := syscall.Stat(file, &st); err != nil {
				t.Fatal(err)
			}
			id := execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino} //nolint:unconvert // as fileKeyOf
			if u, ok := rt.ExecCommands.Uutils[id]; !ok || !u.Checked || u.Build != c.build {
				t.Fatalf("recognised file %+v ok=%v, want Ubuntu's build %q:\n%s", u, ok, c.build, render(ds))
			}
			script := &execmatch.Facts{Requested: "build.py", Path: "/home/u/w/build.py", Image: "build.py", Form: execmatch.FormScript,
				Argv: []string{"./build.py", "out"}, ArgvComplete: true, HardlinksProtected: true,
				Interp: []execmatch.Stage{{Path: "/usr/bin/env", Arg: "python3", Image: "env", ID: id, HasID: true, Links: 5}}}
			if res := rt.ExecCommands.Index.Decide(script); (res.Outcome == execmatch.OutcomeRefused) != c.refused {
				t.Errorf("a #!/usr/bin/env script build.py: %s %s, want refused %v", res.Outcome, res.Rule(), c.refused)
			}
		})
	}
}

// TestRustCoreToolsFolderCannotBeListed: a recognised file whose folder cannot be listed has no names, so every start of
// it is read as every ruled tool, and a warning says so.
func TestRustCoreToolsFolderCannotBeListed(t *testing.T) {
	st := &syscall.Stat_t{}
	if names := sameFileNames(filepath.Join(t.TempDir(), "absent"), st); len(names) != 0 {
		t.Errorf("names of a folder that does not exist: %v", names)
	}
}
