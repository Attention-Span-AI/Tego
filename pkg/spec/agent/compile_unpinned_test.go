// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestPermissionRefusalNothingPins: a permission refusal that a second walk does not pin on a place compile can name
// (no refusal met on it, a walk past the names compile follows, a folder whose mode gives the bit and that changed
// while the compile ran) refuses the compile with the advice to compile again, naming the path; a read of that walk the
// machine failed refuses it as the machine's. Only a folder whose mode gives the bit and whose ctime is older than the
// compile keeps the answer: a security module refused, which the agent cannot change.
func TestPermissionRefusalNothingPins(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches a folder whatever its mode")
	}
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	const dots = head + "fs:\n  write: [\"~/dots/\"]\n"
	globalHooks := func(t *testing.T, f *fixture) string {
		t.Helper()
		hooks := filepath.Join(f.home, "dots", "hooks")
		mkdir(t, hooks)
		f.file(filepath.Join(f.home, ".gitconfig"), "[core]\n\thooksPath = ~/dots/hooks\n", 0o644)
		return hooks
	}
	// refusedIn fails every lstat of path and every read of its last name in its folder with errno, as a security module
	// that refuses a look at it, or a home on a server that judges the folder by more than its mode, answers.
	refusedIn := func(t *testing.T, path string, errno unix.Errno) {
		t.Helper()
		failProbes(t, func(c probeCall) error {
			if (c.call == "lstat" && c.path == path) || (c.call == "readlinkat" && c.path == filepath.Base(path)) {
				return errno
			}
			return nil
		})
	}
	refusedAgain := func(t *testing.T, f *fixture, contract, path string, words ...string) {
		t.Helper()
		rt, ds, err := Compile(f.load(contract), f.machine, f.opts()...)
		if err == nil || rt != nil || probeRefusal(ds, path, append(words, "compile again")...) == nil {
			t.Fatalf("a refusal no place explains, at %s, compiled (table %v, error %v), or was refused without naming it "+
				"and saying to compile again:\n%s", path, rt != nil, err, render(ds))
		}
	}
	t.Run("no refusal met on the second walk", func(t *testing.T) {
		f := newFixture(t)
		hooks := globalHooks(t, f)
		fault := &faultOn{match: callOn("lstat", hooks, false), n: 1, times: 1, errno: unix.EACCES}
		failProbes(t, fault.fail)
		refusedAgain(t, f, dots, hooks)
		if fault.failed == 0 {
			t.Fatalf("the probe of %s was never made", hooks)
		}
	})
	t.Run("a folder that changed while the compile ran", func(t *testing.T) {
		f := newFixture(t)
		hooks := globalHooks(t, f)
		refusedIn(t, hooks, unix.EACCES)
		since := accessSince
		t.Cleanup(func() { accessSince = since })
		accessSince = func() unix.Timespec { return unix.Timespec{} } // every ctime is at or after the compile's start
		refusedAgain(t, f, dots, hooks)
	})
	t.Run("a folder the walk leaves by \"..\"", func(t *testing.T) {
		f := newFixture(t)
		gd := filepath.Join(f.project, "work", "r", ".git")
		gitRepo(t, f, filepath.Dir(gd))
		hooks := filepath.Join(gd, "hooks")
		if err := os.Remove(hooks); err != nil {
			t.Fatal(err)
		}
		locked := filepath.Join(gd, "locked")
		mkdir(t, locked)
		mkdir(t, filepath.Join(gd, "real-hooks"))
		mustSymlink(t, "locked/../real-hooks", hooks)
		chmodFor(t, locked, 0, 0o755)
		refusedAgain(t, f, head+"fs:\n  write: [\"work/\"]\n", hooks, strconv.Quote(locked))
	})
	t.Run("a security module's refusal of a folder older than the compile", func(t *testing.T) {
		f := newFixture(t)
		hooks := globalHooks(t, f)
		refusedIn(t, hooks, unix.EACCES)
		since := accessSince
		t.Cleanup(func() { accessSince = since })
		accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} }
		if _, ds, err := Compile(f.load(dots), f.machine, f.opts()...); err != nil {
			t.Fatalf("a refusal a folder's mode does not explain, of a folder older than the compile, refused it: %v\n%s", err, render(ds))
		}
	})
	t.Run("a walk through more names than compile follows", func(t *testing.T) {
		f := newFixture(t)
		gd := filepath.Join(f.project, "work", "r", ".git")
		gitRepo(t, f, filepath.Dir(gd))
		hooks := filepath.Join(gd, "hooks")
		if err := os.Remove(hooks); err != nil {
			t.Fatal(err)
		}
		mkdir(t, filepath.Join(gd, "a"))
		mkdir(t, filepath.Join(gd, "d", "hooks"))
		mustSymlink(t, strings.Repeat("a/../", 550)+"d/hooks", hooks)
		chmodFor(t, filepath.Join(gd, "d"), 0, 0o755)
		refusedAgain(t, f, head+"fs:\n  write: [\"work/\"]\n", hooks)
	})
	t.Run("a read of the second walk the machine failed", func(t *testing.T) {
		f := newFixture(t)
		hooks := globalHooks(t, f)
		// The probe's lstat is refused once; the next read of the name, the second walk's, fails as a machine fails.
		lstat := &faultOn{match: callOn("lstat", hooks, false), n: 1, times: 1, errno: unix.EACCES}
		read := false
		failProbes(t, func(c probeCall) error {
			if err := lstat.fail(c); err != nil {
				return err
			}
			if c.call == "readlinkat" && c.path == "hooks" && lstat.failed > 0 && !read {
				read = true
				return unix.ENOMEM
			}
			return nil
		})
		refusedAgain(t, f, dots, hooks, unix.ENOMEM.Error())
	})
}

// TestBusyFolderOfAnotherAccountSaysWhenToCompileAgain: another account's folder its owner is working in changes while
// a compile runs, and a refusal the compile keeps there must not have changed: the compile is refused with the advice to
// compile again once that folder is quiet, naming it, and the advice does not point at a security module.
func TestBusyFolderOfAnotherAccountSaysWhenToCompileAgain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches a folder whatever its mode")
	}
	f := newFixture(t)
	aws, foreign := filepath.Join(f.home, ".aws"), filepath.Join(f.home, "foreign")
	if err := os.Remove(aws); err != nil {
		t.Fatal(err)
	}
	mkdir(t, filepath.Join(foreign, "aws"))
	mustSymlink(t, filepath.Join(foreign, "aws"), aws)
	lock(t, foreign)
	asAnotherAccount(t)
	accessSince = func() unix.Timespec { return unix.Timespec{} } // every ctime is at or after the compile's start
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"), f.machine, f.opts()...)
	d := probeRefusal(ds, aws, "compile again")
	if err == nil || rt != nil || d == nil {
		t.Fatalf("another account's folder that changed while the compile ran compiled (table %v, error %v), or was refused "+
			"without saying to compile again:\n%s", rt != nil, err, render(ds))
	}
	if !strings.Contains(d.Fix, "quiet") || !strings.Contains(d.Fix, foreign) || strings.Contains(d.Fix, "security module") {
		t.Errorf("the advice must say to compile again once %s is quiet, and point at no security module:\n  fix: %s", foreign, d.Fix)
	}
}

// TestKeptRefusalPinned: a refusal kept as the tree's answer, another account's folder, must have been the tree's at
// the first look too. A process of the agent's alive during the compile could swap what the second walk meets: rename
// another account's folder into the place, re-point a link on the way, or give a folder of its own back its search
// before the second walk passes it. Another account's folder, or a link the second walk follows, that changed while
// the compile ran refuses with the advice to compile again; and the second walk of a look that does not follow its last
// name (an lstat) stops at that name, so a link there leads it nowhere a look never went.
func TestKeptRefusalPinned(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches a folder whatever its mode")
	}
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	// foreign makes ~/.aws a link into ~/foreign, another account's folder this user may not search, older than the
	// compile.
	foreign := func(t *testing.T) (*fixture, string) {
		t.Helper()
		f := newFixture(t)
		aws := filepath.Join(f.home, ".aws")
		if err := os.Remove(aws); err != nil {
			t.Fatal(err)
		}
		mkdir(t, filepath.Join(f.home, "foreign", "aws"))
		mustSymlink(t, filepath.Join(f.home, "foreign", "aws"), aws)
		lock(t, filepath.Join(f.home, "foreign"))
		asAnotherAccount(t)
		return f, aws
	}
	refusedAgain := func(t *testing.T, f *fixture, path string) {
		t.Helper()
		rt, ds, err := Compile(f.load(head), f.machine, f.opts()...)
		if err == nil || rt != nil || probeRefusal(ds, path, "compile again") == nil {
			t.Fatalf("a kept refusal the second walk cannot pin, at %s, compiled (table %v, error %v), or was refused without "+
				"naming it and saying to compile again:\n%s", path, rt != nil, err, render(ds))
		}
	}
	t.Run("kept: another account's folder older than the compile", func(t *testing.T) {
		f, aws := foreign(t)
		if _, ds, err := Compile(f.load(head), f.machine, f.opts()...); err != nil {
			t.Fatalf("a walk through %s into another account's folder refused the compile: %v\n%s", aws, err, render(ds))
		}
	})
	t.Run("another account's folder that changed while the compile ran", func(t *testing.T) {
		f, aws := foreign(t)
		accessSince = func() unix.Timespec { return unix.Timespec{} } // every ctime is at or after the compile's start
		refusedAgain(t, f, aws)
	})
	t.Run("a link the second walk follows that changed while the compile ran", func(t *testing.T) {
		f, aws := foreign(t)
		lstat := sysLstat
		t.Cleanup(func() { sysLstat = lstat })
		sysLstat = func(p string, st *unix.Stat_t) error {
			err := lstat(p, st)
			if err == nil && p == aws {
				st.Ctim = unix.Timespec{Sec: 1 << 41} // re-pointed after the compile began
			}
			return err
		}
		refusedAgain(t, f, aws)
	})
	t.Run("a look at the link itself refused, the link then followed", func(t *testing.T) {
		f, aws := foreign(t)
		// The probe's lstat of the link is refused (its folder was locked then); the second walk finds the folder
		// searchable and must not follow the link into another account's folder the lstat never asked.
		failProbes(t, func(c probeCall) error {
			if c.call == "lstat" && c.path == aws {
				return unix.EACCES
			}
			return nil
		})
		refusedAgain(t, f, aws)
	})
}
