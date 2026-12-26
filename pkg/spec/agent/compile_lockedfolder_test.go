// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// lockedRefusal is the error of a compile a folder of this user's refused, which names folder and says to give its owner
// back read and search; nil when there is none.
func lockedRefusal(ds []Diagnostic, folder string) *Diagnostic {
	return ownPlaceRefusal(ds, folder, "chmod u+rx")
}

// lock takes every permission of the folder dir away for the rest of the test.
func lock(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
}

// TestLockedFolderRefuses: a folder of the user's own that its owner may not search hides what lies beneath it from
// compile, and only its owner can make it searchable again: the compile is refused, naming the folder, the same way at
// every compile until the folder is searchable or gone. A built-in deny_read entry beneath one (and one that is a link
// into one), a .git/hooks link into one, and a global core.hooksPath beneath one.
func TestLockedFolderRefuses(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root searches a folder whatever its mode")
	}
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	for _, c := range []struct {
		name     string
		contract string
		// plant makes the tree and locks the folder the refusal must name.
		plant func(t *testing.T, f *fixture) (locked string)
	}{
		{"a built-in deny_read entry beneath it", head, func(t *testing.T, f *fixture) string {
			docker := filepath.Join(f.home, ".docker")
			if err := os.Mkdir(docker, 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(filepath.Join(docker, "config.json"), "{}", 0o600)
			lock(t, docker)
			return docker
		}},
		{"a built-in deny_read entry that is a link into it", head, func(t *testing.T, f *fixture) string {
			aws := filepath.Join(f.home, ".aws")
			if err := os.Remove(aws); err != nil {
				t.Fatal(err)
			}
			synced := filepath.Join(f.root, "synced")
			if err := os.MkdirAll(filepath.Join(synced, "aws"), 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(filepath.Join(synced, "aws", "credentials"), "k", 0o600)
			mustSymlink(t, filepath.Join(synced, "aws"), aws)
			lock(t, synced)
			return synced
		}},
		{"a .git/hooks link into it", head + "fs:\n  write: [\"work/\"]\n", func(t *testing.T, f *fixture) string {
			d := filepath.Join(f.project, "work", "d")
			linkedHooksRepo(t, f, filepath.Join(d, "hooks"))
			lock(t, d)
			return d
		}},
		{"a global core.hooksPath beneath it", head + "fs:\n  write: [\"~/dots/\"]\n", func(t *testing.T, f *fixture) string {
			dots := filepath.Join(f.home, "dots")
			if err := os.MkdirAll(filepath.Join(dots, "hooks"), 0o755); err != nil {
				t.Fatal(err)
			}
			f.file(filepath.Join(f.home, ".gitconfig"), "[core]\n\thooksPath = ~/dots/hooks\n", 0o644)
			lock(t, dots)
			return dots
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			locked := c.plant(t, f)
			rt, ds, err := Compile(f.load(c.contract), f.machine, f.opts()...)
			if err == nil || rt != nil || lockedRefusal(ds, locked) == nil {
				var rows []string
				if rt != nil {
					for _, r := range rt.FS {
						if r.Kind == FSDenyRead && r.BuiltIn && strings.HasPrefix(r.Path, f.home) {
							rows = append(rows, "deny_read "+r.Path+" -> "+r.Resolved)
						}
					}
					for _, r := range ordinaryDenyWriteRows(rt) {
						rows = append(rows, "deny_write "+r.Path+" -> "+r.Resolved)
					}
					for _, a := range rt.AbsentDenyRead {
						rows = append(rows, "absent "+a.Path)
					}
				}
				t.Fatalf("a folder of this user's that may not be searched, %s, compiled (table %v, error %v), the rows %q\n%s", locked, rt != nil, err, rows, render(ds))
			}
		})
	}
}

// TestLockedFolderOfAnotherOwnerKept: a folder this process may not search keeps its answer where its owner is
// another account (a ~/.docker made through sudo) or where its mode lets its owner search it and it is older than the
// compile (a security module refused): the agent can change neither, so the walk's answer is the tree's. A built-in
// deny_read entry beneath such a folder is held where its spelling names it, never left out. A refusal no folder
// explains is refused with the advice to compile again (TestPermissionRefusalNothingPins).
func TestLockedFolderOfAnotherOwnerKept(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches a folder whatever its mode")
	}
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	plant := func(t *testing.T) (*fixture, string) {
		t.Helper()
		f := newFixture(t)
		docker := filepath.Join(f.home, ".docker")
		if err := os.Mkdir(docker, 0o755); err != nil {
			t.Fatal(err)
		}
		f.file(filepath.Join(docker, "config.json"), "{}", 0o600)
		return f, filepath.Join(docker, "config.json")
	}
	t.Run("another account's folder", func(t *testing.T) {
		f, config := plant(t)
		lock(t, filepath.Dir(config))
		asAnotherAccount(t)
		rt, ds, err := Compile(f.load(head), f.machine, f.opts()...)
		if err != nil || findFS(rt, FSDenyRead, config) == nil {
			t.Fatalf("a folder of another account's refused the compile or left %s without a row: %v\n%s", config, err, render(ds))
		}
	})
	t.Run("a security module's refusal", func(t *testing.T) {
		f, config := plant(t)
		failProbes(t, func(c probeCall) error {
			if ((c.call == "stat" || c.call == "lstat" || c.call == "open") && c.path == config) ||
				(c.call == "readlinkat" && c.path == filepath.Base(config)) {
				return unix.EACCES
			}
			return nil
		})
		since := accessSince
		t.Cleanup(func() { accessSince = since })
		accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} }
		rt, ds, err := Compile(f.load(head), f.machine, f.opts()...)
		if err != nil || findFS(rt, FSDenyRead, config) == nil {
			t.Fatalf("an EACCES no folder's mode explains refused the compile or left %s without a row: %v\n%s", config, err, render(ds))
		}
		if slices.ContainsFunc(rt.AbsentDenyRead, func(a AbsentRow) bool { return a.Path == config }) {
			t.Errorf("%s is there, and is no absent row", config)
		}
	})
}

// TestAgentsFolderRefusesAnotherCompilingUID: where the compile runs as another uid than the agent's (root at a root
// tier), a folder of the agent's that refuses its walk is the agent's to change whatever its owner's bits say: a home
// exported with root_squash judges root as another account, so the usual 0700 refuses it with the owner's search set.
// The compile is refused, naming the folder, with what lets it through.
func TestAgentsFolderRefusesAnotherCompilingUID(t *testing.T) {
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	f := newFixture(t)
	docker := filepath.Join(f.home, ".docker")
	if err := os.Mkdir(docker, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(docker, "config.json")
	f.file(config, "{}", 0o600)
	// The server's answer to root, for every look beneath the folder.
	failProbes(t, func(c probeCall) error {
		if ((c.call == "stat" || c.call == "lstat" || c.call == "open") && c.path == config) ||
			(c.call == "readlinkat" && c.path == filepath.Base(config)) {
			return unix.EACCES
		}
		return nil
	})
	euid, since := accessEuid, accessSince
	t.Cleanup(func() { accessEuid, accessSince = euid, since })
	accessEuid = func() int { return os.Getuid() + 1 }
	accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} } // the folder is older than the compile
	rt, ds, err := Compile(f.load(head), f.machine, f.opts()...)
	if err == nil || rt != nil || ownPlaceRefusal(ds, docker, "chmod o+rx") == nil {
		t.Fatalf("a folder of the agent's refused a compile that runs as another uid, and it compiled (table %v, error %v), or "+
			"was refused without naming it and what lets it through:\n%s", rt != nil, err, render(ds))
	}
	if d := ownPlaceRefusal(ds, docker, "chmod o+rx"); !strings.Contains(d.Fix, "root_squash") || !strings.Contains(d.Fix, "allow_root") {
		t.Errorf("the fix must name the export and the mount option that let root through: %s", d.Fix)
	}
}

// TestEntryBeneathAnotherAccountsFolderSaysWhy: a declared fs.deny_read entry and an fs.deny_write entry beneath another
// account's folder this user may not search are there, but compile cannot look at them: the error says so, never that
// the place does not exist, and the outcome is the one a missing place has.
func TestEntryBeneathAnotherAccountsFolderSaysWhy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches a folder whatever its mode")
	}
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	for _, c := range []struct{ name, fs string }{
		{"fs.deny_read", "fs:\n  deny_read: [\"~/work/vault/key\"]\n"},
		{"fs.deny_write", "fs:\n  write: [\"~/work/\"]\n  deny_write: [\"~/work/vault/key\"]\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			vault := filepath.Join(f.home, "work", "vault")
			mkdir(t, vault)
			key := filepath.Join(vault, "key")
			f.file(key, "k", 0o600)
			lock(t, vault)
			asAnotherAccount(t)
			rt, ds, err := Compile(f.load(head+c.fs), f.machine, f.opts()...)
			said := slices.ContainsFunc(ds, func(d Diagnostic) bool {
				return d.IsError() && d.Code == CodePathMissing && strings.Contains(d.Message, key+" could not be looked at (permission denied)")
			})
			if err == nil || rt != nil || !said || strings.Contains(render(ds), "does not exist") {
				t.Fatalf("an entry beneath another account's folder compiled (table %v, error %v), or its error did not say compile "+
					"could not look at it:\n%s", rt != nil, err, render(ds))
			}
		})
	}
}

// TestFolderOwnerUnreadRefusesAnotherCompilingUID: a FUSE mount without allow_root refuses every uid but its mounter's,
// the look at its own root included, so a compile that runs as another uid than the agent's (root at a root tier)
// cannot read who owns the folder that refused its walk. The cause is the one a folder of the agent's has there: the
// compile is refused, naming the folder and what lets the compile through, never with the advice to compile again.
func TestFolderOwnerUnreadRefusesAnotherCompilingUID(t *testing.T) {
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	f := newFixture(t)
	docker := filepath.Join(f.home, ".docker")
	if err := os.Mkdir(docker, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(docker, "config.json")
	f.file(config, "{}", 0o600)
	// The mount's answer to root: every look beneath its root, and the look at the root itself.
	failProbes(t, func(c probeCall) error {
		if ((c.call == "stat" || c.call == "lstat" || c.call == "open") && (c.path == config || c.path == docker)) ||
			(c.call == "readlinkat" && c.path == filepath.Base(config)) {
			return unix.EACCES
		}
		return nil
	})
	euid, since := accessEuid, accessSince
	t.Cleanup(func() { accessEuid, accessSince = euid, since })
	accessEuid = func() int { return os.Getuid() + 1 }
	accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} }
	rt, ds, err := Compile(f.load(head), f.machine, f.opts()...)
	d := ownPlaceRefusal(ds, docker, "chmod o+rx")
	if err == nil || rt != nil || d == nil {
		t.Fatalf("a folder whose owner a compile running as another uid cannot read refused its walk, and it compiled (table "+
			"%v, error %v), or was refused without naming it and what lets it through:\n%s", rt != nil, err, render(ds))
	}
	if !strings.Contains(d.Fix, "allow_root") || strings.Contains(d.Message, "of the agent's") {
		t.Errorf("the refusal must name the mount option and claim no owner it could not read: %s\n  fix: %s", d.Message, d.Fix)
	}
}

// TestMountRootUnreadRefusesAnotherCompilingUID: the root of a FUSE mount without allow_root refuses its own look (a
// stat, an lstat) to a compile that runs as another uid than the agent's, while every name on the way to it reads from
// local folders, so the second walk meets no refusal. The look at the root decides: the compile is refused naming the
// root and what lets the compile through, and no refusal beside that one says to compile again.
func TestMountRootUnreadRefusesAnotherCompilingUID(t *testing.T) {
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"~/.docker/\"]\n"
	f := newFixture(t)
	docker := filepath.Join(f.home, ".docker")
	if err := os.Mkdir(docker, 0o700); err != nil {
		t.Fatal(err)
	}
	failProbes(t, func(c probeCall) error {
		if (c.call == "stat" || c.call == "lstat") && c.path == docker {
			return unix.EACCES
		}
		return nil
	})
	euid, since := accessEuid, accessSince
	t.Cleanup(func() { accessEuid, accessSince = euid, since })
	accessEuid = func() int { return os.Getuid() + 1 }
	accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} }
	rt, ds, err := Compile(f.load(contract), f.machine, f.opts()...)
	d := ownPlaceRefusal(ds, docker, "chmod o+rx")
	if err == nil || rt != nil || d == nil {
		t.Fatalf("a mount root whose look a compile running as another uid is refused, compiled (table %v, error %v), or "+
			"was refused without naming it and what lets it through:\n%s", rt != nil, err, render(ds))
	}
	if !strings.Contains(d.Fix, "allow_root") {
		t.Errorf("the refusal must name the mount option: %s\n  fix: %s", d.Message, d.Fix)
	}
	for _, e := range ds {
		if e.IsError() && strings.Contains(e.Fix, "compile again") {
			t.Errorf("a refusal beside the mount root's says to compile again: %s\n  fix: %s", e.Message, e.Fix)
		}
	}
}

// TestAWriteEntryWithNoPlaceEndsTheSearch: a write entry whose look the machine refused has no place, so it encloses no
// folder. With the working folder beneath no other entry, and a repository beneath another, the deny_write search ends
// and the compile is refused naming the entry the look was refused at.
func TestAWriteEntryWithNoPlaceEndsTheSearch(t *testing.T) {
	f := newFixture(t)
	docker := filepath.Join(f.home, ".docker")
	if err := os.Mkdir(docker, 0o700); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(f.root, "work")
	gitRepo(t, f, filepath.Join(work, "app"))
	failProbes(t, func(c probeCall) error {
		if (c.call == "stat" || c.call == "lstat") && c.path == docker {
			return unix.EACCES
		}
		return nil
	})
	euid, since := accessEuid, accessSince
	t.Cleanup(func() { accessEuid, accessSince = euid, since })
	accessEuid = func() int { return os.Getuid() + 1 }
	accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} }
	contract := fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"~/.docker/\", %s]\n", strconv.Quote(work+"/"))
	var rt *RuleTable
	var ds []Diagnostic
	var err error
	within(t, "a compile with a write entry whose look was refused", func() {
		rt, ds, err = Compile(f.load(contract), f.machine, f.opts()...)
	})
	if err == nil || rt != nil || ownPlaceRefusal(ds, docker, "chmod o+rx") == nil {
		t.Fatalf("a write entry whose look was refused compiled (table %v, error %v), or was refused without naming it:\n%s",
			rt != nil, err, render(ds))
	}
}

// TestAnEntryWithNoPlaceEnclosesNothing: writeIndex.enclosing, which says what a write entry covers (denySearch.covered)
// and which entry the working folder lies in, passes over an entry with no resolved place: an empty path is above none.
func TestAnEntryWithNoPlaceEnclosesNothing(t *testing.T) {
	writes := newWriteIndex([]writePath{{declared: "/home/u/.docker"}, {declared: "/w", resolved: "/w"}}, nil)
	for _, p := range []string{"/", "/home", "/home/u/.docker", "/elsewhere/a"} {
		if w, ok := writes.enclosing(p); ok {
			t.Errorf("%s lies beneath no placed entry, and enclosing answers %+v", p, w)
		}
	}
	if w, ok := writes.enclosing("/w/a"); !ok || w.resolved != "/w" {
		t.Errorf("/w/a lies beneath /w, and enclosing answers %+v, %v", w, ok)
	}
}
