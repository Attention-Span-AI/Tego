// SPDX-License-Identifier: AGPL-3.0-only

package guide

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/rootpath"
)

// treeFS is the real file system under root as the tests see it, with every owner replaced by uid (the tests do not run
// as root), and everything above root, /tmp and the like, reported as the root-owned 0755 directories a system has: the
// walk starts at /, and the test's own directory is not where the question is.
func treeFS(root string, uid uint32) pathFS {
	under := func(p string) bool { return p == root || strings.HasPrefix(p, root+"/") }
	return pathFS{walk: rootpath.FS{
		Lstat: func(p string, st *unix.Stat_t) error {
			if err := unix.Lstat(p, st); err != nil {
				return err
			}
			if !under(p) {
				st.Uid, st.Mode = 0, unix.S_IFDIR|0o755
				return nil
			}
			st.Uid = uid
			if st.Mode&unix.S_IFMT == unix.S_IFDIR { // the test's folders stand for a system's, whatever the umask made them
				st.Mode &^= unix.S_IWGRP | unix.S_IWOTH
			}
			return nil
		},
		Readlink: os.Readlink,
	}, executable: func(p string) bool { return unix.Access(p, unix.X_OK) == nil }}
}

// asRoot is treeFS for a test that keeps its files in dir.
func asRoot(dir string, uid uint32) pathFS { return treeFS(dir, uid) }

// fakeNode is one entry of fakeFS: a directory, a file or a link, with an owner and a mode.
type fakeNode struct {
	uid  uint32
	mode uint32 // type bits and permission bits
	to   string // a link's target
}

// fakeFS is a file system laid out in a map, so a test can build NixOS's chain exactly and change one link or one
// directory of it.
func fakeFS(nodes map[string]fakeNode) pathFS {
	return pathFS{walk: rootpath.FS{
		Lstat: func(p string, st *unix.Stat_t) error {
			n, ok := nodes[p]
			if !ok {
				return unix.ENOENT
			}
			st.Uid, st.Mode = n.uid, n.mode
			return nil
		},
		Readlink: func(p string) (string, error) {
			n, ok := nodes[p]
			if !ok || n.mode&unix.S_IFMT != unix.S_IFLNK {
				return "", unix.EINVAL
			}
			return n.to, nil
		},
	}, executable: func(string) bool { return true }}
}

const (
	dirRoot  = unix.S_IFDIR | 0o755
	fileRoot = unix.S_IFREG | 0o555
	linkAny  = unix.S_IFLNK | 0o777
)

// nixosChain is a NixOS system's way to systemd-run: /run/current-system is a link to the system's store path, whose
// sw/bin/systemd-run is a link into the systemd package, all of them in the store, which is root:nixbld 1775.
func nixosChain() map[string]fakeNode {
	sys := "/nix/store/aaaa-nixos-system-26.11"
	pkg := "/nix/store/bbbb-systemd-259/bin/systemd-run"
	return map[string]fakeNode{
		"/":                               {0, dirRoot, ""},
		"/run":                            {0, dirRoot, ""},
		"/run/current-system":             {0, linkAny, sys},
		"/nix":                            {0, dirRoot, ""},
		"/nix/store":                      {0, unix.S_IFDIR | 0o775 | unix.S_ISVTX, ""},
		sys:                               {0, dirRoot, ""},
		sys + "/sw":                       {0, dirRoot, ""},
		sys + "/sw/bin":                   {0, dirRoot, ""},
		sys + "/sw/bin/systemd-run":       {0, linkAny, pkg},
		"/nix/store/bbbb-systemd-259":     {0, dirRoot, ""},
		"/nix/store/bbbb-systemd-259/bin": {0, dirRoot, ""},
		pkg:                               {0, fileRoot, ""},
	}
}

const nixosRunner = "/run/current-system/sw/bin/systemd-run"

// The NixOS layout is accepted as it is, the store's group write bit and sticky bit included, by name.
func TestSystemdRunPathAcceptsNixOSChain(t *testing.T) {
	if path, err := systemdRunPath([]string{"/usr/bin/systemd-run", nixosRunner}, fakeFS(nixosChain())); path != nixosRunner || err != nil {
		t.Fatalf("%q, %v", path, err)
	}
}

// Every link and directory on the way is judged, not only the file at the end. Each case changes one thing of the
// NixOS chain, and the walk must refuse and say which.
func TestSystemdRunPathJudgesTheWholeChain(t *testing.T) {
	sys := "/nix/store/aaaa-nixos-system-26.11"
	for name, tc := range map[string]struct {
		change func(map[string]fakeNode)
		names  string
	}{
		"/run owned by a user":           {func(m map[string]fakeNode) { m["/run"] = fakeNode{1000, dirRoot, ""} }, "/run"},
		"/run writable by the group":     {func(m map[string]fakeNode) { m["/run"] = fakeNode{0, unix.S_IFDIR | 0o775, ""} }, "/run"},
		"the first link owned by a user": {func(m map[string]fakeNode) { m["/run/current-system"] = fakeNode{1000, linkAny, sys} }, "/run/current-system"},
		"the system folder writable":     {func(m map[string]fakeNode) { m[sys+"/sw/bin"] = fakeNode{0, unix.S_IFDIR | 0o757, ""} }, "sw/bin"},
		"the middle link owned by a user": {func(m map[string]fakeNode) {
			m[sys+"/sw/bin/systemd-run"] = fakeNode{1000, linkAny, "/nix/store/bbbb-systemd-259/bin/systemd-run"}
		}, "sw/bin/systemd-run"},
		"the package folder owned by a user": {func(m map[string]fakeNode) { m["/nix/store/bbbb-systemd-259"] = fakeNode{1000, dirRoot, ""} }, "bbbb-systemd-259"},
		"the file group-writable": {func(m map[string]fakeNode) {
			m["/nix/store/bbbb-systemd-259/bin/systemd-run"] = fakeNode{0, unix.S_IFREG | 0o575, ""}
		}, "systemd-run"},
		"the store writable by others": {func(m map[string]fakeNode) { m["/nix/store"] = fakeNode{0, unix.S_IFDIR | 0o777 | unix.S_ISVTX, ""} }, "/nix/store"},
		"the store owned by a user":    {func(m map[string]fakeNode) { m["/nix/store"] = fakeNode{1000, unix.S_IFDIR | 0o775 | unix.S_ISVTX, ""} }, "/nix/store"},
		"a link into a folder the user owns": {func(m map[string]fakeNode) {
			m["/run/current-system"] = fakeNode{0, linkAny, "/home/u/sys"}
			m["/home"] = fakeNode{0, dirRoot, ""}
			m["/home/u"] = fakeNode{1000, dirRoot, ""}
			m["/home/u/sys"] = fakeNode{0, dirRoot, ""}
		}, "/home/u"},
	} {
		t.Run(name, func(t *testing.T) {
			m := nixosChain()
			tc.change(m)
			path, err := systemdRunPath([]string{nixosRunner}, fakeFS(m))
			if path != "" || err == nil {
				t.Fatalf("used %q, %v", path, err)
			}
			if !strings.Contains(err.Error(), tc.names) || !strings.Contains(err.Error(), nixosRunner) {
				t.Fatalf("the refusal does not name %q and the place: %v", tc.names, err)
			}
		})
	}
	// The store is accepted by name only: another folder with the store's mode is not.
	m := nixosChain()
	m["/nix"] = fakeNode{0, unix.S_IFDIR | 0o775 | unix.S_ISVTX, ""}
	if path, err := systemdRunPath([]string{nixosRunner}, fakeFS(m)); path != "" || err == nil {
		t.Fatalf("a group-writable folder other than the store was accepted: %q", path)
	}
}

// A chain of relative links, and a loop, behave: the walk follows the first and gives up on the second.
func TestSystemdRunPathRelativeLinksAndLoops(t *testing.T) {
	m := map[string]fakeNode{
		"/":                    {0, dirRoot, ""},
		"/usr":                 {0, dirRoot, ""},
		"/usr/bin":             {0, dirRoot, ""},
		"/usr/bin/systemd-run": {0, fileRoot, ""},
		"/bin":                 {0, linkAny, "usr/bin"},
		"/loop":                {0, linkAny, "loop"},
	}
	if path, err := systemdRunPath([]string{"/bin/systemd-run"}, fakeFS(m)); path != "/bin/systemd-run" || err != nil {
		t.Fatalf("merged /usr: %q, %v", path, err)
	}
	if path, err := systemdRunPath([]string{"/loop/systemd-run"}, fakeFS(m)); path != "" || err == nil {
		t.Fatalf("a loop: %q, %v", path, err)
	}
}

func TestSystemdRunPathChecksOnlyItsFixedList(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "systemd-run")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	missing := filepath.Join(dir, "missing")
	if path, err := systemdRunPath([]string{missing}, asRoot(dir, 0)); path != "" || err == nil {
		t.Fatalf("PATH supplied a runner outside the list: %q, %v", path, err)
	}
	if path, err := systemdRunPath([]string{missing, fake}, asRoot(dir, 0)); path != fake || err != nil {
		t.Fatalf("fixed executable: %q, %v", path, err)
	}
	if err := os.Chmod(fake, 0o644); err != nil {
		t.Fatal(err)
	}
	if path, err := systemdRunPath([]string{fake, dir}, asRoot(dir, 0)); path != "" || err == nil {
		t.Fatalf("unusable entries: %q, %v", path, err)
	}
}

// The NixOS layout: the fixed path is a chain of links that ends at a read-only file elsewhere. The file at the end
// is what is judged, and it is the third and last of the places.
func TestSystemdRunPathFollowsALinkChainToItsRootOwnedEnd(t *testing.T) {
	dir := t.TempDir()
	end := filepath.Join(dir, "store", "systemd-run")
	if err := os.MkdirAll(filepath.Dir(end), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(end, []byte("#!/bin/sh\n"), 0o555); err != nil {
		t.Fatal(err)
	}
	middle := filepath.Join(dir, "profile-bin-systemd-run")
	top := filepath.Join(dir, "current-system-sw-bin-systemd-run")
	if err := os.Symlink(end, middle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(middle, top); err != nil {
		t.Fatal(err)
	}
	absent := []string{filepath.Join(dir, "usr-bin"), filepath.Join(dir, "bin")}
	if path, err := systemdRunPath(append(absent, top), asRoot(dir, 0)); path != top || err != nil {
		t.Fatalf("chain ending in a root-owned file: %q, %v", path, err)
	}
}

func TestSystemdRunPathRefusesAFileRootDoesNotAloneControl(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil { // the umask must not hide the bit under test
			t.Fatal(err)
		}
		return path
	}
	good := write("good", 0o555)
	for name, tc := range map[string]struct {
		path string
		fs   pathFS
	}{
		"owned by a user":         {good, asRoot(dir, uint32(os.Getuid())+1)},
		"writable by the group":   {write("group", 0o575), asRoot(dir, 0)},
		"writable by others":      {write("others", 0o757), asRoot(dir, 0)},
		"a directory, not a file": {dir, asRoot(dir, 0)},
	} {
		t.Run(name, func(t *testing.T) {
			path, err := systemdRunPath([]string{tc.path}, tc.fs)
			if path != "" || err == nil {
				t.Fatalf("used %q, %v", path, err)
			}
		})
	}
	// A refused first entry does not hide a usable later one, and the refusal is named when there is no later one.
	if path, err := systemdRunPath([]string{write("group2", 0o575), good}, asRoot(dir, 0)); path != good || err != nil {
		t.Fatalf("later entry: %q, %v", path, err)
	}
	if _, err := systemdRunPath([]string{write("others2", 0o757)}, asRoot(dir, 0)); err == nil || !strings.Contains(err.Error(), "others2") {
		t.Fatalf("the refused file is not named: %v", err)
	}
}

func TestSystemdRunPathMissingErrorNamesAllThreePlaces(t *testing.T) {
	dir := t.TempDir()
	_, err := systemdRunPath([]string{filepath.Join(dir, "absent")}, asRoot(dir, 0))
	if err == nil {
		t.Fatal("no error")
	}
	for _, place := range []string{"/usr/bin", "/bin", "/run/current-system/sw/bin"} {
		if !strings.Contains(err.Error(), place) {
			t.Fatalf("%q does not name %s", err, place)
		}
	}
}

// A PATH-only systemd-run used to make the guide offer automatic entry even when the handoff could not find its
// fixed executable. Both must ask the same question, including when the executable is absent from PATH.
func TestOpenScopeUsesTheHandoffsRunnerCheck(t *testing.T) {
	prev := scopeRunner
	t.Cleanup(func() { scopeRunner = prev })
	for _, available := range []bool{true, false} {
		t.Run(map[bool]string{true: "fixed runner available", false: "PATH runner only"}[available], func(t *testing.T) {
			dir := t.TempDir()
			if !available {
				if err := os.WriteFile(filepath.Join(dir, "systemd-run"), []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			called := false
			scopeRunner = func() (string, error) {
				called = true
				if available {
					return "/usr/bin/systemd-run", nil
				}
				return systemdRunPath([]string{filepath.Join(dir, "absent")}, asRoot(dir, 0))
			}
			env := func(name string) string {
				if name == "PATH" {
					return dir
				}
				return ""
			}
			o := openScope(env, os.Getuid(), t.TempDir(), reader{})
			if !called {
				t.Fatal("guide did not check the handoff's fixed runner")
			}
			missing := strings.Contains(o.Missing, "systemd-run is missing from /usr/bin, /bin and /run/current-system/sw/bin")
			if missing == available {
				t.Fatalf("available=%v: %+v", available, o)
			}
		})
	}
}
