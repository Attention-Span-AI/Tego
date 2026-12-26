// SPDX-License-Identifier: AGPL-3.0-only

package selftest

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// root under sudo for user 1234, as the facts invokingUser reads them.
func asRootForUser(t *testing.T, uid int) (chowned *[]string) {
	t.Helper()
	oldE, oldI, oldC := selfEUID, invokingUID, chownTo
	t.Cleanup(func() { selfEUID, invokingUID, chownTo = oldE, oldI, oldC })
	t.Setenv("SUDO_GID", "4321")
	selfEUID = func() int { return 0 }
	invokingUID = func() (int, bool) { return uid, true }
	var got []string
	chownTo = func(path string, u, g int) error {
		if u != uid || g != 4321 {
			t.Errorf("%s given to %d:%d, want %d:4321", path, u, g, uid)
		}
		got = append(got, path)
		return nil
	}
	return &got
}

func isUnder(dir, path string) bool { return path == dir || strings.HasPrefix(path, dir+"/") }

// TestHandOverGivesTheInvokingUserWorkAndNothingElse: under sudo root runs the checks' baseline as the invoking user and a
// root launcher drops the agent to them, so work/ is theirs; everything root executes or writes (the config, the
// contract, the ledger) lies where they cannot write. Every path root later uses has no ancestor given to the user, the
// user's own folder is reached through a search-only <root>, a link planted in work/ is given as a link and its target
// is not touched, and the paths are given deepest first so the user owns no directory before everything in it.
func TestHandOverGivesTheInvokingUserWorkAndNothingElse(t *testing.T) {
	tr, err := newTree(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tr.config(), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tr.contract(), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tr.root, "tego"), filepath.Join(tr.work, "home", "planted")); err != nil {
		t.Fatal(err)
	}
	chowned := asRootForUser(t, 1234)
	if err := tr.handOver(); err != nil {
		t.Fatal(err)
	}
	if len(*chowned) == 0 || (*chowned)[len(*chowned)-1] != tr.work {
		t.Fatalf("work/ is not given last of %v", *chowned)
	}
	for i, p := range *chowned {
		if !isUnder(tr.work, p) {
			t.Errorf("%s is outside work/ and was given to the user", p)
		}
		for _, later := range (*chowned)[i+1:] {
			if later != p && isUnder(p, later) {
				t.Errorf("%s is given before %s, which lies below it", p, later)
			}
		}
	}
	// What root executes or writes: none of it, nor any directory above it below the temporary parent, is the user's.
	for _, used := range []string{tr.config(), tr.contract(), tr.ledger(), filepath.Join(tr.ledger(), "r-x", "events.jsonl")} {
		for dir := used; dir != filepath.Dir(tr.root); dir = filepath.Dir(dir) {
			if slices.Contains(*chowned, dir) {
				t.Errorf("root uses %s, whose ancestor %s was given to the user", used, dir)
			}
		}
	}
	if slices.Contains(*chowned, filepath.Join(tr.root, "tego")) || slices.ContainsFunc(*chowned, func(p string) bool { return isUnder(filepath.Join(tr.root, "tego"), p) }) {
		t.Errorf("the planted link's target was given to the user: %v", *chowned)
	}
	if !slices.Contains(*chowned, filepath.Join(tr.work, "home", "planted")) {
		t.Error("the planted link itself was not given as a link")
	}
	if fi, err := os.Stat(tr.root); err != nil || fi.Mode().Perm() != 0o711 {
		t.Errorf("<root> is %v (%v), want search-only 0711 so the user reaches work/", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(filepath.Join(tr.root, "tego")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("tego/ is %v (%v), want root's 0700", fi.Mode().Perm(), err)
	}
}

// TestNothingIsHandedOverWithoutAnInvokingUser: root run directly (no SUDO_UID, so no invoking user) and any user who is
// not root give nothing away and run every check as the process itself.
func TestNothingIsHandedOverWithoutAnInvokingUser(t *testing.T) {
	tr, err := newTree(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	oldE, oldI, oldC := selfEUID, invokingUID, chownTo
	t.Cleanup(func() { selfEUID, invokingUID, chownTo = oldE, oldI, oldC })
	chownTo = func(path string, _, _ int) error { t.Errorf("%s was given away", path); return nil }
	for name, c := range map[string]struct {
		euid int
		uid  int
		sudo bool
	}{"root direct": {0, 0, false}, "root with SUDO_UID 0": {0, 0, true}, "an ordinary user": {1000, 1000, false}, "SUDO_UID set for a non-root process": {1000, 1000, true}} {
		selfEUID = func() int { return c.euid }
		invokingUID = func() (int, bool) { return c.uid, c.sudo }
		if cred, ok := invokingUser(); ok || cred != nil {
			t.Errorf("%s: invokingUser = %v, %v", name, cred, ok)
		}
		if err := tr.handOver(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if fi, _ := os.Stat(tr.root); fi.Mode().Perm() != 0o700 {
		t.Errorf("<root> is %v, want 0700 left alone", fi.Mode().Perm())
	}
}

// TestBaselineRunsAsTheInvokingUser: under sudo the baseline check takes the credentials the launcher gives the agent
// (the user's uid, SUDO_GID), not root's, so root executes nothing in the tree.
func TestBaselineRunsAsTheInvokingUser(t *testing.T) {
	asRootForUser(t, 1234)
	cred, ok := invokingUser()
	if !ok || cred.Uid != 1234 || cred.Gid != 4321 || len(cred.Groups) != 0 {
		t.Fatalf("baseline credentials %+v, %v", cred, ok)
	}
}

// TestRootDoesNotAcceptATreeOfAnotherUser: a root `tego __check` of a tree the user made would run its bin/true as root, so
// ownDir takes this process's own uid alone, whoever the invoking user is.
func TestRootDoesNotAcceptATreeOfAnotherUser(t *testing.T) {
	tr, err := newTree(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	asRootForUser(t, os.Getuid()) // the invoking user owns the tree; this process is not really root
	if _, err := openLayout(tr.work); err != nil {
		t.Fatalf("a tree of this process's own uid was refused: %v", err)
	}
	if _, err := os.Stat("/proc/self"); err == nil && os.Getuid() != 0 {
		// A tree whose owner is not os.Getuid() is what root would meet: describe it by a directory of root's.
		if err := ownDir("/"); err == nil {
			t.Error("a directory owned by another uid was accepted")
		}
	}
}

// TestThePortFileIsTheUsersToRead: the connect check reads work/port as the dropped agent. The first hand-over ran when the
// tree was made and root wrote the port file afterwards, so it was root's 0600 in the user's folder: the agent's open was
// refused (permission denied) wherever the kernel does not read it for the agent, the BPF security module's boot, the
// connect was never tried, and a machine that let nothing through reported FAIL. newTree hands nothing over, root writes
// the port, and the hand-over after it gives the user the port file with the rest of work/.
func TestThePortFileIsTheUsersToRead(t *testing.T) {
	chowned := asRootForUser(t, 1234)
	tr, err := newTree(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(*chowned) != 0 {
		t.Fatalf("newTree gave %v away before root had written the port: the port file would be root's", *chowned)
	}
	if err := tr.writePort(40123); err != nil {
		t.Fatal(err)
	}
	if err := tr.handOver(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(*chowned, tr.portFile()) {
		t.Errorf("the port file %s was not given to the user: %v", tr.portFile(), *chowned)
	}
	if fi, err := os.Stat(tr.portFile()); err != nil || fi.Mode().Perm()&0o400 == 0 {
		t.Errorf("the port file is %v (%v), want readable by its owner", fi.Mode(), err)
	}
}

func dirStat(uid uint32, mode uint32) *syscall.Stat_t {
	return &syscall.Stat_t{Uid: uid, Mode: syscall.S_IFDIR | mode}
}

// TestRootMakesItsTreeOnlyInAFolderNoOtherCanWrite: with sudo -E (or a kept TMPDIR) the folder the tree is made in can be
// the invoking user's, and there the user can rename the tree away and put their own in its place. Root refuses any parent
// that is not root's down from /, unless it is a sticky world-writable folder like /tmp.
func TestRootMakesItsTreeOnlyInAFolderNoOtherCanWrite(t *testing.T) {
	modes := map[string]*syscall.Stat_t{
		"/": dirStat(0, 0o755), "/tmp": dirStat(0, 0o1777), "/var": dirStat(0, 0o755), "/var/tmp": dirStat(0, 0o1777),
		"/home": dirStat(0, 0o755), "/home/user": dirStat(1000, 0o755), "/home/user/tmp": dirStat(1000, 0o755),
		"/srv": dirStat(0, 0o775), "/srv/t": dirStat(0, 0o755), "/opt": dirStat(0, 0o755), "/opt/sticky": dirStat(0, 0o1777),
		"/opt/sticky/sub": dirStat(0, 0o755), "/tmp/tego-runtime-1": dirStat(0, 0o700), "/tmp/tego-runtime-1/t": dirStat(0, 0o755),
		"/mnt/fuse": dirStat(0, 0o755), "/mnt/fuse/t": dirStat(0, 0o755), "/tmp/f": dirStat(0, 0o755), "/tmp/f/t": dirStat(0, 0o755),
		"/tmp/user-made": dirStat(1000, 0o755), "/tmp/user-made/t": dirStat(0, 0o755), "/tmp/g": dirStat(0, 0o775), "/tmp/g/t": dirStat(0, 0o755), "/mnt": dirStat(0, 0o755), "/mnt/o": dirStat(0, 0o757),
	}
	lstat := func(p string) (*syscall.Stat_t, error) {
		if st, ok := modes[p]; ok {
			return st, nil
		}
		return nil, os.ErrNotExist
	}
	for _, tc := range []struct {
		dir  string
		ok   bool
		note string
	}{
		{"/tmp", true, "a sticky world-writable folder root owns"},
		{"/var/tmp", true, "the same one level down"},
		{"/home/user/tmp", false, "a folder the invoking user owns"},
		{"/home/user", false, "the user's home"},
		{"/srv/t", false, "root's folder under a group-writable parent: the parent's group can replace it"},
		{"/opt/sticky/sub", true, "root's folder below a sticky one: nobody can rename root's entry out of it"},
		{"/tmp/tego-runtime-1/t", true, "the guest test's own: root's folders nested under /tmp"},
		{"/tmp/user-made/t", false, "a folder the user made under /tmp, though root made the one below it"},
		{"/tmp/g/t", false, "a group-writable folder under /tmp that is not sticky"},
		{"/mnt/o", false, "world-writable without the sticky bit"},
		{"/mnt/fuse/t", false, "below a FUSE mount: its daemon says who owns the folders"},
		{"/tmp/f/t", false, "a FUSE mount under the sticky /tmp"},
		{"/nowhere", false, "a path that cannot be examined"},
	} {
		if why := parentWhy(tc.dir, lstat, func(p string) (int64, error) {
			if p == "/mnt/fuse" || p == "/tmp/f" {
				return fuseSuperMagic, nil
			}
			return 0x01021994, nil // tmpfs
		}); (why == "") != tc.ok {
			t.Errorf("%s (%s): parentWhy = %q, want ok=%v", tc.dir, tc.note, why, tc.ok)
		}
	}
}

// TestACreatedEntrySwappedBeforeTheCheckIsRefused: the folder MkdirTemp made is verified through a descriptor, and a path that
// names another folder by then (the same name, another device or inode) fails the check; so does a mode that is not 0700.
func TestACreatedEntrySwappedBeforeTheCheckIsRefused(t *testing.T) {
	parent := t.TempDir()
	good := filepath.Join(parent, "good")
	if err := os.Mkdir(good, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkCreated(good); err != nil {
		t.Fatalf("a folder as made was refused: %v", err)
	}
	if err := os.Chmod(good, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkCreated(good); err == nil {
		t.Error("a folder of mode 0755 was accepted")
	}
	// A link in place of the entry is not followed.
	other := filepath.Join(parent, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if err := checkCreated(link); err == nil {
		t.Error("a link was followed and its target accepted")
	}
	// The swap: the entry is renamed away and another folder put in its place after the check holds the descriptor.
	old := afterOpen
	t.Cleanup(func() { afterOpen = old })
	afterOpen = func(path string) {
		if err := os.Rename(path, path+".moved"); err != nil {
			t.Error(err)
			return
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Error(err)
		}
	}
	if _, err := newTree(parent); err == nil {
		t.Error("a tree whose folder was swapped after it was opened was accepted")
	}
}

// TestRootParentAcceptsTheSystemTmp is the real filesystem's /tmp, the normal place: a sticky world-writable folder root
// owns is accepted, and a folder below it that the invoking user owns is not.
func TestRootParentAcceptsTheSystemTmp(t *testing.T) {
	var st syscall.Stat_t
	if err := syscall.Lstat("/tmp", &st); err != nil || st.Uid != 0 || st.Mode&syscall.S_ISVTX == 0 {
		t.Skip("/tmp is not a sticky folder root owns on this machine")
	}
	if got, err := rootParent("/tmp"); err != nil || got != "/tmp" {
		t.Errorf("rootParent(/tmp) = %q, %v: the system /tmp was refused", got, err)
	}
	mine := t.TempDir() // below /tmp (or TMPDIR), made by this user
	if os.Geteuid() != 0 {
		if _, err := rootParent(mine); err == nil {
			t.Errorf("rootParent(%s), a folder this user owns, was accepted", mine)
		}
	}
}

// TestRootJudgesTheConnectByTheListenersOwnPort: once work/ is the user's, root does not read work/port to know the target
// of the connect check: a user's process could rewrite it (a true refusal then reads as unrecorded) or put a pipe in its
// place (the read blocks, and tego test hangs). The layout the judge holds carries the listener's port.
func TestRootJudgesTheConnectByTheListenersOwnPort(t *testing.T) {
	tr, err := newTree(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tr.portFile(), []byte("1\n"), 0o600); err != nil { // a rewritten file: not the listener's port
		t.Fatal(err)
	}
	l := tr.layout
	l.listenerPort = 40123
	c, _ := checkByName(CheckConnect)
	if got := c.target(l); got != "127.0.0.1:40123" {
		t.Errorf("the target is %q, want the listener's own 127.0.0.1:40123", got)
	}
	// A pipe in the file's place: the judge's layout never opens it.
	if err := os.Remove(tr.portFile()); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(tr.portFile(), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- c.target(l) }()
	select {
	case got := <-done:
		if got != "127.0.0.1:40123" {
			t.Errorf("the target is %q with a pipe in the port file's place", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the judge's target blocked on a pipe in the port file's place: root reads work/port")
	}
}
