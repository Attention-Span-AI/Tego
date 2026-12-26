// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// failListing makes every listing of dir return its first entry and then EIO, as getdents does on a failing
// disk or a network or FUSE file system, for the rest of the test.
func failListing(t *testing.T, dir string) {
	t.Helper()
	orig := readDirN
	readDirN = func(f *os.File, n int) ([]os.DirEntry, error) {
		es, err := orig(f, n)
		if f.Name() != dir {
			return es, err
		}
		slices.SortFunc(es, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		return es[:min(1, len(es))], syscall.EIO
	}
	t.Cleanup(func() { readDirN = orig })
}

func mkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestListDirKeepsAMidListingError: a listing that fails partway returns the entries read before the error
// and the error, not the entries alone. Dropped, the part read as the whole directory, with nothing left
// unread, so the .env scan said nothing of the names it never saw.
func TestListDirKeepsAMidListingError(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	failListing(t, dir)
	es, more, err := listDir(dir, 10)
	var partial *partialListError
	if len(es) != 1 || more || !errors.As(err, &partial) || !errors.Is(err, syscall.EIO) {
		t.Fatalf("listDir = %d entries, more %v, err %v; want 1 entry and a partial-listing EIO", len(es), more, err)
	}
}

// TestListDirReadsPastAShortListing: a read of a folder's entries may return fewer than it was asked for before the
// end, as a read of a file may (a FUSE or network file system's getdents): listDir reads on to the end, so the .env scan
// and the deny_write search see every name, and the bound still cuts at max with more set.
func TestListDirReadsPastAShortListing(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	orig := readDirN
	t.Cleanup(func() { readDirN = orig })
	readDirN = func(f *os.File, n int) ([]os.DirEntry, error) { return orig(f, min(n, 1)) } // one entry a read
	es, more, err := listDir(dir, 10)
	if len(es) != 4 || more || err != nil {
		t.Fatalf("listDir of 4 names, read one at a time = %d entries, more %v, err %v; want 4, no more, no error", len(es), more, err)
	}
	if es, more, err := listDir(dir, 2); len(es) != 2 || !more || err != nil {
		t.Fatalf("listDir to 2 of 4 names, read one at a time = %d entries, more %v, err %v; want 2 and more", len(es), more, err)
	}
}

// TestASearchForStoredFilesPassesTheKernelsFolders: the .env scan and the deny_write search list nothing in /proc. Its
// folders come and go with the machine's processes: a search from / or from a container's root spent its budget there, and
// a process of another account's that ended between its two looks refused the compile ("the tree changed").
func TestASearchForStoredFilesPassesTheKernelsFolders(t *testing.T) {
	if es, more, err := listDir("/proc", 10); len(es) != 10 || !more || err != nil {
		t.Fatalf("listDir of /proc = %d entries, more %v, err %v; want 10 and more: nothing for the search to pass", len(es), more, err)
	}
	found := envFiles(nil, []string{"/proc", "/sys"}, scanGuard{}, nil)
	if len(found.files) != 0 || found.cut || len(found.unread) != 0 || len(found.failed) != 0 {
		t.Errorf("the .env scan of /proc and /sys: %d files, cut %v, unread %d, failed %v; want none of them", len(found.files), found.cut, len(found.unread), found.failed)
	}
	s := &denySearch{proc: true}
	if es, more := s.listUpTo("/proc", 10); len(es) != 0 || more || s.whole.entries != 0 {
		t.Errorf("the deny_write search of /proc: %d entries, more %v, %d charged; want none", len(es), more, s.whole.entries)
	}
	dir := t.TempDir()
	mkdir(t, filepath.Join(dir, "a"))
	if es, more, err := listStored(dir, 10); len(es) != 1 || more || err != nil {
		t.Errorf("listStored of a stored folder = %d entries, more %v, err %v; want the one in it", len(es), more, err)
	}
}

// TestEnvScanSaysWhatItCouldNotRead: the built-in .env scan warns about a directory it listed only in part,
// and about one of the operator's it could not open, as it warns about a scan cut short; each left a .env
// file in it out of deny_read in silence.
func TestEnvScanSaysWhatItCouldNotRead(t *testing.T) {
	scanWarns := func(ds []Diagnostic, dir, what string) bool {
		return slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.Code == CodeUnenforced && strings.Contains(d.Message, "could not read "+dir+" ("+what)
		})
	}
	t.Run("partial", func(t *testing.T) {
		f := newFixture(t)
		sub := filepath.Join(f.project, "sub")
		mkdir(t, sub)
		f.file(filepath.Join(sub, ".a"), "", 0o644) // sorts first, so the listing stops before .env
		f.file(filepath.Join(sub, ".env"), "SECRET=1\n", 0o600)
		failListing(t, sub)
		found := envFiles(nil, []string{f.project}, scanGuard{}, nil)
		envs, unread := found.files, found.unread
		if slices.Contains(envs, filepath.Join(sub, ".env")) || len(unread) != 1 {
			t.Fatalf("envFiles = %v, unread %v; want sub/.env unseen and sub named unread", envs, unread)
		}
		_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"))
		if !scanWarns(ds, sub, "listed only in part: input/output error") {
			t.Errorf("compile must say the .env scan listed %s only in part:\n%s", sub, render(ds))
		}
	})
	// A folder of the operator's own whose mode takes its read away refuses the compile (TestOwnPlaceListedOrReadRefuses).
	// Another account's is noted only where this user may still search it, so a .env file in it opens by its name; and
	// one a security module refuses to list, whose mode gives its owner the read, keeps the note.
	unopenable := func(t *testing.T, mode os.FileMode) (*fixture, string) {
		t.Helper()
		if os.Geteuid() == 0 {
			t.Skip("root opens a directory whatever its mode")
		}
		f := newFixture(t)
		sub := filepath.Join(f.project, "locked")
		mkdir(t, sub)
		f.file(filepath.Join(sub, ".env"), "SECRET=1\n", 0o600)
		chmodFor(t, sub, mode, 0o755)
		return f, sub
	}
	othersFolder := asAnotherAccount
	t.Run("unopenable, another account's, may be searched", func(t *testing.T) {
		f, sub := unopenable(t, 0o100)
		othersFolder(t)
		_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"))
		if !scanWarns(ds, sub, "could not open: permission denied; another account's folder that this user may search, so a .env file in it is still reachable by its name") {
			t.Errorf("compile must say the .env scan could not open %s, and that a name in it is reachable:\n%s", sub, render(ds))
		}
	})
	t.Run("unopenable, another account's, may not be searched", func(t *testing.T) {
		f, sub := unopenable(t, 0)
		othersFolder(t)
		_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"))
		if slices.ContainsFunc(ds, func(d Diagnostic) bool { return strings.Contains(d.Message, "could not read "+sub) }) {
			t.Errorf("nothing in another account's folder that this user may not search opens by its name, so it is no note:\n%s", render(ds))
		}
	})
	t.Run("unopenable, a security module's refusal", func(t *testing.T) {
		f, sub := unopenable(t, 0o755)
		// A folder older than the compile: one whose ctime is newer may have changed its mode meanwhile, which refuses the
		// compile (TestPermissionRefusalNothingPins).
		since := accessSince
		t.Cleanup(func() { accessSince = since })
		accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} }
		failListings(t, func(path string) error {
			if path == sub {
				return syscall.EACCES
			}
			return nil
		})
		_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"))
		if !scanWarns(ds, sub, "could not open: permission denied") {
			t.Errorf("compile must say the .env scan could not open %s:\n%s", sub, render(ds))
		}
	})
	t.Run("clean", func(t *testing.T) {
		f := newFixture(t)
		if unread := envFiles(nil, []string{f.project}, scanGuard{}, nil).unread; len(unread) != 0 {
			t.Errorf("a scan that read everything names %v unread", unread)
		}
	})
}
