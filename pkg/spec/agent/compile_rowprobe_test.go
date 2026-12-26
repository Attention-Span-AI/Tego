// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// only picks the (k+1)th call match picks and no other, for a probe that follows k others of the same call and path
// and must fail alone.
func only(k int, match func(c probeCall) bool) func(c probeCall) bool {
	seen := 0
	return func(c probeCall) bool {
		if !match(c) {
			return false
		}
		seen++
		return seen == k+1
	}
}

// failListings makes the open of a folder listDir lists answer fail's error, for the rest of the test.
func failListings(t *testing.T, fail func(path string) error) {
	t.Helper()
	open := sysOpenDir
	t.Cleanup(func() { sysOpenDir = open })
	sysOpenDir = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if err := fail(name); err != nil {
			return nil, &os.PathError{Op: "open", Path: name, Err: err}
		}
		return open(name, flag, perm)
	}
}

// globRefusal is the error of a deny_read glob whose expansion could not list a folder it reached; nil when there is
// none.
func globRefusal(ds []Diagnostic, raw string) *Diagnostic {
	for i := range ds {
		if d := &ds[i]; d.IsError() && strings.Contains(d.Message, raw) && strings.Contains(d.Message, "the glob's expansion could not list ") {
			return d
		}
	}
	return nil
}

// TestProbeFailureDecidesNoRow: the probes that decide whether a deny_read row exists at all, failing as a machine
// fails, refuse the compile, naming the path, where each took the failure for "nothing there" and left the row out:
// a built-in entry's stat (~/.ssh) and its lstat where it is not there, the stat of one of Tego's own folders, and a
// deny_read glob's look at its folder and at a pattern's literal path.
func TestProbeFailureDecidesNoRow(t *testing.T) {
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	const keysGlob = head + "fs:\n  deny_read: [\"keys/*.pem\"]\n"
	keys := func(t *testing.T, f *fixture) string {
		t.Helper()
		k := filepath.Join(f.project, "keys")
		if err := os.Mkdir(k, 0o755); err != nil {
			t.Fatal(err)
		}
		f.file(filepath.Join(k, "a.pem"), "k", 0o600)
		return k
	}
	for _, c := range []struct {
		name     string
		contract string
		plant    func(t *testing.T, f *fixture) (match func(probeCall) bool, named string)
	}{
		{"a built-in entry's stat", head, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			ssh := filepath.Join(f.home, ".ssh")
			return callOn("stat", ssh, false), ssh
		}},
		{"a built-in entry's lstat where it is not there", head, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			gnupg := filepath.Join(f.home, ".gnupg")
			// The fourth: before it the patterns' resolve and look for a link leading nowhere, and absentBuiltIn's own.
			return only(3, callOn("lstat", gnupg, false)), gnupg
		}},
		{"one of Tego's own folders' stat", head, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			own := filepath.Join(f.home, ".tego")
			if err := os.MkdirAll(f.ledger, 0o700); err != nil {
				t.Fatal(err)
			}
			return callOn("stat", own, false), own
		}},
		{"a deny_read glob's folder's stat", keysGlob, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			k := keys(t, f)
			return callOn("stat", k, false), k
		}},
		{"a deny_read glob's folder's lstat", keysGlob, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			k := keys(t, f)
			return only(0, callOn("lstat", k, false)), k
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			match, named := c.plant(t, f)
			fault := &faultOn{match: match, n: 1, times: 1 << 20, errno: unix.ENOMEM}
			failProbes(t, fault.fail)
			rt, ds, err := Compile(f.load(c.contract), f.machine, f.opts()...)
			if fault.failed == 0 {
				t.Fatalf("the probe of %s was never made", named)
			}
			if err == nil || rt != nil || probeRefusal(ds, named, unix.ENOMEM.Error(), "compile again") == nil {
				t.Fatalf("the probe of %s failed with ENOMEM %d times, and the compile gave a table (%v, error %v)\n%s", named, fault.failed, rt != nil, err, render(ds))
			}
		})
	}
	t.Run("a pattern's literal path", func(t *testing.T) {
		f := newFixture(t)
		p := filepath.Join(f.project, "plain")
		f.file(p, "", 0o644)
		fault := &faultOn{match: callOn("lstat", p, false), n: 1, times: 1 << 20, errno: unix.ENOMEM}
		failProbes(t, fault.fail)
		var failed error
		g := newGlobBudget(scanGuard{})
		g.probeFailed = func(err error) {
			if failed == nil {
				failed = err
			}
		}
		if ms, _, _ := g.expand(p); fault.failed == 0 || failed == nil || len(ms) != 0 {
			t.Fatalf("the literal's lstat failed with ENOMEM %d times, and the expansion matched %q and refused with %v", fault.failed, ms, failed)
		}
	})
}

// TestGlobFolderUnlistedRefuses (T-A4): a deny_read glob over a folder its expansion cannot list whole, a folder at
// mode 000 or one whose open the machine failed, does not compile: the files it would match stay readable under an
// entry that names them, so the error says the glob could not list it, as for one a count cut short.
func TestGlobFolderUnlistedRefuses(t *testing.T) {
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  deny_read: [\"keys/*.pem\"]\n"
	plant := func(t *testing.T) (*fixture, string) {
		t.Helper()
		f := newFixture(t)
		k := filepath.Join(f.project, "keys")
		if err := os.Mkdir(k, 0o755); err != nil {
			t.Fatal(err)
		}
		f.file(filepath.Join(k, "a.pem"), "k", 0o600)
		return f, k
	}
	check := func(t *testing.T, f *fixture, k string, refused func([]Diagnostic) bool) {
		t.Helper()
		rt, ds, err := Compile(f.load(contract), f.machine, f.opts()...)
		if err == nil || rt != nil || !refused(ds) {
			matched := rt != nil && slices.ContainsFunc(rt.FS, func(r FSRule) bool { return r.Kind == FSDenyRead && strings.HasPrefix(r.Path, k) })
			t.Fatalf("a deny_read glob whose folder could not be listed compiled (table %v, a row for it %v, error %v)\n%s", rt != nil, matched, err, render(ds))
		}
	}
	// byGlob is the pattern's error, which names the folder and why, and the fix: fix for a folder this user may not
	// list, "compile again" for a listing the machine failed.
	byGlob := func(k, why, fix string) func(ds []Diagnostic) bool {
		return func(ds []Diagnostic) bool {
			d := globRefusal(ds, "keys/*.pem")
			return d != nil && strings.Contains(d.Message, "could not list "+k+" ("+why+")") && strings.Contains(d.Fix, fix)
		}
	}
	t.Run("mode 000", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root lists a folder whatever its mode")
		}
		f, k := plant(t)
		lock(t, k)
		// A folder of this user's own: the refusal names it, and how its owner gives the listing back.
		check(t, f, k, func(ds []Diagnostic) bool { return lockedRefusal(ds, k) != nil })
		asAnotherAccount(t)
		check(t, f, k, byGlob(k, "permission denied", "name the directory"))
	})
	t.Run("an open the machine failed", func(t *testing.T) {
		f, k := plant(t)
		failListings(t, func(path string) error {
			if path == k {
				return unix.ENOMEM
			}
			return nil
		})
		check(t, f, k, byGlob(k, unix.ENOMEM.Error(), "compile again"))
	})
}
