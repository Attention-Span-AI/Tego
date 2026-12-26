// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestProbeFailureRefusesEveryDenyDecider: the rest of the looks that decide whether a deny row, a name entry's scope,
// an absent row or a note exists, failing as a machine fails, refuse the compile, naming the path, where each took the
// failure for "nothing there": a deny_read glob's base for its name entry, a .env scan root for its name entry, a
// declared name holding a glob character, the place an absent row is held at, a deny_write folder before its alias
// search, the owner of a folder the deny_write search or the .env scan could not list, and an exec.deny command's
// identity.
func TestProbeFailureRefusesEveryDenyDecider(t *testing.T) {
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	shut := func(t *testing.T, d string) string {
		t.Helper()
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o300); err != nil { // searchable, not listable
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(d, 0o755) })
		return d
	}
	for _, c := range []struct {
		name     string
		contract string
		opts     []CompileOption
		// plant makes the tree and names the probe to fail, and the path the refusal must name.
		plant func(t *testing.T, f *fixture) (match func(probeCall) bool, named string)
	}{
		{"a deny_read glob's base, for its name entry", head + "fs:\n  deny_read: [\"keys/.env*\"]\n", []CompileOption{WithNamePrediction(func(NameCut) {})},
			func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
				k := filepath.Join(f.project, "keys")
				if err := os.Mkdir(k, 0o755); err != nil {
					t.Fatal(err)
				}
				f.file(filepath.Join(k, ".env.a"), "k", 0o600)
				return only(1, callOn("stat", k, false)), k // the first is the expansion's
			}},
		{"a .env scan root, for its name entry", head, nil, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			return only(0, callOn("stat", f.project, false)), f.project
		}},
		{"a declared name holding a glob character", head + "fs:\n  deny_read: [\"lit[1].txt\"]\n", nil,
			func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
				p := filepath.Join(f.project, "lit[1].txt")
				f.file(p, "s", 0o600)
				return only(0, callOn("lstat", p, false)), p
			}},
		{"the place an absent row is held at", head, nil, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			gnupg := filepath.Join(f.home, ".gnupg")
			return only(5, callOn("lstat", gnupg, false)), gnupg // the patterns' looks and absentBuiltIn's come first
		}},
		{"a deny_write folder before its alias search", head + "fs:\n  write: [\"work/\"]\n", nil,
			func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
				r := filepath.Join(f.project, "work", "r")
				gitRepo(t, f, r)
				hooks := filepath.Join(r, ".git", "hooks")
				return only(3, callOn("lstat", hooks, false)), hooks // the search's probes of the target come first
			}},
		{"the owner of a folder the deny_write search could not list", head + "fs:\n  write: [\"work/\"]\n", nil,
			func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
				d := shut(t, filepath.Join(f.project, "work", "shut"))
				return only(0, callOn("lstat", d, false)), d
			}},
		{"the owner of a folder the .env scan could not list", head, nil, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			d := shut(t, filepath.Join(f.project, "shut"))
			return only(0, callOn("lstat", d, false)), d
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if os.Geteuid() == 0 && c.name[:9] == "the owner" {
				t.Skip("root lists a folder whatever its mode")
			}
			f := newFixture(t)
			match, named := c.plant(t, f)
			fault := &faultOn{match: match, n: 1, times: 1 << 20, errno: unix.ENOMEM}
			failProbes(t, fault.fail)
			rt, ds, err := Compile(f.load(c.contract), f.machine, f.opts(c.opts...)...)
			if fault.failed == 0 {
				t.Fatalf("the probe of %s was never made", named)
			}
			if err == nil || rt != nil || probeRefusal(ds, named, unix.ENOMEM.Error(), "compile again") == nil {
				t.Fatalf("the probe of %s failed with ENOMEM %d times, and the compile gave a table (%v, error %v)\n%s", named, fault.failed, rt != nil, err, render(ds))
			}
		})
	}
	t.Run("an exec.deny command's identity", func(t *testing.T) {
		h := newNixHost(t)
		pyOther := h.file("ffff0000ffff0000ffff0000ffff0000-python3-3.13/bin/python3.13", string(elf64("", 2)))
		h.link("python", pyOther)
		awsTarget := h.file("kr3c4aa0vjwzav5dx79b0g0rfv85kyxy-awscli2-2.36.31/bin/.aws-wrapped", "#!"+h.py+"\nimport awscli\n")
		h.link("aws", h.makeWrapper("kr3c4aa0vjwzav5dx79b0g0rfv85kyxy-awscli2-2.36.31", "aws", "exec -a \"$0\" \""+awsTarget+"\"  \"$@\"\n"))
		fault := &faultOn{match: only(0, callOn("stat", h.py, false)), n: 1, times: 1 << 20, errno: unix.ENOMEM}
		failProbes(t, fault.fail)
		rt, ds := h.compileAny("version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, python, aws]\n  deny: [python3]\n")
		if fault.failed == 0 {
			t.Fatalf("the stat of %s was never made", h.py)
		}
		if rt != nil || probeRefusal(ds, h.py, unix.ENOMEM.Error(), "compile again") == nil {
			t.Fatalf("the stat of %s failed with ENOMEM %d times, and the compile gave a table (%v)\n%s", h.py, fault.failed, rt != nil, render(ds))
		}
	})
}
