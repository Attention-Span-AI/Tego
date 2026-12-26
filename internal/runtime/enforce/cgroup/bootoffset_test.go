// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestBootOffsetParses: the offset is the namespace's boottime line as secs*1e9 + nsecs, with the sign of the seconds and
// the nanoseconds added (time_namespaces(7): the namespace's CLOCK_BOOTTIME is the initial namespace's plus this). Every
// expected value is a literal, worked out by hand: 3600 s is 3,600,000,000,000 ns; "-2 500000000" is -2 s + 0.5 s,
// which is -1.5 s. Any doubt is an error, which the plane's caller reads as "not mapped" (the block stays in force).
func TestBootOffsetParses(t *testing.T) {
	setup := func(t *testing.T, offsets string, sameNS bool) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"time", "time_for_children"} {
			if err := os.WriteFile(filepath.Join(dir, "ns", n), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if sameNS {
			_ = os.Remove(filepath.Join(dir, "ns", "time_for_children"))
			if err := os.Link(filepath.Join(dir, "ns", "time"), filepath.Join(dir, "ns", "time_for_children")); err != nil {
				t.Fatal(err)
			}
		}
		switch offsets {
		case "":
		case "unreadable": // a directory where the file should be: it exists and cannot be read
			if err := os.Mkdir(filepath.Join(dir, "timens_offsets"), 0o755); err != nil {
				t.Fatal(err)
			}
		default:
			if err := os.WriteFile(filepath.Join(dir, "timens_offsets"), []byte(offsets), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		old := procSelf
		procSelf = dir
		t.Cleanup(func() { procSelf = old })
	}
	for _, c := range []struct {
		name    string
		offsets string
		same    bool
		want    time.Duration
		ok      bool
	}{
		{"offsets missing though the namespace is there", "", true, 0, false},
		{"zero", "monotonic           0         0\nboottime            0         0\n", true, 0, true},
		{"positive", "monotonic 0 0\nboottime 3600 0\n", true, 3_600_000_000_000, true},
		{"negative", "monotonic 0 0\nboottime -3600 0\n", true, -3_600_000_000_000, true},
		{"nanoseconds", "boottime 1 500000000\n", true, 1_500_000_000, true},
		{"negative seconds, nanoseconds add", "boottime -2 500000000\n", true, -1_500_000_000, true},
		{"numbered", "1 5 0\n7 604800 0\n", true, 604_800_000_000_000, true},
		{"the monotonic line is not the boottime one", "monotonic 99 0\nboottime 7 0\n", true, 7_000_000_000, true},
		{"unreadable", "unreadable", true, 0, false},
		{"children elsewhere", "boottime 3600 0\n", false, 0, false},
		{"no boottime line", "monotonic 3600 0\n", true, 0, false},
		{"two boottime lines", "boottime 1 0\nboottime 2 0\n", true, 0, false},
		{"not a number", "boottime one 0\n", true, 0, false},
		{"a field short", "boottime 3600\n", true, 0, false},
		{"a field over", "boottime 3600 0 0\n", true, 0, false},
		{"nanoseconds out of range", "boottime 1 1000000000\n", true, 0, false},
		{"negative nanoseconds", "boottime 1 -1\n", true, 0, false},
		{"seconds out of range", "boottime 99999999999 0\n", true, 0, false},
		{"seconds past int64", "boottime 99999999999999999999 0\n", true, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			setup(t, c.offsets, c.same)
			got, err := BootOffset()
			if (err == nil) != c.ok || got != c.want {
				t.Fatalf("BootOffset = %d, %v; want %d, ok %v", got, err, c.want, c.ok)
			}
		})
	}
}

// TestBootOffsetOfThisProcess: the offset this test's own namespace reads is what BootOffsetZero says: zero where it
// passes, and an error where it fails (the two read one file).
func TestBootOffsetOfThisProcess(t *testing.T) {
	off, err := BootOffset()
	zero := BootOffsetZero()
	if (err == nil && off == 0) != (zero == nil) {
		t.Fatalf("BootOffset = %d, %v but BootOffsetZero = %v", off, err, zero)
	}
}

// TestBootOffsetMissingFile: a timens_offsets file that is not there means offset 0 only on a kernel without time
// namespaces (/proc/self resolves and has no ns/time). Where /proc is absent, or the procfs is another pid namespace's
// and /proc/self dangles, or the namespace is there and its offsets are not, the launcher may be in a time namespace and the
// answer is an error: not mapped, the block stays in force.
func TestBootOffsetMissingFile(t *testing.T) {
	old := procSelf
	t.Cleanup(func() { procSelf = old })
	t.Run("a kernel without time namespaces", func(t *testing.T) {
		procSelf = t.TempDir()
		if off, err := BootOffset(); err != nil || off != 0 {
			t.Fatalf("BootOffset = %d, %v; want 0, nil", off, err)
		}
	})
	t.Run("/proc is absent", func(t *testing.T) {
		procSelf = filepath.Join(t.TempDir(), "no-proc", "self")
		if off, err := BootOffset(); err == nil {
			t.Fatalf("BootOffset = %d, nil; want an error", off)
		}
	})
	t.Run("a foreign procfs: /proc/self dangles", func(t *testing.T) {
		dir := t.TempDir()
		procSelf = filepath.Join(dir, "self")
		if err := os.Symlink("12345", procSelf); err != nil {
			t.Fatal(err)
		}
		if off, err := BootOffset(); err == nil {
			t.Fatalf("BootOffset = %d, nil; want an error", off)
		}
	})
	t.Run("the namespace is there and its offsets are not", func(t *testing.T) {
		procSelf = t.TempDir()
		if err := os.MkdirAll(filepath.Join(procSelf, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(procSelf, "ns", "time"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if off, err := BootOffset(); err == nil {
			t.Fatalf("BootOffset = %d, nil; want an error", off)
		}
	})
}
