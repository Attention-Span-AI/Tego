// SPDX-License-Identifier: AGPL-3.0-only

package wslmarks

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestFilesAreTheOnesTheCompileCheckPins: the same marks as pkg/spec/agent's compile check of WSL's launcher
// (TestWSLLauncherCannotBeGiven pins them too).
func TestFilesAreTheOnesTheCompileCheckPins(t *testing.T) {
	if !slices.Equal(Files, []string{"/run/WSL", "/proc/sys/fs/binfmt_misc/WSLInterop", "/proc/sys/fs/binfmt_misc/WSLInterop-late"}) {
		t.Errorf("Files = %v", Files)
	}
}

// TestCountMarks: the kernel release, the launcher's folder and a binfmt_misc entry are three marks; a release that
// cannot be read, or a file that cannot be looked at, counts as there.
func TestCountMarks(t *testing.T) {
	none := func(string) bool { return false }
	for _, c := range []struct {
		name    string
		release string
		read    bool
		exists  func(string) bool
		want    int
	}{
		{"an ordinary machine", "6.8.0-generic", true, none, 0},
		{"WSL's kernel alone", "5.15.153.1-microsoft-standard-WSL2", true, none, 1},
		{"an unreadable release", "", false, none, 1},
		{"the folder and one binfmt entry", "6.8.0", true, func(p string) bool { return p == Files[0] || p == Files[2] }, 2},
		{"everything", "x-WSL2", true, func(string) bool { return true }, 3},
	} {
		if got := Count(c.release, c.read, c.exists); got != c.want {
			t.Errorf("%s: %d marks, want %d", c.name, got, c.want)
		}
	}
}

// TestExists: a missing path is not there, a present one is, and one that cannot be looked at counts as there (the gate
// that asks fails closed).
func TestExists(t *testing.T) {
	if Exists(filepath.Join(t.TempDir(), "missing")) || !Exists(t.TempDir()) {
		t.Error("Exists is wrong about a missing path or a present one")
	}
	if os.Geteuid() != 0 {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(dir, 0o700) }()
		if !Exists(filepath.Join(dir, "x")) {
			t.Error("a path that cannot be looked at must count as there (the gate fails closed)")
		}
	}
}
