// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/attention-span-ai/tego/internal/buildinfo"
	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/internal/handoff"
)

// TestSealedDashboardNamesTheTegoThatHandedOff: the dashboard's service has the user manager's PATH, or that of the
// installer's guide which started it, and either may lack the folder tego is installed in (~/.local/bin). The
// handed-off tego-control then names the tego beside the file its sealed copy was made from. Without a build the check
// step said "not checked since this machine started" for ever.
func TestSealedDashboardNamesTheTegoThatHandedOff(t *testing.T) {
	install := t.TempDir()
	tego := filepath.Join(install, "tego")
	if err := os.WriteFile(tego, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{sealedImage(t)}
	// The environment a handoff gives (TestHandoffTellsTegoControlWhereItsCopyCameFrom runs the real one).
	cmd.Env = handoff.Environ(append(os.Environ(), "PATH=/nonexistent", sealedRole+"=1"), filepath.Join(install, handoff.Name))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the sealed tego-control: %v: %s", err, out)
	}
	info := buildinfo.Resolve(debug.ReadBuildInfo)
	want := fmt.Sprintf("self=%q\nexe=%q\nbuild=%q\n", "/memfd:"+handoff.Name, tego,
		guide.BuildIDOf(tego, info.Version, info.Commit))
	if string(out) != want {
		t.Errorf("the sealed tego-control's guide inputs are\n%swant\n%s", out, want)
	}
}

// TestTegoBinaryIsTheOneAPersonTypes: the guide's build is that of the tego a person types: the first executable tego
// in an absolute folder of PATH; else the tego beside the file of this tego-control; never a folder PATH names
// relatively, a file that is not executable, or a folder made of the sealed copy's own name.
func TestTegoBinaryIsTheOneAPersonTypes(t *testing.T) {
	dir := t.TempDir()
	mk := func(sub string, mode os.FileMode) string {
		d := filepath.Join(dir, sub)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(d, "tego")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	first, second, beside := mk("a", 0o755), mk("b", 0o755), mk("c", 0o755)
	mk("noexec", 0o644)
	sealed := func() (string, error) { return "/memfd:tego-control (deleted)", nil }
	fromFile := func() (string, error) { return filepath.Join(dir, "c", "tego-control"), nil }
	failing := func() (string, error) { return "", errors.New("no /proc") }
	for _, c := range []struct {
		name, path string
		self       func() (string, error)
		want       string
	}{
		{"the first on PATH", filepath.Join(dir, "noexec") + ":" + filepath.Dir(first) + ":" + filepath.Dir(second), sealed, first},
		{"a relative PATH folder is skipped", "a:" + filepath.Dir(second), sealed, second},
		{"beside tego-control", "/nonexistent", fromFile, beside},
		{"a sealed copy names no folder", "/nonexistent", sealed, ""},
		{"none", "", failing, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Chdir(dir)
			if got := tegoBinary(c.path, c.self); got != c.want {
				t.Errorf("tegoBinary = %q, want %q", got, c.want)
			}
		})
	}
	// The build named is the file's: BuildIDOf over it, never tego-control's own image.
	if a, b := guide.BuildIDOf(first, "v1", "c1"), guide.BuildIDOf(second, "v1", "c1"); a == "" || a == b {
		t.Errorf("two tego files give builds %q and %q", a, b)
	}
}
