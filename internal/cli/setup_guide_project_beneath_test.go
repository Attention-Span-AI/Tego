// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRememberProjectReplacesALinkAtItsName: the last project is recorded by replacing the file, never by writing
// through a link that is at its name: the file the link led to keeps its bytes.
func TestRememberProjectReplacesALinkAtItsName(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("victim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, filepath.Dir(lastProjectRel)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(home, lastProjectRel)); err != nil {
		t.Fatal(err)
	}
	rememberProject(home, "/some/project")
	if got := readFileText(t, victim); got != "victim\n" {
		t.Errorf("the file the link led to holds %q", got)
	}
	fi, err := os.Lstat(filepath.Join(home, lastProjectRel))
	if err != nil || !fi.Mode().IsRegular() || readFileText(t, filepath.Join(home, lastProjectRel)) != "/some/project\n" {
		t.Errorf("last-project: %v, %v; want a regular file naming the project", fi, err)
	}
}

// TestSampleProjectIsMadeBeneathItsFolder: the test project's folders and files are made beneath the folder opened for
// it, with no link followed: a link put at one of its folders is refused by name, and nothing is made where it leads.
func TestSampleProjectIsMadeBeneathItsFolder(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, elsewhere := filepath.Join(home, guideSample), filepath.Join(t.TempDir(), "elsewhere")
	for _, d := range []string{dir, elsewhere} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, "src")); err != nil {
		t.Fatal(err)
	}
	_, err = makeSampleRecorded(dir)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("makeSampleRecorded = %v; want a refusal that names the link", err)
	}
	var found []string
	_ = filepath.WalkDir(elsewhere, func(p string, _ os.DirEntry, _ error) error { found = append(found, p); return nil })
	if len(found) != 1 {
		t.Errorf("made in the folder the link leads to: %v", found)
	}
}
