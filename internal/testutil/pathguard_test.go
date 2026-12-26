// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGitOnPathErrorNamesTheFolderOfAGitThatIsNotAProgram: a folder whose git is a shell script is named in one
// sentence; a program, a missing git, a directory called git and an empty element pass; and the first offender is the
// one named.
func TestGitOnPathErrorNamesTheFolderOfAGitThatIsNotAProgram(t *testing.T) {
	root := t.TempDir()
	mk := func(name string, data []byte) string {
		t.Helper()
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if data != nil {
			if err := os.WriteFile(filepath.Join(dir, "git"), data, 0o755); err != nil { //nolint:gosec // an executable fixture
				t.Fatal(err)
			}
		}
		return dir
	}
	program := mk("program", []byte("\x7fELF\x02\x01\x01 and the rest of a program"))
	script := mk("script", []byte("#!/bin/bash\nexec /usr/bin/git \"$@\"\n"))
	empty := mk("empty", []byte{})
	none := mk("none", nil)
	asDir := mk("asdir", nil)
	if err := os.Mkdir(filepath.Join(asDir, "git"), 0o755); err != nil {
		t.Fatal(err)
	}
	join := func(dirs ...string) string { return strings.Join(dirs, string(os.PathListSeparator)) }
	for _, c := range []struct {
		name, path, folder string
	}{
		{"a program passes", join(program), ""},
		{"no git in the folder passes", join(none, program), ""},
		{"a directory named git passes", join(asDir), ""},
		{"an empty element passes", join("", program), ""},
		{"an empty PATH passes", "", ""},
		{"a script is named", join(program, script), script},
		{"an empty file is named", join(empty), empty},
		{"the first offender is named", join(script, empty), script},
	} {
		got := GitOnPathError(c.path)
		switch {
		case c.folder == "" && got != "":
			t.Errorf("%s: %q, want no error", c.name, got)
		case c.folder != "" && !strings.Contains(got, "PATH holds "+c.folder+","):
			t.Errorf("%s: %q does not name %s", c.name, got, c.folder)
		case strings.Contains(got, "\n"):
			t.Errorf("%s: the answer is more than one line: %q", c.name, got)
		}
	}
}
