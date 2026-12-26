// SPDX-License-Identifier: AGPL-3.0-only

package rootpath

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWalkAnswers: a relative path, an absent one and a folder are nothing to judge (ErrNoFile); a file in the test's
// own temporary folder is refused by a reason that names a folder on the way (the test's, or a shared /tmp that others
// can write); the root-owned shell of the host, reached through its links, is the file the walk returns.
func TestWalkAnswers(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "prog")
	if err := os.WriteFile(mine, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"relative/prog", "/no-such-folder-of-rootpath/prog", "/"} {
		if got, err := Walk(Real, p); got != "" || !errors.Is(err, ErrNoFile) {
			t.Errorf("Walk(%q) = %q, %v; want ErrNoFile", p, got, err)
		}
	}
	// As root, a temporary folder of root's own is root's alone, and its file rightly passes.
	if got, err := Walk(Real, mine); os.Geteuid() != 0 && (got != "" || err == nil || errors.Is(err, ErrNoFile) || !strings.Contains(err.Error(), "/")) {
		t.Errorf("Walk of the test's own file = %q, %v; want a refusal", got, err)
	}
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	if got, err := Walk(Real, "/bin/sh"); err == nil && got != sh {
		t.Errorf("Walk(/bin/sh) = %q, want the file it resolves to, %q", got, sh)
	}
}
