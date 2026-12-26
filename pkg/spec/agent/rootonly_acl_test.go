// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestPosixACLAsksTheFolderItWasGiven: posixACL answers for the folder the walk lstat-ed and no other. A folder with no
// ACL answers nil; another folder's stat, a link to the folder, a file and a missing path are each refused with a clause,
// never read as "no ACL".
func TestPosixACLAsksTheFolderItWasGiven(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	var st, otherSt unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(other, &otherSt); err != nil {
		t.Fatal(err)
	}
	if err := posixACL(dir, &st); err != nil {
		t.Errorf("a folder with no ACL: %v", err)
	}
	if err := posixACL(dir, &otherSt); err == nil || !strings.Contains(err.Error(), "is not the folder that was examined") {
		t.Errorf("another folder's identity: %v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"a link to the folder": link, "a file": file, "a missing path": filepath.Join(dir, "none")} {
		if err := posixACL(p, &st); err == nil || !strings.Contains(err.Error(), "is not the folder that was examined") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
