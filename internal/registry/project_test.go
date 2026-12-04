// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestProjectLink: no link is no project; a written link reads back; a link to a folder that is gone, a link anyone
// else may write, and a link that is not an absolute folder are refused, each naming tego setup or the trust rule.
func TestProjectLink(t *testing.T) {
	user := t.TempDir()
	if err := os.Chmod(user, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(user, AgentsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	p := Places{User: user, UID: os.Getuid()}
	if dir, err := p.ProjectOf("lab"); err != nil || dir != "" {
		t.Fatalf("no link: %q, %v", dir, err)
	}
	project := t.TempDir()
	if err := WriteProject(user, "lab", project); err != nil {
		t.Fatal(err)
	}
	if dir, err := p.ProjectOf("lab"); err != nil || dir != project {
		t.Fatalf("written link: %q, %v; want %q", dir, err, project)
	}
	link := filepath.Join(user, AgentsDir, "lab"+ProjectExt)
	if fi, err := os.Stat(link); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("link mode: %v, %v", fi, err)
	}

	gone := filepath.Join(t.TempDir(), "gone")
	if err := WriteProject(user, "lab", gone); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProjectOf("lab"); err == nil || !strings.Contains(err.Error(), "is gone") {
		t.Errorf("a link to a missing folder: %v", err)
	}

	if err := os.WriteFile(link, []byte("relative/dir\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProjectOf("lab"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("a relative link: %v", err)
	}

	if err := WriteProject(user, "lab", project); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(link, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProjectOf("lab"); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Errorf("a link others may write: %v", err)
	}
}
