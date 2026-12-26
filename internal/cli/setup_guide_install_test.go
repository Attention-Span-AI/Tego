// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"
)

// TestGuideInstallLinesMakeTheirFolderWithoutGroupWrite: an install line that makes ~/.local/bin makes it 0755, not what
// the login umask gives (group-writable under 002), since the folder is new where Tego is installed elsewhere and no
// trust check of Tego's own path reads it. mkdir -m sets the mode of the folder it makes and leaves an existing one alone.
func TestGuideInstallLinesMakeTheirFolderWithoutGroupWrite(t *testing.T) {
	n := 0
	for _, a := range guideAgents {
		if !strings.Contains(a.install, "mkdir") {
			continue
		}
		n++
		if !strings.Contains(a.install, "mkdir -p -m 0755 ~/.local/bin") {
			t.Errorf("%s: the install line makes its folder with the login umask: %s", a.label, a.install)
		}
	}
	if n == 0 {
		t.Fatal("no install line makes a folder: the test holds nothing")
	}
}
