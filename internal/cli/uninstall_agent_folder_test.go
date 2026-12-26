// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestAnAgentsOwnFolderInAProjectIsNotYours: what a run of Claude Code or Pi wrote in its own folder under a
// project's .tego (sessions, settings, a sign-in made inside a run) is the run's, so uninstall takes the folder with
// the rest; a contract beside it is the person's and is named.
func TestAnAgentsOwnFolderInAProjectIsNotYours(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"pi/sessions/w/1.jsonl", "pi/settings.json", "pi/auth.json", "claude/state.json", "tmp/x", ".gitignore", "agents/mine.yaml"} {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := projectFilesOfTheirs(os.DirFS(dir)), []string{"agents/mine.yaml"}; !slices.Equal(got, want) {
		t.Errorf("files of the person's: %v, want %v", got, want)
	}
}
