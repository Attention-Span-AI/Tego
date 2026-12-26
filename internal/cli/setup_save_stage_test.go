// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestSaveLoginIsStagedInTegoHome: the temporary copy a saved sign-in is written to before the rename is made in
// ~/.tego, which every run read-denies, and never beside agent.env, where a run that started during the save would have
// been granted it. A stage on another file system (EXDEV) falls back to the file's own folder and still saves. Nothing
// is left behind in either folder, and the file is 0600.
func TestSaveLoginIsStagedInTegoHome(t *testing.T) {
	for _, exdev := range []bool{false, true} {
		name := "same file system"
		if exdev {
			name = "another file system"
		}
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			var froms []string
			prev := guideRenameat
			t.Cleanup(func() { guideRenameat = prev })
			guideRenameat = func(oldDir *os.File, old string, newDir *os.File, to string) error {
				froms = append(froms, filepath.Base(oldDir.Name()))
				if exdev && filepath.Base(oldDir.Name()) == ".tego" {
					return unix.EXDEV
				}
				return prev(oldDir, old, newDir, to)
			}
			if err := saveLogin(home, "CODEX_API_KEY", "tok-1"); err != nil {
				t.Fatal(err)
			}
			if err := saveLogin(home, "CLAUDE_CODE_OAUTH_TOKEN", "tok-2"); err != nil {
				t.Fatal(err)
			}
			if err := forgetLogins(home, []string{"CODEX_API_KEY"}); err != nil {
				t.Fatal(err)
			}
			want := []string{".tego", ".tego", ".tego"}
			if exdev {
				want = []string{".tego", "tego", ".tego", "tego", ".tego", "tego"}
			}
			if strings.Join(froms, " ") != strings.Join(want, " ") {
				t.Errorf("the copy was renamed from %v, want %v", froms, want)
			}
			b, err := os.ReadFile(filepath.Join(home, agentEnvRel))
			if err != nil || string(b) != "CLAUDE_CODE_OAUTH_TOKEN='tok-2'\n" {
				t.Errorf("agent.env = %q, %v", b, err)
			}
			if st, err := os.Stat(filepath.Join(home, agentEnvRel)); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("agent.env mode %v, %v", st, err)
			}
			for _, dir := range []string{".tego", ".config/tego"} {
				es, err := os.ReadDir(filepath.Join(home, dir))
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range es {
					if strings.HasPrefix(e.Name(), ".tego-save-") {
						t.Errorf("%s holds the leftover copy %s", dir, e.Name())
					}
				}
			}
		})
	}
	if guideStage(".config/tego/created.json") != "" || guideStage(agentEnvRel) != ".tego" {
		t.Errorf("guideStage: %q for agent.env, %q for the list", guideStage(agentEnvRel), guideStage(".config/tego/created.json"))
	}
}
