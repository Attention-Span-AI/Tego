// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
)

func asNixOS(t *testing.T, id string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(p, []byte("ID="+id+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nixos.UseOSRelease(p))
}

// The guide says where it looked for a program it did not find, and on NixOS the two ways to get one.
func TestNotFoundNotesNameTheFoldersAndTheNixOSWays(t *testing.T) {
	t.Setenv("PATH", "/a/bin:/b/bin:/a/bin::/c/bin")
	asNixOS(t, "ubuntu")
	notes := strings.Join(notFoundNotes([]string{"claude", "codex"}), "\n")
	if !strings.Contains(notes, "claude and codex not found in /a/bin, /b/bin, /c/bin.") {
		t.Errorf("the folders are not named once each, in order:\n%s", notes)
	}
	if strings.Contains(notes, "nix-ld") {
		t.Errorf("the NixOS line is shown on another system:\n%s", notes)
	}
	asNixOS(t, "nixos")
	notes = strings.Join(notFoundNotes([]string{"claude"}), "\n")
	for _, want := range []string{"claude not found in", "claude-code, codex or pi-coding-agent", "programs.nix-ld.enable = true;", "stub loader"} {
		if !strings.Contains(notes, want) {
			t.Errorf("NixOS note lacks %q:\n%s", want, notes)
		}
	}
	if got := notFoundNotes(nil); got != nil {
		t.Errorf("nothing missing, notes %v", got)
	}
	t.Setenv("PATH", "")
	if got := notFoundNotes([]string{"claude"})[0]; !strings.Contains(got, "no folder") {
		t.Errorf("empty PATH: %s", got)
	}
	t.Setenv("PATH", strings.Join([]string{"/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8", "/9", "/10"}, ":"))
	if got := notFoundNotes([]string{"claude"})[0]; !strings.Contains(got, "and 2 more") {
		t.Errorf("a long PATH is not cut: %s", got)
	}
}

// TestPisSubscriptionSignInSaysWhatPiSaysOfIt: Pi's own pages say a Claude subscription used through Pi may be billed
// as paid extra usage, not from the plan. The guide offers that sign-in, so its choice carries the warning.
func TestPisSubscriptionSignInSaysWhatPiSaysOfIt(t *testing.T) {
	found := 0
	for _, a := range guideAgents {
		for _, l := range a.logins {
			if a.harness != "pi" || l.envVar != "ANTHROPIC_OAUTH_TOKEN" {
				continue
			}
			found++
			if !strings.Contains(l.desc, "may be billed as extra usage") {
				t.Errorf("Pi's %q sign-in says %q, with no word of what Pi says it may cost", l.label, l.desc)
			}
		}
	}
	if found != 1 {
		t.Fatalf("the guide offers Pi %d subscription sign-ins, want one", found)
	}
}

// The first question of the guide shows it.
func TestGuideNamesWhereItLookedForAgents(t *testing.T) {
	onFixture(t, "fresh")
	noLogins(t)
	t.Setenv("PATH", "/nowhere/bin")
	prev := guideLookPath
	t.Cleanup(func() { guideLookPath = prev })
	guideLookPath = func(name string) (string, error) { return "", os.ErrNotExist }
	_, out, _ := runGuide(t, "")
	wantAll(t, "first question", out, "claude, codex and pi not found in /nowhere/bin.")
	if got := namesList([]string{"claude", "codex"}); got != "claude and codex" {
		t.Errorf("two names read %q", got)
	}
}

// tego setup on an account with no ~/.config lists the folder it makes, so that uninstall can take it back.
func TestGuideListsTheConfigFolderItMade(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	if err := os.RemoveAll(filepath.Join(f.Home, ".config")); err != nil { // the fixture's own, empty or not: this home is a new account
		t.Fatal(err)
	}
	// the demonstration agent: 1 agent question picks the first, then the guide runs its own steps
	if code, out, errs := runGuide(t, "1\n1\n1\n"); code == 125 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if !configDirExists(f.Home) {
		t.Skip("the guide made no ~/.config on this path")
	}
	c, err := loadCreated(f.Home)
	if err != nil {
		t.Fatal(err)
	}
	if !c.configDirEntry(f.Home) {
		t.Errorf("~/.config, made by tego setup, is not in the list: %+v", c.Things)
	}
}
