// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAFolderOfLoginsIsNoProject: nor is a hidden folder of the home or what holds one, by whichever path the home is
// reached; typed as the project, a folder of logins is refused in words.
func TestAFolderOfLoginsIsNoProject(t *testing.T) {
	home := t.TempDir()
	for _, d := range []string{"app", ".ssh", ".config/app", "code/.app"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]bool{"": false, "app": true, ".ssh": false, ".config": false, ".config/app": false, "code/.app": true} {
		for _, at := range [][2]string{{home, home}, {link, home}, {home, link}} {
			if got := isProject(filepath.Join(at[0], dir), at[1]); got != want {
				t.Errorf("%q of the home %s, reached by %s: a project is %v, want %v", dir, at[1], at[0], got, want)
			}
		}
	}
	if _, err := projectPath("~/.ssh", home, hostLinux); err == nil || !strings.Contains(err.Error(), "~/.ssh holds keys or logins") {
		t.Errorf("~/.ssh typed as the project: %v", err)
	}
	if _, err := projectPath(link, home, hostLinux); err == nil {
		t.Error("the home typed by its other path is taken")
	}
}

// TestOffersThisFolder: the folder tego setup runs in is offered as "This folder" unless it is the home, a folder
// above it, or /, however $PWD spells them (a trailing slash, a doubled one).
func TestOffersThisFolder(t *testing.T) {
	for _, tc := range []struct {
		wd, home string
		want     bool
	}{
		{"/home/u/proj", "/home/u", true},
		{"/home/u/proj/", "/home/u", true},
		{"/home/u/proj", "/home/u/", true},
		{"/srv/app", "/home/u", true},
		{"/home/u", "/home/u", false},
		{"/home/u/", "/home/u", false},
		{"/home/u", "/home/u/", false},
		{"/home//u", "/home/u", false},
		{"/home/", "/home/u", false},
		{"/home", "/home/u", false},
		{"/", "/home/u", false},
		{"//", "/home/u", false},
		{"/", "", false},
		{"", "/home/u", false},
		{"/home/ux", "/home/u", true},
	} {
		if got := offersThisFolder(tc.wd, tc.home); got != tc.want {
			t.Errorf("offersThisFolder(%q, %q) = %v, want %v", tc.wd, tc.home, got, tc.want)
		}
	}
}
