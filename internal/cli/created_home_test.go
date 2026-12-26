// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestChooseHomeIsClean: the home that uninstall and update compare paths against has no trailing slash, whichever of
// the passwd field and $HOME it came from.
func TestChooseHomeIsClean(t *testing.T) {
	for _, tc := range []struct {
		name, passwd, env string
		perr              error
		want              string
		ok                bool
	}{
		{"passwd, clean", "/home/u", "", nil, "/home/u", true},
		{"passwd, trailing slash", "/home/u/", "/home/x", nil, "/home/u", true},
		{"environment, trailing slash", "", "/home/u/", errors.New("no entry"), "/home/u", true},
		{"environment after a relative passwd home", "u", "/home/u//", nil, "/home/u", true},
		{"no usable home", "", "home/u", errors.New("no entry"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := chooseHome(tc.passwd, tc.perr, tc.env)
			if got != tc.want || ok != tc.ok {
				t.Errorf("chooseHome = %q, %v; want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// TestUnderHomeAndInstallNoteForACleanHome: the note's folder and backup lines are kept for a home given with a
// trailing slash once it is cleaned, and a home of `/` holds nothing, so uninstall never removes from the root.
func TestUnderHomeAndInstallNoteForACleanHome(t *testing.T) {
	if !underHome("/home/u", "/home/u/.local/share/x") {
		t.Error("a path in the home is not under it")
	}
	if underHome("/home/u", "/home/u") || underHome("/home/u", "/home/ux/y") {
		t.Error("the home itself, or a folder that shares its prefix, counts as under it")
	}
	for _, p := range []string{"/etc/passwd", "/home/u", "/x"} {
		if underHome("/", p) {
			t.Errorf("underHome(/, %q) is true: a home of / must hold nothing", p)
		}
	}
	home, ok := chooseHome("/home/u/", nil, "")
	if !ok || !underHome(home, "/home/u/.local/share/x") {
		t.Errorf("the home %q does not hold its own folder", home)
	}
	if got, _ := chooseHome("/", nil, ""); underHome(got, "/etc/passwd") {
		t.Error("a home of / holds a system file")
	}
}

// TestInstallNoteReadForATrailingSlashHome: the installer's note, read for the home the passwd field gave with a
// trailing slash, names the same folder as for the clean spelling.
func TestInstallNoteReadForATrailingSlashHome(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, ".local", "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(dir, ".local", "share", "x")
	if err := os.WriteFile(filepath.Join(bin, installNoteName), []byte("folder\t"+folder+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clean, ok := chooseHome(dir, nil, "")
	slashed, ok2 := chooseHome(dir+"/", nil, "")
	if !ok || !ok2 {
		t.Fatal("no home")
	}
	want := readInstallNote(clean, filepath.Join(clean, ".local", "bin"))
	got := readInstallNote(slashed, filepath.Join(slashed, ".local", "bin"))
	if len(want) != 1 || len(got) != len(want) || got[0].Path != want[0].Path {
		t.Errorf("trailing-slash home reads %+v, clean home reads %+v", got, want)
	}
}
