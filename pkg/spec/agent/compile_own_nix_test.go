// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"slices"
	"testing"
)

// TestDefaultInstallDirsHoldTheNixProfileFolders: a tego installed by the NixOS module, home-manager or nix profile is
// reached by a unit or a second shell through one of the Nix profile folders, so each is searched beside the FHS ones.
func TestDefaultInstallDirsHoldTheNixProfileFolders(t *testing.T) {
	dirs := defaultInstallDirs("/home/u", "u")
	for _, want := range []string{
		"/home/u/.local/bin", "/usr/local/bin", "/usr/bin", "/opt/tego/bin", // what was always there
		"/run/current-system/sw/bin", "/etc/profiles/per-user/u/bin", "/home/u/.nix-profile/bin",
		"/nix/var/nix/profiles/default/bin", "/home/u/.local/state/nix/profiles/profile/bin",
	} {
		if !slices.Contains(dirs, want) {
			t.Errorf("defaultInstallDirs lacks %s: %v", want, dirs)
		}
	}
	for _, d := range defaultInstallDirs("", "") {
		if d == "/etc/profiles/per-user//bin" || d[0] != '/' {
			t.Errorf("a folder spelled without its home or user: %q", d)
		}
	}
}
