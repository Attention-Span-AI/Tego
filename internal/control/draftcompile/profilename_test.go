// SPDX-License-Identifier: AGPL-3.0-only

package draftcompile

import "testing"

// TestProfileName: a profile is named as extends writes it, by its path beneath the profiles folder; a folder whose
// name begins with two dots is a folder, not a step up. A file outside the folder is named by its own name.
func TestProfileName(t *testing.T) {
	for _, tc := range []struct{ file, profiles, want string }{
		{"/p/base.yaml", "/p", "base"},
		{"/p/team/base.yml", "/p", "team/base"},
		{"/p/..x/a.yaml", "/p", "..x/a"},
		{"/p/..a.yaml", "/p", "..a"},
		{"/q/a.yaml", "/p", "a"},
		{"/a.yaml", "/p", "a"},
		{"/p/a.yaml", "", "a"},
	} {
		if got := profileName(tc.file, tc.profiles); got != tc.want {
			t.Errorf("profileName(%q, %q) = %q, want %q", tc.file, tc.profiles, got, tc.want)
		}
	}
}
