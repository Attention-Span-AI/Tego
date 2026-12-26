// SPDX-License-Identifier: AGPL-3.0-only

package cli

import "testing"

// TestExpandHomeInvertsTildeHome: a leading ~ or ~/ is the home, any other path stays as typed, and showing a path
// under the home with ~ and expanding it again gives the path back.
func TestExpandHomeInvertsTildeHome(t *testing.T) {
	const home = "/home/person"
	for _, c := range []struct{ typed, want string }{
		{"~", home}, {"~/code/app", home + "/code/app"}, {"~other/x", "~other/x"}, {"/abs/path", "/abs/path"}, {"rel/path", "rel/path"},
	} {
		if got := expandHome(c.typed, home); got != c.want {
			t.Errorf("expandHome(%q) = %q, want %q", c.typed, got, c.want)
		}
	}
	for _, p := range []string{home, home + "/code/app"} {
		if got := expandHome(tildeHome(p, home), home); got != p {
			t.Errorf("expandHome(tildeHome(%q)) = %q", p, got)
		}
	}
}
