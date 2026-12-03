// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"
)

// TestAnsweredYes: only y or yes, in any case and with spaces around, is a yes; an empty or unreadable answer is a no.
func TestAnsweredYes(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"y\n", true}, {"Y\n", true}, {"yes\n", true}, {" YES \n", true}, {"yes", true},
		{"", false}, {"\n", false}, {"n\n", false}, {"no\n", false}, {"yep\n", false}, {"yes please\n", false},
	} {
		if got := answeredYes(strings.NewReader(c.in)); got != c.want {
			t.Errorf("answeredYes(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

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
