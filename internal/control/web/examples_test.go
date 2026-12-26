// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"
)

// A hint or an example is true on every system: no program lives in /usr/bin on NixOS, so a form's hints name the
// program by its name or by the path `command -v` prints, never by /usr/bin/<name>.
func TestHintsNameNoSystemSpecificPath(t *testing.T) {
	for _, g := range changeGroups {
		for _, text := range []string{g.Hint, g.Example} {
			if strings.Contains(text, "/usr/bin") || strings.Contains(text, "/bin/") {
				t.Errorf("%s: %q names a path only some systems have", g.Key, text)
			}
		}
	}
	s := newServer(t, fixture(t))
	body := do(s, "GET", "/logs", "127.0.0.1:8484", login(t, s)).Body.String()
	if strings.Contains(body, "prog:/usr/bin") {
		t.Error("the search help's example names /usr/bin")
	}
	if !strings.Contains(body, "prog:curl prog:~/bin") {
		t.Error("the search help lost its program example")
	}
}
