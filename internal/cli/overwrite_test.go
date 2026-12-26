// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"strings"
	"testing"
)

// TestAskOverwrite: --force replaces without asking, no terminal never replaces, and on a terminal only a yes does;
// Enter keeps what is there. What the replacement changes is said each time, before any question.
func TestAskOverwrite(t *testing.T) {
	for _, c := range []struct {
		name            string
		input           string
		terminal, force bool
		want, asked     bool
	}{
		{"force", "", false, true, true, false},
		{"no terminal", "y\n", false, false, false, false},
		{"yes", "y\n", true, false, true, true},
		{"enter keeps", "\n", true, false, false, true},
		{"no", "n\n", true, false, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			got, err := askOverwrite(strings.NewReader(c.input), c.terminal, &out, "~/x.yaml already exists", []string{"The new rules allow more"}, c.force)
			if err != nil || got != c.want {
				t.Fatalf("got %v, %v; want %v", got, err, c.want)
			}
			asked := strings.Contains(out.String(), "! ~/x.yaml already exists") && strings.Contains(out.String(), "Overwrite it? [y/N]")
			said, _, _ := strings.Cut(out.String(), "Overwrite it?")
			if !strings.Contains(said, "The new rules allow more\n") {
				t.Errorf("what the replacement changes is not said before the question: %q", out.String())
			}
			if asked != c.asked {
				t.Errorf("asked %v, want %v: %q", asked, c.asked, out.String())
			}
		})
	}
}
