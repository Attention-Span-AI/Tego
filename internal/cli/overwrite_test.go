// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"strings"
	"testing"
)

// TestAskOverwrite: --force replaces without asking, no terminal never replaces, and on a terminal only a yes does;
// Enter keeps what is there.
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
			got, err := askOverwrite(strings.NewReader(c.input), c.terminal, &out, "~/x.yaml already exists", c.force)
			if err != nil || got != c.want {
				t.Fatalf("got %v, %v; want %v", got, err, c.want)
			}
			asked := strings.Contains(out.String(), "! ~/x.yaml already exists") && strings.Contains(out.String(), "Overwrite it? [y/N]")
			if asked != c.asked {
				t.Errorf("asked %v, want %v: %q", asked, c.asked, out.String())
			}
		})
	}
}
