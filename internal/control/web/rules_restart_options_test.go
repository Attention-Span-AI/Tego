// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/rulefile"
)

// The restart line repeats the options the run was started with, so that a copied line does not start the agent with
// other or weaker settings. A record that does not say them keeps the sentence that asks the person to add them.
func TestRestartLineRepeatsTheStartOptions(t *testing.T) {
	t.Parallel()
	const addThem = "add options the run was started with, such as --tier or --record"
	for _, c := range []struct {
		name, options, flags string
		unsaid               bool
	}{
		{"given", `,"start_options":["--tier=landlock","--record=summary","--offline"]`, " --tier=landlock --record=summary --offline", false},
		{"none given", `,"start_options":[]`, "", false},
		{"an older record", "", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRulesFix(t)
			file := filepath.Join(f.root, rulesRunB, "events.jsonl")
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(strings.Replace(string(b), `"command":["sh"]`, `"command":["sh"]`+c.options, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			want := "tego run " + f.source + c.flags + " -- sh"
			if got := f.s.restartLine(rulesRunB); got != want {
				t.Errorf("restart line %q, want %q", got, want)
			}

			// The running run's panel, once its rules file has changed, prints the same line.
			g := rulefile.DefaultGuard(f.root)
			cur, err := rulefile.Read(f.source, g)
			if err != nil {
				t.Fatal(err)
			}
			next := strings.Replace(rulesSource, "  allow: [sh, git]\n", "  allow: [sh]\n", 1)
			if _, err := rulefile.Replace(context.Background(), g, f.source, cur.SHA256, []byte(next), rulefile.Change{
				Via: "dashboard", Summary: "remove git from the programs", Sentences: []string{"Can run git → Cannot run git"}}); err != nil {
				t.Fatal(err)
			}
			_, body := f.get(t, "/rules?run="+rulesRunB)
			if !strings.Contains(body, html.EscapeString("Changed since this run started")) || !strings.Contains(body, want[len("tego run "+f.source):]) {
				t.Errorf("the panel lacks the line %q", want)
			}
			if got := strings.Contains(body, addThem); got != c.unsaid {
				t.Errorf("the panel asks to add the options: %v, want %v", got, c.unsaid)
			}
		})
	}
}
