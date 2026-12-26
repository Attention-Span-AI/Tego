// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/presets"
)

// A folder's name is one entry of the composed file, whatever characters it holds, in the lists and in the
// demonstration command, which names the first folder.
func TestComposedNamesStayOneEntry(t *testing.T) {
	for _, name := range []string{
		"a\nb", "a # b", `a'b"c`, "a: b", "a\x1b(8mb", "a\rb", "a\u2028b", "a\u0085b", "a\n\n  b", `a\nb`,
	} {
		for _, command := range []string{"", "agent " + name} {
			r := compose(t, Options{Name: "demo", Dir: project(t), Command: command, Presets: []string{"no-secrets,no-prod,repo-only-writes"},
				Writes: []string{name + "/"}, AskRead: []string{name}, Hosts: []string{"unix:/run/" + name}})
			c, ds, err := agent.LoadBytes("agent.yaml", r.Contract, (&agent.ProfileChain{}).WithBuiltin(presets.Source{}))
			if strings.Contains(name, "\n") { // the schema takes no such path: the entry itself is refused, on its own line
				if err == nil || !strings.Contains(err.Error(), "fs.write.0: path contains a newline") {
					t.Errorf("%q: %v\n%s", name, err, r.Contract)
				}
				continue
			}
			if err != nil || agent.HasErrors(ds) {
				t.Errorf("%q: load: %v %v\n%s", name, err, ds, r.Contract)
				continue
			}
			plain := compose(t, Options{Name: "demo", Dir: project(t), Command: command, Presets: []string{"no-secrets,no-prod,repo-only-writes"},
				Writes: []string{"src/"}, AskRead: []string{"src"}, Hosts: []string{"unix:/run/src"}})
			p, _, err := agent.LoadBytes("agent.yaml", plain.Contract, (&agent.ProfileChain{}).WithBuiltin(presets.Source{}))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(c.FS.Write, "./"+name+"/") || len(c.FS.Write) != len(p.FS.Write) || !slices.Equal(c.FS.DenyRead, p.FS.DenyRead) ||
				len(c.FS.AskRead) != len(p.FS.AskRead) || !slices.Equal(c.Net.Allow, []string{"unix:/run/" + name}) {
				t.Errorf("%q: fs %+v, net %+v\n%s", name, c.FS, c.Net, r.Contract)
			}
			if command == "" && len(c.Command) != 3 {
				t.Errorf("%q: command %q", name, c.Command)
			}
		}
	}
}
