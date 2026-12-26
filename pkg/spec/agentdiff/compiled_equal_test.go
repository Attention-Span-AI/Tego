// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

func TestEqualCompiledCommandIndexes(t *testing.T) {
	makeTable := func(entry string, unconstrained bool) *agent.RuleTable {
		p, err := execmatch.Parse(entry, execmatch.ListAllow, rows.Builtin())
		if err != nil {
			t.Fatal(err)
		}
		grants := map[string]bool{}
		if unconstrained {
			grants["git"] = true
		}
		return &agent.RuleTable{ExecCommands: &agent.ExecCommands{Entries: []agent.ExecCommandEntry{{Pattern: p}}, Index: execmatch.NewIndex(rows.Builtin(), []*execmatch.Pattern{p}, execmatch.IndexOptions{Unconstrained: grants})}}
	}
	for _, tc := range []struct {
		name  string
		other *agent.RuleTable
		want  Direction
	}{
		{"equal allocations", makeTable("git status", false), Unchanged},
		{"changed pattern", makeTable("git push", false), CannotClassify},
		// The index alone holds the implicit grant that lifts git's words: it is read, not lost to the equal entries.
		{"changed private index", makeTable("git status", true), Widened},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := rowResult(t, "program arguments", makeTable("git status", false), tc.other)
			if row.Direction != tc.want {
				t.Fatalf("%+v, want %s", row, tc.want)
			}
		})
	}
}
