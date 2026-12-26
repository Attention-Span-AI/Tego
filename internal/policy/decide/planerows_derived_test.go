// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestPlaneRowsDerivedRuleHasNoNameRow is ADR 0174 D3's condition 2 at the third tier: a rule compile derived from a
// store wrapper is an exact file, keyed by its path, and adds no name row, so a file named bash elsewhere is not
// admitted by it; the entry the author wrote by name keeps its own name row.
func TestPlaneRowsDerivedRuleHasNoNameRow(t *testing.T) {
	const bash, gh = "/nix/store/0pyz2yqh3dicxn8sgiqgbvp052rxm42h-bash-5.3p20/bin/bash", "/run/current-system/sw/bin/gh"
	rt := &agent.RuleTable{
		Contract: &agent.Contract{Exec: &agent.ExecSection{Allow: []string{"gh"}}},
		Exec: []agent.ExecRule{
			{Raw: "gh", Path: gh, Resolved: gh, Basename: "gh", ByName: true, Verdict: agent.VerdictAllow, Source: agent.ExecSourceAllow},
			{Raw: bash, Path: bash, Resolved: bash, Basename: "bash", Verdict: agent.VerdictAllow, Source: agent.ExecSourceDerived + ":gh",
				Derived: &agent.ExecDerived{Entry: "gh", Level: agent.DerivedInterpreter, Chain: []string{gh, bash}}},
		},
	}
	s, err := CompilePlane(rt)
	if err != nil {
		t.Fatal(err)
	}
	keyed := false
	for _, r := range s.Exec {
		keyed = keyed || r.Path == bash
	}
	if !keyed {
		t.Errorf("the derived file %s has no exact row: %+v", bash, s.Exec)
	}
	for _, n := range s.Names {
		if n.Name == "bash" {
			t.Errorf("the derived rule added a name row for bash: %+v", s.Names)
		}
	}
	if len(s.Names) != 1 || s.Names[0].Name != "gh" {
		t.Errorf("name rows %+v, want gh's alone", s.Names)
	}
}
