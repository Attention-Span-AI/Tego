// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// TestRunSideUnderTheCoreToolNameRuleAlone: where a contract's only command rule is the core-tool name rule (the core
// tools are one program file, held to the tools the contract grants: ADR 0174 D18 and D23), a program's fact is the
// core's own answer, allows or refuses, since that rule reads no argument. On Ubuntu 25.10 and later nearly every
// allow-list contract has that rule, and each of its programs read "unknown: command rules decide by arguments". A
// contract with a deny entry keeps Unknown for a program the image rows admit.
func TestRunSideUnderTheCoreToolNameRuleAlone(t *testing.T) {
	id := execmatch.ID{Dev: 1, Ino: 2}
	files := map[execmatch.ID]execmatch.UutilsFile{id: {Checked: true, Build: "0.2.2", Names: []string{"ls", "cat"}}}
	held := execmatch.IndexOptions{Uutils: files, UutilsTools: map[execmatch.ID][]string{id: {"ls"}}}
	nameRule := &agent.RuleTable{ExecCommands: &agent.ExecCommands{Uutils: files, Index: execmatch.NewIndex(rows.Builtin(), nil, held)}}
	if !nameRule.ExecCommands.OnlyCoreToolNames() {
		t.Fatal("a table whose only command rule is the held file does not say so")
	}
	sideIs(t, "admitted, the name rule alone", runSide(nameRule, agent.EvalResult{Rule: "exec[ls]"}, true), agentdiff.Allows, "exec[ls]")
	sideIs(t, "refused by the name rule", runSide(nameRule, agent.EvalResult{Rule: "exec.args[cat]", CommandRule: "cat"}, false), agentdiff.Refuses, "exec.args[cat]")
	sideIs(t, "refused by the image rows", runSide(nameRule, agent.EvalResult{Rule: "unmatched"}, false), agentdiff.Refuses, "unmatched")

	deny, err := execmatch.Parse("rm -r", execmatch.ListDeny, rows.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	withDeny := &agent.RuleTable{ExecCommands: &agent.ExecCommands{Uutils: files,
		Entries: []agent.ExecCommandEntry{{Pattern: deny}}, Index: execmatch.NewIndex(rows.Builtin(), []*execmatch.Pattern{deny}, held)}}
	if withDeny.ExecCommands.OnlyCoreToolNames() {
		t.Fatal("a table with a deny entry says the name rule is its only command rule")
	}
	sideIs(t, "admitted under a deny entry", runSide(withDeny, agent.EvalResult{Rule: "exec[ls]"}, true), agentdiff.Unknown, "")
	sideIs(t, "refused by the image rows under a deny entry", runSide(withDeny, agent.EvalResult{Rule: "unmatched"}, false), agentdiff.Refuses, "unmatched")
	sideIs(t, "no command rules", runSide(&agent.RuleTable{}, agent.EvalResult{Rule: "exec[ls]"}, true), agentdiff.Allows, "exec[ls]")
}
