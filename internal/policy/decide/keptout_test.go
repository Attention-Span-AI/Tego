// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestKeptOutStartIsLabelledByItsDeny (round sixteen): a file a derived or package: grant left out because of a deny or
// ask entry (exec.deny [cc1] beside package:gcc, [ld.bfd], [.gh-wrapped] beside [bash, gh]) was refused as unmatched; it
// is refused under that entry's rule at every tier's decision, and any other unlisted file stays unmatched.
func TestKeptOutStartIsLabelledByItsDeny(t *testing.T) {
	const cc1 = "/nix/store/vcl03wprz13z197xl5bjsyi575bglqxg-gcc-16.2.0/libexec/gcc/x86_64-unknown-linux-gnu/16.2.0/cc1"
	rt := &agent.RuleTable{Contract: &agent.Contract{Exec: &agent.ExecSection{Allow: []string{"bash"}, Deny: []string{"cc1"}}},
		ExecKeptOut: []agent.ExecKeptOut{{Path: cc1, Rule: "exec.deny[cc1]"}}}
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
		got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: cc1}, tier)
		if got.Verdict != agent.VerdictRefused || got.Rule != "exec.deny[cc1]" {
			t.Errorf("%s: %+v, want refused exec.deny[cc1]", tier, got)
		}
		if got := Evaluate(rt, agent.Action{Kind: agent.ActionExec, Path: "/usr/bin/other"}, tier); got.Rule != agent.UnmatchedRule {
			t.Errorf("%s: an unlisted file: %+v", tier, got)
		}
	}
	pe := NewPlaneEvaluator(rt)
	if got := pe.Evaluate(agent.Action{Kind: agent.ActionExec, Path: cc1}, Env{}); got.Rule != "exec.deny[cc1]" {
		t.Errorf("the plane's column: %+v", got)
	}
}
