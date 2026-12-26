// SPDX-License-Identifier: AGPL-3.0-only

package compiledview

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestOwnServersInTheView: a run whose rules let the agent run its own servers says so among its connections, and says
// that it does nothing at a level that needs root.
func TestOwnServersInTheView(t *testing.T) {
	row := func(own bool, tier backend.Tier) *Rule {
		d := NewDeclaration("agent.yaml")
		d.HasNet, d.OwnServers = true, own
		v := Build(d, &agent.RuleTable{Tier: tier, OwnServers: own}, tier, "")
		for _, r := range v.Rules() {
			if r.RuleKey == agent.OwnServersRule {
				return &r
			}
		}
		return nil
	}
	if r := row(false, backend.TierLandlock); r != nil {
		t.Errorf("without the key the view says %+v", r)
	}
	r := row(true, backend.TierLandlock)
	if r == nil || r.Effect != EffectAllow || r.EnforcedText != TextTegoConnect || r.Sentence != "Can run its own servers on this computer, on any port, and connect to them" {
		t.Errorf("the view says %+v", r)
	}
	if r := row(true, backend.TierBPFLSM); r == nil || r.Enforced || r.EnforcedText != TextOwnServersTier {
		t.Errorf("at a level that needs root the view says %+v", r)
	}
}

func TestDeclarationUsesSharedCompiledSentences(t *testing.T) {
	d := NewDeclaration("agent.yaml")
	d.Name = "fixture"
	d.HasFS, d.HasExec, d.HasNet = true, true, true
	d.ExecAllowKey = true
	d.Lists[kFSWrite] = []Item{{Entry: "./src/"}}
	d.Lists[kExecAllow] = []Item{{Entry: "git status"}}
	d.Lists[kNetAllow] = []Item{{Entry: "tcp://example.test:443"}}
	d.Limits = []Limit{{Key: "memory", Value: "4GiB"}}
	v := Build(d, nil, "", "")
	want := map[string]string{
		kFSWrite:        "Can change files in ./src/",
		kExecAllow:      "Can run git status",
		kNetAllow:       "Can connect to example.test on port 443",
		"limits.memory": "Can use at most 4 GiB of memory",
	}
	for _, r := range v.Rules() {
		if sentence, ok := want[r.Key]; ok {
			if r.Sentence != sentence {
				t.Errorf("%s: got %q, want %q", r.Key, r.Sentence, sentence)
			}
			delete(want, r.Key)
		}
		if r.State != StateNone {
			t.Errorf("declaration acquired enforcement claim: %+v", r)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing declarations: %v", want)
	}
}
