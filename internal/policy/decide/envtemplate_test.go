// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// A template name the built-in prefix entry excepts is read at the root tiers, and the plane's rows, which the
// kernel's name check reads, answer as Evaluate does. A name it does not except stays refused beside it.
func TestEnvTemplateExceptionInThePlane(t *testing.T) {
	for _, tier := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
		rt := nameTable(tier)
		rt.NameDeny = append(rt.NameDeny[:1], agent.BuiltInEnvEntries(rt.NameDeny[1].Scopes, ".env.lambda.example")...)
		for path, want := range map[string]agent.Verdict{
			"/p/.env.lambda.example":   agent.VerdictAllow,
			"/p/a/.env.lambda.example": agent.VerdictAllow,
			"/p/a/.env.other.example":  agent.VerdictRefused,
			"/p/a/.env.lambda":         agent.VerdictRefused,
		} {
			if got := Evaluate(rt, agent.Action{Kind: agent.ActionFSRead, Path: path}, tier); got.Verdict != want {
				t.Errorf("%s at %s: %v, want %v", path, tier, got, want)
			}
		}
		checkPlaneRows(t, "a template excepted at "+string(tier), rt,
			[]string{"/p/.env.lambda.example", "/p/a/.env.lambda.example", "/p/a/.env.other.example", "/p/a/.env.LAMBDA.example"},
			nil, false, t.Errorf)
	}
}
