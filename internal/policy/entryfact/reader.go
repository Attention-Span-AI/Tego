// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// tierUnknown is why a side is not given for a table whose tier is not the run's: the decision core answers at one
// tier, and a contract that never ran, or one whose text pins no tier, may run at another.
const tierUnknown = agentdiff.TierUnknownWhy

// reader reads verdicts from one compiled table. What it reads from, the core's evaluator, the advisory tables and
// the held-read index, is built on first use and then kept for every place and side of the table: a build costs the
// rows of the table, a question the depth of a path. The counts are what a test holds.
type reader struct {
	rt      *agent.RuleTable
	ownTier bool

	ev   *decide.Evaluator
	adv  *decide.AdvisoryTables
	held *decide.HeldReadIndex

	evaluators, advisories, helds, evaluations int
}

// newReader reads rt; ownTier says rt was compiled at the tier the run will have.
func newReader(rt *agent.RuleTable, ownTier bool) *reader { return &reader{rt: rt, ownTier: ownTier} }

// evaluate is the decision core's answer for a at the table's own tier.
//
// The indexed evaluator answers what the rows say, and leaves another terminal to the caller (the supervisor refuses it
// before it asks the core, and decide.Evaluate names it); a place that is another terminal is refused here, under the
// rule's name, as Evaluate would.
func (r *reader) evaluate(a agent.Action) agent.EvalResult {
	if (a.Kind == agent.ActionFSRead || a.Kind == agent.ActionFSWrite) && r.rt.Builtins != nil && agent.OtherTTY(a.Path) {
		return agent.EvalResult{Verdict: agent.VerdictRefused, Rule: agent.BuiltinOtherTTY}
	}
	if r.ev == nil {
		r.ev = decide.NewEvaluator(r.rt)
		r.evaluators++
	}
	r.evaluations++
	return r.ev.Evaluate(a, r.rt.Tier)
}

func (r *reader) advisoryTables() decide.AdvisoryTables {
	if r.adv == nil {
		t := decide.NewAdvisoryTablesFor(r.rt)
		r.adv = &t
		r.advisories++
	}
	return *r.adv
}

func (r *reader) heldIndex() *decide.HeldReadIndex {
	if r.held == nil {
		r.held = decide.NewHeldReadIndex(r.rt)
		r.helds++
	}
	return r.held
}
