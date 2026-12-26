// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// "Asks" is the one verdict the core does not give: it calls a question to a person a refusal, the plain refusal of a
// place no entry grants. The run puts the question where an ask row covers the place and none of
// the floors of the supervisor's ask layer (internal/runtime/supervisor: ask_open.go, held_open.go heldAskFloors,
// ask_connect.go askConnect) takes it away. Each floor, and how it is read here:
//
//	write (ask_open.go, held_open.go)        read here
//	  an ask scope covers the place          rt.FSAsk rows, agent.Covers on the governed path, the longest wins
//	  scope held at launch (askScopeValid)   a fact of the run (the folder it pinned is still the folder the path
//	                                         names), not of the rows: an ask row is a scope that exists at compile
//	  a deny_write target                    rt.DenyWriteTarget: the core's refusal under that row, never a question
//	  protected configuration beneath scope  rt.AskDenyWriteTarget: refuses (the core knows only the deny_write rows
//	                                         beneath a write entry)
//	  the nearest deny_read, enforced or not decide.NearestIn over both spellings of the rows: refuses
//	  the gate may refuse (scoreOpen)        rt.Gate set: Unknown
//	  protected identity (heldIdentityFloor) tier with held reads: the name floor refuses, otherwise Unknown (an object
//	                                         reached under another name is known to the run only)
//	  another user's folder                  rt.AnotherUsersFolderAt: Unknown (no approval is asked there)
//	  root tiers                             an fs.ask scope is answered by tier 1's supervisor alone: Unknown
//	connect (ask_connect.go)
//	  a net.ask row covers the address       rt.NetAsk rows, tcp, by host name or by address
//	  no other row, guard or port decided    the core's rule is "unmatched" (a refusing row, a guard and a port of
//	                                         tego's own are refused under their own names)
//	  the gate may refuse (gateNet)          rt.Gate set: Unknown
//	  no approval configuration              rt.AskConfig nil: Unknown (the run refuses as unavailable)
func (r *reader) writeSide(at string, res agent.EvalResult, allowed bool) agentdiff.Side {
	rt := r.rt
	if allowed {
		return agentdiff.Side{Verdict: agentdiff.Allows, By: res.Rule}
	}
	scope := askScope(rt, at)
	if _, denied := rt.DenyWriteTarget(at, false); denied || scope == nil || (rt.Builtins != nil && agent.OtherTTY(at)) {
		return agentdiff.Side{Verdict: agentdiff.Refuses, By: res.Rule}
	}
	if rt.Tier != backend.TierLandlock {
		return unknown("an fs.ask scope covers the place, which tier 1's supervisor alone answers")
	}
	if rt.AnotherUsersFolderAt(at) != "" {
		return unknown("the place is in another user's folder, where no approval is asked")
	}
	if t, denied := rt.AskDenyWriteTarget(at, false); denied {
		return agentdiff.Side{Verdict: agentdiff.Refuses, By: t.RuleName()}
	}
	if name, denied := r.nearestDenyRead(at); denied {
		return agentdiff.Side{Verdict: agentdiff.Refuses, By: name}
	}
	if rt.Gate != nil {
		return unknown("the contract has a gate, which can refuse a question before it is put")
	}
	if rt.ReadsHeldAt(rt.Tier) {
		if rule, refused := r.heldIndex().Refusal(nil, at, false); refused {
			return agentdiff.Side{Verdict: agentdiff.Refuses, By: rule}
		}
		return unknown("the run holds its reads, and refuses an object it knows under another name as protected, which the rows cannot show")
	}
	return agentdiff.Side{Verdict: agentdiff.Asks, By: scope.RuleName()}
}

// askScope is the fs.ask row that covers p, the one with the longest governed path.
func askScope(rt *agent.RuleTable, p string) *agent.FSRule {
	var best *agent.FSRule
	for i := range rt.FSAsk {
		r := &rt.FSAsk[i]
		if agent.Covers(r.Governed(), p) && (best == nil || len(r.Governed()) > len(best.Governed())) {
			best = r
		}
	}
	return best
}

// nearestDenyRead is the rule of the nearest entry above p when it is a deny_read, enforced or not, under either
// spelling of the rows: an approval never grants an object the contract names as denied.
func (r *reader) nearestDenyRead(p string) (string, bool) {
	t := r.advisoryTables()
	for _, l := range []*decide.AdvisoryList{t.Resolved, t.Declared} {
		if n := decide.NearestIn(l, p); n != nil && n.DenyRead {
			return n.Name, true
		}
	}
	return "", false
}

// askedConnect is a connect the core refused for want of any grant, under a net.ask row that covers it: a question,
// unless the gate or a missing approval configuration takes it away.
func askedConnect(rt *agent.RuleTable, host string, port int, res agent.EvalResult) agentdiff.Side {
	row := (*agent.NetRule)(nil)
	if res.Rule == agent.UnmatchedRule {
		row = decide.AskRow(rt, host, port, agent.ProtoTCP)
	}
	if row == nil {
		return agentdiff.Side{Verdict: agentdiff.Refuses, By: res.Rule}
	}
	if rt.Gate != nil {
		return unknown("the contract has a gate, which can refuse a question before it is put")
	}
	if rt.AskConfig == nil {
		return unknown("the contract carries no approval configuration: the run refuses a question it cannot put")
	}
	return agentdiff.Side{Verdict: agentdiff.Asks, By: row.RuleName()}
}
