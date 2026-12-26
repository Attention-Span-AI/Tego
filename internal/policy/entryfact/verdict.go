// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// fencePrefix starts the rule name of a fence entry (agent.LiveFenceRule): the core allows what a lifted entry would
// allow, and names it so.
const fencePrefix = "live.fence["

// SideAt is the verdict of rt for op at one place: a clean absolute path for read, write and run, "host:port" for a
// tcp connect. own is the caller's word that rt was compiled at the tier the run will have (the way Facts is told); a
// table that was not reads Unknown for every place, so a verdict is never given at a tier the run may not have. An
// allow or a refusal is the decision core's at rt's own tier; Asks and Unknown are read from the rows (asks.go).
// Unknown says why. It builds what it reads once for this one call: a caller with many places uses Places.
func SideAt(rt *agent.RuleTable, op agentdiff.Op, at string, own bool) agentdiff.Side {
	return newReader(rt, own).side(op, at)
}

func (r *reader) side(op agentdiff.Op, at string) agentdiff.Side {
	rt := r.rt
	if rt == nil {
		return unknown("there is no compiled table (the text did not compile)")
	}
	if !r.ownTier {
		return unknown(tierUnknown)
	}
	if t := rt.Tier; t != backend.TierLandlock && t != backend.TierCgroup && t != backend.TierBPFLSM {
		return unknown("the decision is read at the enforcing tiers only; this table is " + string(t))
	}
	var a agent.Action
	switch op {
	case agentdiff.OpRead:
		a = agent.Action{Kind: agent.ActionFSRead, Path: at}
	case agentdiff.OpWrite:
		a = agent.Action{Kind: agent.ActionFSWrite, Path: at}
	case agentdiff.OpRun:
		a = agent.Action{Kind: agent.ActionExec, Path: at}
	case agentdiff.OpConnect:
		host, port, ok := splitHostPort(at)
		if !ok {
			return unknown("the place " + at + " is not host:port")
		}
		a = agent.Action{Kind: agent.ActionNetConnect, Host: host, Port: port, Proto: "tcp"}
	default:
		return unknown("unknown operation " + string(op))
	}
	res := r.evaluate(a)
	if res.Rule == agent.InvalidActionRule {
		return unknown("the decision core takes the place for no action it can decide")
	}
	allowed := res.Verdict == agent.VerdictAllow
	if allowed && strings.HasPrefix(res.Rule, fencePrefix) {
		// An Adjustable contract's fence entry: the run refuses it at start until the operator lifts or grants it.
		return agentdiff.Side{Verdict: agentdiff.Refuses, By: res.Rule, Why: "refused until the fence entry is lifted"}
	}
	switch op {
	case agentdiff.OpRead:
		return readSide(rt, res, allowed)
	case agentdiff.OpWrite:
		return r.writeSide(at, res, allowed)
	case agentdiff.OpRun:
		side := runSide(rt, res, allowed)
		if side.Verdict == agentdiff.Allows {
			return r.scriptSide(at, side)
		}
		return side
	case agentdiff.OpConnect:
		return connectSide(rt, a.Host, a.Port, res, allowed)
	}
	return unknown("unknown operation " + string(op))
}

// splitHostPort splits "host:port"; the host keeps the brackets of an IPv6 literal, which agent.CanonicalHost (the core's
// spelling of a host, and this package's) strips.
func splitHostPort(at string) (host string, port int, ok bool) {
	i := strings.LastIndexByte(at, ':')
	if i < 1 {
		return "", 0, false
	}
	port, err := strconv.Atoi(at[i+1:])
	if err != nil {
		return "", 0, false
	}
	return at[:i], port, true
}

// readSide: the core's answer; a refusal named after an fs.ask_read row is the question tier 1's supervisor puts to a
// person (the root tiers compile no such row).
func readSide(rt *agent.RuleTable, res agent.EvalResult, allowed bool) agentdiff.Side {
	switch {
	case allowed:
		return agentdiff.Side{Verdict: agentdiff.Allows, By: res.Rule}
	case rt.Tier == backend.TierLandlock && strings.HasPrefix(res.Rule, "fs.ask_read["):
		return agentdiff.Side{Verdict: agentdiff.Asks, By: res.Rule}
	}
	return agentdiff.Side{Verdict: agentdiff.Refuses, By: res.Rule}
}

// runSide: the core's answer for the program alone, no arguments. Command rules (exec.deny, exec.ask, an allow entry
// with words) decide by arguments, so a program they may reach is Unknown unless the image rows refuse it first. Where
// the only command rule is the core-tool name rule (a core tools file of one program held to the tools the contract
// grants, ADR 0174 D18 and D23), no argument is read: the core's answer for the program under its own name is exact,
// save for a script, whose interpreter that rule decides too (scriptSide).
func runSide(rt *agent.RuleTable, res agent.EvalResult, allowed bool) agentdiff.Side {
	if rt.ExecCommands != nil && !rt.ExecCommands.OnlyCoreToolNames() && (res.CommandRule != "" || allowed) {
		return unknown("the contract has command rules (exec.deny, exec.ask or an allow entry with words), which decide by arguments")
	}
	if allowed {
		return agentdiff.Side{Verdict: agentdiff.Allows, By: res.Rule}
	}
	return agentdiff.Side{Verdict: agentdiff.Refuses, By: res.Rule}
}

// scriptSide is side, the core's allow of the program at under the core-tool name rule, unless at is a script that rule
// may refuse. Compile records what the #! line of a script a file entry grants runs where that is a held core tools
// file (agent.ExecRule.Script), and the core then decides the start with it. It reads no file a folder entry or a name
// alone reaches, so such a program is Unknown.
func (r *reader) scriptSide(at string, side agentdiff.Side) agentdiff.Side {
	if r.rt.ExecCommands == nil {
		return side
	}
	for i := range r.rt.Exec {
		e := &r.rt.Exec[i]
		if e.Path != at && e.Resolved != at {
			continue
		}
		if e.IsDir || e.Script == nil {
			return side
		}
		res := r.evaluate(agent.Action{Kind: agent.ActionExec, Path: at, Script: e.Script.Real, ScriptArg: e.Script.Arg, ScriptSpelled: e.Script.Interp})
		if res.Verdict == agent.VerdictAllow {
			return side
		}
		return agentdiff.Side{Verdict: agentdiff.Refuses, By: res.Rule}
	}
	return unknown("the core tools are one program file here, whose rule may refuse a script by its own name, and the compile did not read whether this program is a script")
}

// connectSide: the core's answer; a host entry that resolved to no address could stand for a literal address the core
// refuses, so that is Unknown; a refusal an ask row stands behind is asks.go's.
func connectSide(rt *agent.RuleTable, host string, port int, res agent.EvalResult, allowed bool) agentdiff.Side {
	if allowed {
		return agentdiff.Side{Verdict: agentdiff.Allows, By: res.Rule}
	}
	if _, err := netip.ParseAddr(agent.CanonicalHost(host)); err == nil && unresolvedHostCandidate(rt, port) {
		return unknown("a host entry that resolved to no address could stand for this address")
	}
	return askedConnect(rt, host, port, res)
}

// unresolvedHostCandidate: a host entry with no address that could admit a connect to a literal address on port.
func unresolvedHostCandidate(rt *agent.RuleTable, port int) bool {
	for i := range rt.Net {
		r := &rt.Net[i]
		if !r.Static && r.Host != "" && len(r.IPs) == 0 && r.Port == port && agent.ProtocolMatches(r.Proto, "tcp") {
			return true
		}
	}
	return false
}
