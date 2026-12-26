// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
)

// The MCP relay's seams (ADR 0126 §4), found on Deps.Extra by interface so the runtime names no relay type.

// mcpAskSource is a source that holds a call for a person on the run's broker.
type mcpAskSource interface {
	ConfigureMCPAsk(func(context.Context, ask.Request) (ask.Decision, error))
}

// mcpGateSource is a source the supervisor asks whether a declared MCP server's start is the relay's.
type mcpGateSource interface {
	Relayed(server string, callerPID int) bool
	IsRelayed(server string) bool
	Owns(server string, pid int) (own, known bool)
}

// mcpGates are the run's relays.
func (r *runner) mcpGates() []mcpGateSource {
	var gates []mcpGateSource
	for _, s := range r.deps.Extra {
		if g, ok := s.(mcpGateSource); ok {
			gates = append(gates, g)
		}
	}
	return gates
}

// mcpOwnsGate is the supervisor's Options.MCPOwns: whether a process is one of a relayed server's own, below the
// child its shim started. nil unless a relay runs.
func (r *runner) mcpOwnsGate() func(server string, pid int) (own, known bool) {
	gates := r.mcpGates()
	if len(gates) == 0 {
		return nil
	}
	return func(server string, pid int) (own, known bool) {
		for _, g := range gates {
			if g.IsRelayed(server) {
				return g.Owns(server, pid)
			}
		}
		return false, true // no relay started it, so it has no processes
	}
}

// mcpStageSource grants only the admitted shim's private child stage, before Start can return its PID.
type mcpStageSource interface {
	Stage(pid int, dev, ino uint64, argv []string) string
	StageRule() string
}

func (r *runner) mcpStageGrant() func(int, uint64, uint64, []string) string {
	var sources []mcpStageSource
	for _, s := range r.deps.Extra {
		if g, ok := s.(mcpStageSource); ok && g.StageRule() != "" {
			sources = append(sources, g)
		}
	}
	if len(sources) == 0 {
		return nil
	}
	return func(pid int, dev, ino uint64, argv []string) string {
		for _, g := range sources {
			if rule := g.Stage(pid, dev, ino, argv); rule != "" {
				return rule
			}
		}
		return ""
	}
}

func (r *runner) mcpStageRules() []string {
	var rules []string
	for _, s := range r.deps.Extra {
		if g, ok := s.(mcpStageSource); ok && g.StageRule() != "" {
			rules = append(rules, g.StageRule())
		}
	}
	return rules
}

// mcpStartSource is a relay that starts servers: it takes the run's start environment and folder for them.
type mcpStartSource interface {
	UseServerStart(env []string, dir string)
}

// useMCPServerStart gives every relay the agent's start environment and folder, the ones the run execs it with,
// before the agent exists: a relayed server starts with that environment, never with what the agent's processes set
// later (ADR 0126, amendment 2026-12-21 (4)), and in that folder, from which compile read its command's relative
// words (item 6).
func (r *runner) useMCPServerStart(env []string, dir string) {
	for _, s := range r.deps.Extra {
		if e, ok := s.(mcpStartSource); ok {
			e.UseServerStart(env, dir)
		}
	}
}

// configureMCPAsk gives every relay the run's broker, once the broker exists. A run with no ask: section has no
// broker, and its relays refuse an asked tool ask-unavailable.
func (r *runner) configureMCPAsk() {
	for _, s := range r.deps.Extra {
		if a, ok := s.(mcpAskSource); ok {
			a.ConfigureMCPAsk(r.askRequest)
		}
	}
}

// mcpRelayedGate is the supervisor's Options.MCPRelayed: nil (the gate off, every path unchanged) unless a relay
// runs. A server the relay does not carry is never gated. For one it carries, a start whose image is not the server's
// declared file is not the relay's to vouch for, its own shim's child included: a file that only lies at the
// command's name is one the run may have put there, and the relay would decide the calls of a program the contract
// does not name (ADR 0126, amendment 2026-12-22 (8)). The relay is not asked then, so the shim's one start stays
// unspent and ends with its connection.
func (r *runner) mcpRelayedGate() func(server string, callerPID int, declaredFile bool) bool {
	gates := r.mcpGates()
	if len(gates) == 0 {
		return nil
	}
	return func(server string, callerPID int, declaredFile bool) bool {
		for _, g := range gates {
			if g.IsRelayed(server) {
				return declaredFile && g.Relayed(server, callerPID)
			}
		}
		return true // not a relayed server: the gate has nothing to say
	}
}
