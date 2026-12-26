// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// startRelay is a relay that keeps the start environment and folder it was given.
type startRelay struct {
	fakeLoopback
	env []string
	dir string
}

func (s *startRelay) UseServerStart(env []string, dir string) { s.env, s.dir = slices.Clone(env), dir }

// TestChildSpecGivesTheRelayTheAgentsStartEnvironment: a relay holds the environment the agent is exec'd with, the
// contract's env rules and the run's own variables applied, and the folder it starts in, and that is what its servers
// start with (ADR 0126, amendment 2026-12-21 (4) and (6)).
func TestChildSpecGivesTheRelayTheAgentsStartEnvironment(t *testing.T) {
	relay := &startRelay{fakeLoopback: fakeLoopback{name: "mcp", vars: map[string]string{"TEGO_MCP_RELAY": "127.0.0.1:9"}}}
	rt := &agent.RuleTable{Contract: &agent.Contract{Name: "env-check"}, Tier: backend.TierLandlock, Env: []string{"PATH", "LANG"}}
	r := &runner{id: "r-00000000-000000000000a-aaaaaa", rt: rt, cmd: []string{"/bin/true"},
		deps: Deps{Cwd: "/work/project", Environ: []string{"PATH=/usr/bin", "LANG=C", "NODE_OPTIONS=--require=/x.js"}, Enforce: enforce.Observe(),
			Extra: []source.Source{relay}}}
	spec, err := r.childSpec()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(relay.env, spec.Env) {
		t.Fatalf("the relay holds %q, the agent starts with %q", relay.env, spec.Env)
	}
	if relay.dir != spec.Dir || relay.dir != "/work/project" {
		t.Fatalf("the relay holds the folder %q, the agent starts in %q", relay.dir, spec.Dir)
	}
	for _, want := range []string{"PATH=/usr/bin", "TEGO_MCP_RELAY=127.0.0.1:9"} {
		if !slices.Contains(relay.env, want) {
			t.Errorf("the relay's environment lacks %q: %q", want, relay.env)
		}
	}
	if slices.ContainsFunc(relay.env, func(kv string) bool { return kv == "NODE_OPTIONS=--require=/x.js" }) {
		t.Errorf("a name env.pass does not list reached the relay: %q", relay.env)
	}
}

// gateRelay is a relay that carries the server "files", vouches for every start it is asked about and counts them.
type gateRelay struct {
	fakeLoopback
	asked int
}

func (g *gateRelay) Relayed(string, int) bool     { g.asked++; return true }
func (g *gateRelay) IsRelayed(server string) bool { return server == "files" }
func (g *gateRelay) Owns(_ string, pid int) (own, known bool) {
	return pid == 41, true
}

// TestTheRunAsksTheServersRelayWhoseAProcessIs: whether a process is a relayed server's own is the word of the relay
// that carries the server; a server no relay carries has none, and a run without a relay asks nothing.
func TestTheRunAsksTheServersRelayWhoseAProcessIs(t *testing.T) {
	if (&runner{}).mcpOwnsGate() != nil {
		t.Fatal("a run without a relay asks about a server's processes")
	}
	owns := (&runner{deps: Deps{Extra: []source.Source{&gateRelay{fakeLoopback: fakeLoopback{name: "mcp"}}}}}).mcpOwnsGate()
	for _, tc := range []struct {
		server string
		pid    int
		own    bool
	}{{"files", 41, true}, {"files", 40, false}, {"other", 41, false}} {
		if own, known := owns(tc.server, tc.pid); own != tc.own || !known {
			t.Errorf("%s, process %d: own %v, known %v", tc.server, tc.pid, own, known)
		}
	}
}

// TestTheRelayVouchesOnlyForTheDeclaredFile: the supervisor's gate tells the relay whether a start's image is the
// server's declared file. For another file at the command's name the relay is not even asked, so the start is refused
// and the shim's one start stays unspent; a server the relay does not carry is not gated either way (ADR 0126,
// amendment 2026-12-22 (8)).
func TestTheRelayVouchesOnlyForTheDeclaredFile(t *testing.T) {
	relay := &gateRelay{fakeLoopback: fakeLoopback{name: "mcp"}}
	gate := (&runner{deps: Deps{Extra: []source.Source{relay}}}).mcpRelayedGate()
	if gate == nil {
		t.Fatal("no gate for a run with a relay")
	}
	if gate("files", 40, false) || relay.asked != 0 {
		t.Fatalf("a start whose image is not the declared file: vouched for, or the relay was asked (%d times)", relay.asked)
	}
	if !gate("files", 40, true) || relay.asked != 1 {
		t.Fatalf("the declared file's start was not the relay's to vouch for (asked %d times)", relay.asked)
	}
	if !gate("other", 40, false) || relay.asked != 1 {
		t.Fatalf("a server the relay does not carry was gated (asked %d times)", relay.asked)
	}
}
