// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"net/netip"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestEvaluateOwnServers: net.own_servers admits a TCP bind to a loopback address or to all addresses, on any port, at
// tier landlock alone; another address of the machine, UDP and every other tier are answered as without it, and a
// connect to a loopback address no entry names stays refused, since only the run knows who listens there (ADR 0206).
func TestEvaluateOwnServers(t *testing.T) {
	declared := []agent.ListenRule{{Raw: "tcp://192.0.2.7:80", Proto: agent.ProtoTCP, Address: netip.MustParseAddr("192.0.2.7"), Port: 80}}
	for _, c := range []struct {
		a    agent.Action
		own  bool
		rule string // the rule when own is false
	}{
		{agent.Action{Host: "127.0.0.1", Port: 3000}, true, ""},
		{agent.Action{Host: "127.0.0.9"}, true, ""},
		{agent.Action{Host: "::1", Port: 3000}, true, ""},
		{agent.Action{Host: "::ffff:127.0.0.1", Port: 3000}, true, ""},
		{agent.Action{Host: "0.0.0.0", Port: 3000}, true, ""},
		{agent.Action{Host: "::"}, true, ""},
		{agent.Action{Host: "192.0.2.7", Port: 80}, false, "net.listen[tcp://192.0.2.7:80]"},
		{agent.Action{Host: "192.0.2.7", Port: 81}, false, agent.UnmatchedRule},
		{agent.Action{Host: "127.0.0.1", Port: 3000, Proto: agent.ProtoUDP}, false, agent.UnmatchedRule},
	} {
		c.a.Kind = agent.ActionNetBind
		for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
			want := agent.EvalResult{Verdict: agent.VerdictRefused, Rule: agent.UnmatchedRule}
			switch {
			case c.own && tier == backend.TierLandlock:
				want = agent.EvalResult{Verdict: agent.VerdictAllow, Rule: agent.OwnServersRule}
			case c.rule != "" && c.rule != agent.UnmatchedRule:
				want = agent.EvalResult{Verdict: agent.VerdictAllow, Rule: c.rule}
			}
			got := Evaluate(&agent.RuleTable{Listen: declared, OwnServers: true}, c.a, tier)
			if got.Verdict != want.Verdict || got.Rule != want.Rule {
				t.Errorf("%s %+v: %+v, want %s %s", tier, c.a, got, want.Verdict, want.Rule)
			}
		}
	}
	only := &agent.RuleTable{OwnServers: true, Contract: &agent.Contract{Net: &agent.NetSection{OwnServers: true}}}
	if got := Evaluate(only, agent.Action{Kind: agent.ActionNetBind, Host: "192.0.2.7", Port: 80}, backend.TierLandlock); got.Verdict != agent.VerdictRefused {
		t.Errorf("another address of the machine with no net.listen list: %+v, want refused as the run refuses it", got)
	}
	if got := Evaluate(only, agent.Action{Kind: agent.ActionNetConnect, Host: "127.0.0.1", Port: 3000}, backend.TierLandlock); got.Verdict != agent.VerdictRefused || got.Rule != agent.UnmatchedRule {
		t.Errorf("a connect to a loopback address no entry names: %+v, want refused", got)
	}
}

func TestEvaluateListenerBinds(t *testing.T) {
	rt := &agent.RuleTable{Listen: []agent.ListenRule{
		{Raw: "tcp://0.0.0.0:8080", Proto: agent.ProtoTCP, Address: netip.MustParseAddr("0.0.0.0"), Port: 8080},
		{Raw: "udp://[::1]:0", Proto: agent.ProtoUDP, Address: netip.IPv6Loopback()},
		{Raw: "unix:/work/server", Proto: agent.ProtoUnix, UnixPath: "/work/server"},
		{Raw: "unix:@server", Proto: agent.ProtoUnix, UnixPath: "server", Abstract: true},
	}, FS: []agent.FSRule{{Kind: agent.FSWrite, Path: "/work", Raw: "/work", Access: agent.AccessWriteSet}}}
	for _, c := range []struct {
		a    agent.Action
		want agent.Verdict
		rule string
	}{
		{agent.Action{Host: "127.0.0.1", Port: 8080}, agent.VerdictAllow, "net.listen[tcp://0.0.0.0:8080]"},
		{agent.Action{Host: "::ffff:127.0.0.1", Port: 8080}, agent.VerdictAllow, "net.listen[tcp://0.0.0.0:8080]"},
		{agent.Action{Host: "::1", Port: 8080}, agent.VerdictRefused, agent.UnmatchedRule},
		{agent.Action{Host: "127.0.0.1", Port: 8080, Proto: agent.ProtoUDP}, agent.VerdictRefused, agent.UnmatchedRule},
		{agent.Action{Host: "[::1]", Proto: agent.ProtoUDP}, agent.VerdictAllow, "net.listen[udp://[::1]:0]"},
		{agent.Action{Host: "::1", Port: 1, Proto: agent.ProtoUDP}, agent.VerdictRefused, agent.UnmatchedRule},
		{agent.Action{Host: "example.com", Port: 8080}, agent.VerdictRefused, agent.InvalidActionRule},
		{agent.Action{Host: "127.0.0.1", Port: 65536}, agent.VerdictRefused, agent.InvalidActionRule},
		{agent.Action{Proto: agent.ProtoUnix, Path: "/work/server"}, agent.VerdictAllow, "net.listen[unix:/work/server]"},
		{agent.Action{Proto: agent.ProtoUnix, Path: "/work/other"}, agent.VerdictRefused, agent.UnmatchedRule},
		{agent.Action{Proto: agent.ProtoUnix, Path: "@server"}, agent.VerdictAllow, "net.listen[unix:@server]"},
		{agent.Action{Proto: agent.ProtoUnix, Path: "@@server"}, agent.VerdictRefused, agent.UnmatchedRule},
	} {
		c.a.Kind = agent.ActionNetBind
		for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
			got := NewEvaluator(rt).Evaluate(c.a, tier)
			if got.Verdict != c.want || got.Rule != c.rule {
				t.Errorf("%s %+v: %+v, want %s %s", tier, c.a, got, c.want, c.rule)
			}
		}
	}
	// A declared pathname listener never invents the missing filesystem grant.
	rt.Listen[2].UnixPath = "/elsewhere/server"
	a := agent.Action{Kind: agent.ActionNetBind, Proto: agent.ProtoUnix, Path: "/elsewhere/server"}
	if got := Evaluate(rt, a, backend.TierLandlock); got.Verdict != agent.VerdictRefused || got.Rule != agent.UnmatchedRule {
		t.Fatalf("pathname without filesystem floor: %+v", got)
	}
	for _, rules := range [][]agent.ListenRule{nil, {}} {
		rt.Listen = rules
		a = agent.Action{Kind: agent.ActionNetBind, Host: "127.0.0.1", Port: 1234}
		got := Evaluate(rt, a, backend.TierLandlock)
		if (got.Verdict == agent.VerdictAllow) != (rules == nil) {
			t.Errorf("nil versus empty listener list: %+v", got)
		}
	}
}
