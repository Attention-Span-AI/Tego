// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"cmp"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// The tests describe a source tree with every tier, whichever edition they run in.
func init() {
	backend.RebuildAdvice = cmp.Or(backend.RebuildAdvice, "use a tego built with the BPF objects")
}

const head = "fs:\n  write: [./out/]\n"

func TestWritesAreTheCoresAndAskedOnlyWhereTheQuestionIsPut(t *testing.T) {
	w := newWorld(t)
	base := w.compile(t, "landlock", head+"  ask: [./askme/]\n")

	// an ask scope asks about what it covers
	f := w.fact(t, base, w.compile(t, "landlock", head), "fs.ask", "./askme/")
	sideIs(t, "ask scope", f.Before, agentdiff.Asks, "fs.ask[./askme/]")
	sideIs(t, "ask scope removed", f.After, agentdiff.Refuses, "")

	// a write entry removed beside an ask scope is a refusal, never a question (a scope elsewhere asks nothing here)
	f = w.fact(t, base, w.compile(t, "landlock", "fs:\n  ask: [./askme/]\n"), "fs.write", "./out/")
	sideIs(t, "write entry", f.Before, agentdiff.Allows, "fs.write[./out/]")
	sideIs(t, "write entry removed", f.After, agentdiff.Refuses, "")

	// an approval never grants what a deny_read above names, enforced or not
	under := w.compile(t, "landlock", head+"  deny_read: [./askme/]\n  ask: [./askme/sec/]\n")
	f = w.fact(t, nil, under, "fs.ask", "./askme/sec/")
	sideIs(t, "ask under a deny_read", f.After, agentdiff.Refuses, "fs.deny_read[./askme/]")

	// a deny_write beneath an ask scope is a place: asked before, refused after
	denied := w.compile(t, "landlock", head+"  ask: [./askme/]\n  deny_write: [./askme/sec/]\n")
	f = w.fact(t, base, denied, "fs.deny_write", "./askme/sec/")
	if f.At != w.at("askme/sec") {
		t.Fatalf("deny_write beneath an ask scope has no place: %+v", f)
	}
	sideIs(t, "deny_write added", f.Before, agentdiff.Asks, "")
	sideIs(t, "deny_write added", f.After, agentdiff.Refuses, "fs.deny_write[./askme/sec/]")

	// a deny_read beneath the scope, which the core does not read for a write, takes the question away
	nested := w.compile(t, "landlock", head+"  ask: [./askme/]\n  deny_read: [./askme/sec/]\n")
	sideIs(t, "ask above a deny_read", SideAt(nested, agentdiff.OpWrite, w.at("askme/sec/x"), true), agentdiff.Refuses, "fs.deny_read[./askme/sec/]")
	sideIs(t, "ask beside a deny_read", SideAt(nested, agentdiff.OpWrite, w.at("askme/other"), true), agentdiff.Asks, "fs.ask[./askme/]")

	// a refusal under another rule is that rule's, whatever scope covers the place
	keep := *base
	keep.DenyWrite = []agent.FSRule{{Kind: agent.FSDenyWrite, Path: w.at("askme/keep"), Raw: "./askme/keep/"}}
	sideIs(t, "deny_write inside a scope", SideAt(&keep, agentdiff.OpWrite, w.at("askme/keep/f"), true), agentdiff.Refuses, "fs.deny_write[./askme/keep/]")
}

func TestAskedWritesAreUnknownWhereAFloorIsNotRead(t *testing.T) {
	w := newWorld(t)
	rt := w.compile(t, "landlock", head+"  ask: [./askme/]\n")
	at := w.at("askme/f")

	g := *rt
	g.Gate = &gate.Policy{}
	sideIs(t, "a gate", SideAt(&g, agentdiff.OpWrite, at, true), agentdiff.Unknown, "")

	o := *rt
	o.RootOnlyPlaces = []agent.RootOnlyPlace{{Dir: w.at("askme"), OwnerUID: new(uint32)}}
	sideIs(t, "another user's folder", SideAt(&o, agentdiff.OpWrite, at, true), agentdiff.Unknown, "")

	sideIs(t, "no floor", SideAt(rt, agentdiff.OpWrite, at, true), agentdiff.Asks, "fs.ask[./askme/]")

	// another terminal is refused whatever scope covers it
	tty := *rt
	tty.FSAsk = append(slices.Clone(rt.FSAsk), agent.FSRule{Kind: agent.FSAsk, Path: "/dev/pts", Raw: "/dev/pts/"})
	if got := SideAt(&tty, agentdiff.OpWrite, "/dev/pts/7", true); got.Verdict != agentdiff.Refuses || got.By != agent.BuiltinOtherTTY {
		t.Errorf("another terminal beneath an ask scope: %+v, want refuses by %s", got, agent.BuiltinOtherTTY)
	}

	// the same, where a write entry grants the terminals: another terminal is refused under its own rule, read or written
	wide := *rt
	wide.FS = append(slices.Clone(rt.FS), agent.FSRule{Kind: agent.FSWrite, Path: "/dev/pts", Raw: "/dev/pts/"})
	for _, op := range []agentdiff.Op{agentdiff.OpRead, agentdiff.OpWrite} {
		if got := SideAt(&wide, op, "/dev/pts/7", true); got.Verdict != agentdiff.Refuses || got.By != agent.BuiltinOtherTTY {
			t.Errorf("another terminal under a write entry, %s: %+v, want refuses by %s", op, got, agent.BuiltinOtherTTY)
		}
	}

	held := w.compile(t, "landlock", head+"  ask: [./askme/]\n  reads: held\n")
	sideIs(t, "held reads: the identity floor cannot be read", SideAt(held, agentdiff.OpWrite, at, true), agentdiff.Unknown, "")
	sideIs(t, "held reads: a name the floor refuses", SideAt(held, agentdiff.OpWrite, w.at("askme/.env"), true), agentdiff.Refuses, "")

	for _, tier := range []string{"cgroup", "bpflsm"} {
		r := w.compile(t, tier, head+"  ask: [./askme/]\n")
		sideIs(t, tier+": an ask scope is answered by tier 1's supervisor", SideAt(r, agentdiff.OpWrite, at, true), agentdiff.Unknown, "")
		sideIs(t, tier+": a write outside every entry", SideAt(r, agentdiff.OpWrite, w.at("elsewhere/f"), true), agentdiff.Refuses, "")
		sideIs(t, tier+": a write entry", SideAt(r, agentdiff.OpWrite, w.at("out/f"), true), agentdiff.Allows, "")
	}
}

func TestConnectsAreTheCoresAndAskedOnlyWhereARowCoversThem(t *testing.T) {
	w := newWorld(t)
	two := w.compile(t, "landlock", head+"net:\n  allow: [192.0.2.1:443]\n  ask: [192.0.2.4:443]\n")
	one := w.compile(t, "landlock", head+"net:\n  allow: [192.0.2.9:443]\n  ask: [192.0.2.4:443]\n")

	f := w.fact(t, two, one, "net.allow", "192.0.2.1:443")
	sideIs(t, "allowed", f.Before, agentdiff.Allows, "")
	// an address no ask row covers is refused, whatever other ask rows the table holds
	sideIs(t, "another address is not asked", f.After, agentdiff.Refuses, "")

	f = w.fact(t, one, two, "net.ask", "192.0.2.4:443")
	sideIs(t, "asked", f.Before, agentdiff.Asks, "net[192.0.2.4:443]")
	sideIs(t, "asked", f.After, agentdiff.Asks, "net[192.0.2.4:443]")

	g := *two
	g.Gate = &gate.Policy{}
	sideIs(t, "a gate", SideAt(&g, agentdiff.OpConnect, "192.0.2.4:443", true), agentdiff.Unknown, "")
	a := *two
	a.AskConfig = nil
	sideIs(t, "no approval configuration", SideAt(&a, agentdiff.OpConnect, "192.0.2.4:443", true), agentdiff.Unknown, "")

	// a refusing row decides before an ask row beside it
	row := *one
	row.Net = append(slices.Clone(one.Net), agent.NetRule{Raw: "192.0.2.4:443", Port: 443, Proto: "tcp", Verdict: agent.VerdictRefused, IPs: []netip.Addr{netip.MustParseAddr("192.0.2.4")}, Static: true})
	sideIs(t, "refusing row beside an ask row", SideAt(&row, agentdiff.OpConnect, "192.0.2.4:443", true), agentdiff.Refuses, "")

	// an ask row of another protocol covers no tcp connect
	udpAsk := w.compile(t, "landlock", head+"net:\n  allow: [192.0.2.1:443]\n  ask: [udp://192.0.2.4:443]\n")
	sideIs(t, "udp ask row, tcp connect", SideAt(udpAsk, agentdiff.OpConnect, "192.0.2.4:443", true), agentdiff.Refuses, "")

	// a host entry that resolved to no address could stand for a literal address on its port
	host := w.compile(t, "landlock", head+"net:\n  allow: [unresolved.example.test:443]\n")
	sideIs(t, "a literal address beside an unresolved host", SideAt(host, agentdiff.OpConnect, "192.0.2.7:443", true), agentdiff.Unknown, "")
	sideIs(t, "another port", SideAt(host, agentdiff.OpConnect, "192.0.2.7:80", true), agentdiff.Refuses, "")

	// a udp entry names no tcp place
	udp := w.compile(t, "landlock", head+"net:\n  allow: [udp://192.0.2.5:53]\n")
	got := Facts(nil, udp, []agentdiff.Entry{{Key: "net.allow", Spelling: "udp://192.0.2.5:53"}}, both)
	if len(got) != 1 || got[0].At != "" || got[0].After.Verdict != agentdiff.Unknown || !strings.Contains(got[0].After.Why, "not a tcp entry") {
		t.Errorf("a udp entry: %+v", got)
	}
	// a range is no one place
	cidr := w.compile(t, "landlock", head+"net:\n  allow: [192.0.2.0/28:443]\n")
	got = Facts(nil, cidr, []agentdiff.Entry{{Key: "net.allow", Spelling: "192.0.2.0/28:443"}}, both)
	if len(got) != 1 || got[0].At != "" || got[0].After.Verdict != agentdiff.Unknown {
		t.Errorf("a range: %+v", got)
	}
}

func TestProgramsAreTheCoresAndCommandRulesDecideByArguments(t *testing.T) {
	w := newWorld(t)
	plain := w.compile(t, "landlock", head+"exec:\n  allow: [sh, cat]\n")
	none := w.compile(t, "landlock", head+"exec:\n  allow: [sh]\n")
	f := w.fact(t, plain, none, "exec.allow", "cat")
	cat := f.At
	sideIs(t, "allowed", f.Before, agentdiff.Allows, "")
	sideIs(t, "removed", f.After, agentdiff.Refuses, "")

	// a program that is itself a refused file by its declared spelling is refused, as the core says
	denied := w.compile(t, "landlock", head+"  deny_read: ["+cat+"]\nexec:\n  allow: [sh, cat]\n")
	sideIs(t, "a program under a refusal of reads", SideAt(denied, agentdiff.OpRun, cat, true), agentdiff.Refuses, "")

	// command rules decide by arguments: what the image rows refuse is refused, what they admit is unknown
	cmd := w.compile(t, "landlock", head+"exec:\n  allow: [sh, cat]\n  deny: [cat -n]\n")
	sideIs(t, "admitted under command rules", SideAt(cmd, agentdiff.OpRun, cat, true), agentdiff.Unknown, "")
	sideIs(t, "refused by the image rows under command rules", SideAt(cmd, agentdiff.OpRun, "/usr/bin/ls", true), agentdiff.Refuses, "")

	// a bare name is not taken for a program of another directory with the same name
	other := w.compile(t, "landlock", head+"exec:\n  allow: [sh, "+w.at("bin/cat")+"]\n")
	got := Facts(plain, other, []agentdiff.Entry{{Key: "exec.allow", Spelling: "cat"}}, both)
	if len(got) != 1 || got[0].At != cat {
		t.Errorf("a bare name takes another directory's row for its own: %+v", got)
	}
	sideIs(t, "the bare name's place after it is removed", got[0].After, agentdiff.Refuses, "")
}

func TestReadsAreTheCoresAtEveryTier(t *testing.T) {
	w := newWorld(t)
	for _, tier := range []string{"landlock", "cgroup", "bpflsm"} {
		base := w.compile(t, tier, head)
		deny := w.compile(t, tier, head+"  deny_read: [./secret/]\n")
		f := w.fact(t, base, deny, "fs.deny_read", "./secret/")
		sideIs(t, tier+" read before", f.Before, agentdiff.Allows, "")
		sideIs(t, tier+" read after", f.After, agentdiff.Refuses, "fs.deny_read[./secret/]")
	}
	// ask_read asks at tier 1, where its holder is
	ask := w.compile(t, "landlock", head+"  ask_read: [./docs/]\n")
	f := w.fact(t, nil, ask, "fs.ask_read", "./docs/")
	sideIs(t, "ask_read", f.After, agentdiff.Asks, "fs.ask_read[./docs/]")
	// a root tier compiles no ask_read row: a table that holds one reads it as the deny_read it is
	root := w.compile(t, "cgroup", head)
	root.FS = append(root.FS, agent.FSRule{Kind: agent.FSDenyRead, Path: w.at("docs"), Raw: "./docs/", AskRead: true})
	sideIs(t, "ask_read at a root tier", SideAt(root, agentdiff.OpRead, w.at("docs/f"), true), agentdiff.Refuses, "")
	// the held-read floor: a deny_read beneath a write entry is a read the run holds, answered by the core
	held := w.compile(t, "landlock", head+"  deny_read: [./out/secret/]\n  reads: held\n")
	sideIs(t, "a held read under the floor", SideAt(held, agentdiff.OpRead, w.at("out/secret/f"), true), agentdiff.Refuses, "")
}

func TestATableTheFactsDoNotReadAndAMissingOneAreUnknown(t *testing.T) {
	w := newWorld(t)
	sideIs(t, "nil", SideAt(nil, agentdiff.OpRead, "/p", true), agentdiff.Unknown, "")
	obs := *w.compile(t, "landlock", head)
	obs.Tier = "observe"
	sideIs(t, "observe", SideAt(&obs, agentdiff.OpRead, w.at("out"), true), agentdiff.Unknown, "")
	got := Facts(nil, nil, []agentdiff.Entry{{Key: "fs.write", Spelling: "./out/"}, {Key: "fs.nothing", Spelling: "x"}}, both)
	if len(got) != 2 || got[0].Before.Verdict != agentdiff.Unknown || got[1].After.Verdict != agentdiff.Unknown {
		t.Errorf("no tables, a list the facts do not read: %+v", got)
	}
}

func TestAskedWritesStopAtProtectedConfigurationBeneathAScope(t *testing.T) {
	w := newWorld(t)
	if err := os.MkdirAll(w.at("askme/.claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	rt := w.compile(t, "landlock", head+"  ask: [./askme/]\n")
	sideIs(t, "inside .claude beneath the scope", SideAt(rt, agentdiff.OpWrite, w.at("askme/.claude/settings.json"), true), agentdiff.Refuses, "")
	if got := SideAt(rt, agentdiff.OpWrite, w.at("askme/.claude/settings.json"), true); !strings.HasPrefix(got.By, "fs.deny_write[") {
		t.Errorf("protected configuration is refused under its own rule: %+v", got)
	}
	sideIs(t, "beside it", SideAt(rt, agentdiff.OpWrite, w.at("askme/f"), true), agentdiff.Asks, "fs.ask[./askme/]")
}

// A fence entry of an Adjustable contract is what the run refuses at start until the operator lifts or grants it. The
// core names it after the entry and calls it allowed; a fact never reads it as a grant.
func TestAFenceEntryIsNeverReadAsAGrant(t *testing.T) {
	w := newWorld(t)
	fence := "live:\n  mode: adjustable\n  fence:\n    read: [secret]\n    net: [\"192.0.2.40:443\"]\n"
	body := head + "  deny_read: [./secret/]\nexec:\n  allow: [sh]\nnet:\n  allow: [192.0.2.1:443]\n  ask: [\"192.0.2.40:443\"]\n"
	entries := []agentdiff.Entry{{Key: "fs.deny_read", Spelling: "./secret/"}, {Key: "net.ask", Spelling: "192.0.2.40:443"}}
	// tier 1 keeps Adjustable off: a contract with a fence compiles there to no table, so no fact is read from one
	if _, err := w.tryCompile("landlock", body+fence); err == nil || !strings.Contains(err.Error(), "live.mode: adjustable needs tier cgroup or bpflsm") {
		t.Errorf("a fence at landlock: %v, want the compile to refuse it", err)
	}
	for _, tier := range []string{"cgroup", "bpflsm"} {
		t.Run(tier, func(t *testing.T) {
			locked, adj := w.compile(t, tier, body), w.compile(t, tier, body+fence)
			if !adj.Adjustable() {
				t.Fatal("the contract with a fence is not adjustable")
			}
			for _, f := range Facts(locked, adj, entries, both) {
				for side, s := range map[string]agentdiff.Side{"before (locked)": f.Before, "after (adjustable)": f.After} {
					if s.Verdict == agentdiff.Allows {
						t.Errorf("%s %s at %s: %+v reads as a grant", f.Entry.Key, side, f.At, s)
					}
				}
				if strings.HasPrefix(f.After.By, fencePrefix) && (f.After.Verdict != agentdiff.Refuses || !strings.Contains(f.After.Why, "until the fence entry is lifted")) {
					t.Errorf("%s: a fence entry reads %+v, not a refusal until it is lifted", f.Entry.Key, f.After)
				}
			}
		})
	}
	// the name is the core's: a rename there would leave the fence unread
	if r := agent.LiveFenceRule(agent.LiveKindRead, "x"); !strings.HasPrefix(r, fencePrefix) {
		t.Errorf("a fence rule is named %q, which does not start with %q", r, fencePrefix)
	}
}

// The core answers at one tier, and a contract's tiers do not agree: a write beneath a write entry and above a
// deny_read is refused where the root tiers enforce the deny_read on the open, and allowed at tier 1, whose ruleset
// leaves the deny_read out. A fact is read at the tier of the table it is about.
func TestAFactIsReadAtTheTierOfItsTable(t *testing.T) {
	w := newWorld(t)
	body := head + "  deny_read: [./out/secret/]\n"
	at := w.at("out/secret")
	for _, c := range []struct {
		tier string
		want agentdiff.Verdict
	}{{"landlock", agentdiff.Allows}, {"cgroup", agentdiff.Refuses}, {"bpflsm", agentdiff.Refuses}} {
		sideIs(t, c.tier, SideAt(w.compile(t, c.tier, body), agentdiff.OpWrite, at, true), c.want, "")
	}
}

// A table that is not the run's own gives no verdict, whatever its rows say; the places are still found.
func TestATableThatIsNotTheRunsOwnIsUnknownEverywhere(t *testing.T) {
	w := newWorld(t)
	old, now := w.compile(t, "bpflsm", head), w.compile(t, "bpflsm", head+"  deny_read: [./secret/]\n")
	e := []agentdiff.Entry{{Key: "fs.deny_read", Spelling: "./secret/"}}
	for _, c := range []struct {
		own                     OwnTier
		beforeKnown, afterKnown bool
	}{{OwnTier{}, false, false}, {OwnTier{Before: true}, true, false}, {OwnTier{After: true}, false, true}, {both, true, true}} {
		got := Facts(old, now, e, c.own)
		if len(got) != 1 || got[0].At != w.at("secret") {
			t.Fatalf("%+v: %+v, want one fact at the entry's place", c.own, got)
		}
		for side, k := range map[string]struct {
			s     agentdiff.Side
			known bool
		}{"before": {got[0].Before, c.beforeKnown}, "after": {got[0].After, c.afterKnown}} {
			if (k.s.Verdict != agentdiff.Unknown) != k.known || (!k.known && k.s.Why != tierUnknown) {
				t.Errorf("%+v %s: %+v, known = %v", c.own, side, k.s, k.known)
			}
		}
	}
}
