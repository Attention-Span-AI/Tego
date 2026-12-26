// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// These tests hold the reading of the rows one choice at a time: which rows name an entry's places, how many places
// are read, what a place is spelled like, and which row of several wins.

func placesOf(t *testing.T, rt *agent.RuleTable, key, spelling string) []string {
	t.Helper()
	var at []string
	for _, f := range Facts(nil, rt, []agentdiff.Entry{{Key: key, Spelling: spelling}}, both) {
		if f.At != "" {
			at = append(at, f.At)
		}
	}
	return at
}

func TestAnEntrysPlacesAreTheRowsItCompiledTo(t *testing.T) {
	w := newWorld(t)
	rt := w.compile(t, "landlock", head+"exec:\n  allow: [sh]\n")
	out := w.at("out")

	// a built-in row spelled alike is not the entry's
	b := *rt
	b.FS = append(slices.Clone(rt.FS), agent.FSRule{Kind: agent.FSWrite, Path: w.at("builtin"), Raw: "./out/", BuiltIn: true})
	if got := placesOf(t, &b, "fs.write", "./out/"); !slices.Equal(got, []string{out}) {
		t.Errorf("a built-in row spelled like the entry: places %v, want only %v", got, out)
	}
	// a row of another list spelled alike is not the entry's
	k := *rt
	k.FS = append(slices.Clone(rt.FS), agent.FSRule{Kind: agent.FSDenyRead, Path: w.at("other"), Raw: "./out/"})
	if got := placesOf(t, &k, "fs.write", "./out/"); !slices.Equal(got, []string{out}) {
		t.Errorf("a deny_read row spelled like a write entry: places %v, want only %v", got, out)
	}
	if got := placesOf(t, &k, "fs.deny_read", "./out/"); !slices.Equal(got, []string{w.at("other")}) {
		t.Errorf("the deny_read entry's own place: %v, want only %v", got, w.at("other"))
	}
	// a built-in deny_write row spelled alike is not the entry's
	d := *rt
	d.DenyWrite = append(slices.Clone(rt.DenyWrite), agent.FSRule{Kind: agent.FSDenyWrite, Path: w.at("builtin"), Raw: "./keep/", BuiltIn: true},
		agent.FSRule{Kind: agent.FSDenyWrite, Path: w.at("out/keep"), Raw: "./keep/"})
	if got := placesOf(t, &d, "fs.deny_write", "./keep/"); !slices.Equal(got, []string{w.at("out/keep")}) {
		t.Errorf("a built-in deny_write row spelled like the entry: places %v, want only %v", got, w.at("out/keep"))
	}
	// an exec row another list compiled (a fence entry's program, a command rule's) is not an exec.allow entry's
	x := *rt
	x.Exec = append(slices.Clone(rt.Exec), agent.ExecRule{Path: "/usr/bin/zz", Raw: "zz", Source: "live.fence.exec"},
		agent.ExecRule{Path: "/usr/bin/zy", Raw: "zy", Source: "exec.allow,exec.ask"})
	if got := placesOf(t, &x, "exec.allow", "zz"); len(got) != 0 {
		t.Errorf("a fence entry's program row is an exec.allow entry's place: %v", got)
	}
	if got := placesOf(t, &x, "exec.allow", "zy"); !slices.Equal(got, []string{"/usr/bin/zy"}) {
		t.Errorf("a row several lists share is an exec.allow entry's place: %v, want /usr/bin/zy", got)
	}
}

// A pattern compiles to one row per file it matched: eight places are read, one more is no place at all.
func TestAtMostEightPlacesAreReadAndNineAreNone(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		rows int
		want int
	}{{1, 1}, {maxPlaces, maxPlaces}, {maxPlaces + 1, 0}} {
		rt := w.compile(t, "landlock", head+"  ask: [./askme/]\n")
		for i := 0; i < c.rows; i++ {
			rt.FSAsk = append(rt.FSAsk, agent.FSRule{Kind: agent.FSAsk, Path: w.at("askme/p" + strconv.Itoa(i)), Raw: "./many/"})
		}
		got := Facts(nil, rt, []agentdiff.Entry{{Key: "fs.ask", Spelling: "./many/"}}, both)
		places := 0
		for _, f := range got {
			if f.At != "" {
				places++
			}
		}
		if places != c.want || len(got) != max(1, c.want) {
			t.Errorf("%d rows: %d places in %d facts, want %d places", c.rows, places, len(got), c.want)
		}
		if c.want == 0 && (len(got) != 1 || !strings.Contains(got[0].After.Why, "more than the 8 read here")) {
			t.Errorf("%d rows: %+v, want one fact that says more than the 8 places read here", c.rows, got)
		}
	}
}

func TestAnAddressIsReadAsTheRunReadsIt(t *testing.T) {
	w := newWorld(t)
	// an IPv6 address is a place spelled with brackets, and the bracketed spelling reaches the core as the address
	v6 := w.compile(t, "landlock", head+"net:\n  allow: [\"[2001:db8::1]:443\"]\n  ask: [\"[2001:db8::2]:443\"]\n")
	got := Facts(nil, v6, []agentdiff.Entry{{Key: "net.allow", Spelling: "[2001:db8::1]:443"}, {Key: "net.ask", Spelling: "[2001:db8::2]:443"}}, both)
	if len(got) != 2 {
		t.Fatalf("two ipv6 entries: %+v", got)
	}
	sideIs(t, "an allowed ipv6 address", got[0].After, agentdiff.Allows, "")
	sideIs(t, "an asked ipv6 address", got[1].After, agentdiff.Asks, "")
	if got[0].At != "[2001:db8::1]:443" {
		t.Errorf("the place of an ipv6 entry: %q", got[0].At)
	}

	// a range of addresses asks about an address in it, spelled as an IPv4-mapped IPv6 address too
	cidr := w.compile(t, "landlock", head+"net:\n  ask: [192.0.2.0/28:443]\n")
	sideIs(t, "inside the range", SideAt(cidr, agentdiff.OpConnect, "192.0.2.4:443", true), agentdiff.Asks, "")
	sideIs(t, "inside the range, mapped", SideAt(cidr, agentdiff.OpConnect, "[::ffff:192.0.2.4]:443", true), agentdiff.Asks, "")
	sideIs(t, "outside the range", SideAt(cidr, agentdiff.OpConnect, "192.0.2.99:443", true), agentdiff.Refuses, "")

	// beside a model on the same port the run still asks about what net.ask names, and keeps the port from the rest
	model := w.compile(t, "landlock", head+"capture: forwarder\nmodels:\n  - {provider: anthropic, host: model.example.test, port: 443}\nnet:\n  ask: [192.0.2.0/28:443]\n")
	sideIs(t, "asked on the model's port", SideAt(model, agentdiff.OpConnect, "192.0.2.4:443", true), agentdiff.Asks, "net[192.0.2.0/28:443]")
	sideIs(t, "not named on the model's port", SideAt(model, agentdiff.OpConnect, "192.0.2.99:443", true), agentdiff.Refuses, "models.port[model.example.test:443]")

	// an ask row that names a host and holds the addresses it resolved to asks about each of them
	byIP := *w.compile(t, "landlock", head+"net:\n  allow: [192.0.2.1:443]\n  ask: [192.0.2.7:443]\n")
	byIP.NetAsk = append(slices.Clone(byIP.NetAsk), agent.NetRule{Raw: "svc.example.test:443", Host: "svc.example.test", Port: 443, Proto: "tcp",
		IPs: []netip.Addr{netip.MustParseAddr("192.0.2.4")}})
	sideIs(t, "an address a host resolved to", SideAt(&byIP, agentdiff.OpConnect, "192.0.2.4:443", true), agentdiff.Asks, "")
	sideIs(t, "another address", SideAt(&byIP, agentdiff.OpConnect, "192.0.2.5:443", true), agentdiff.Refuses, "")
	// the addresses a row holds may be IPv4-mapped IPv6 ones: they are the IPv4 addresses they map
	byIP.NetAsk = append(slices.Clone(byIP.NetAsk), agent.NetRule{Raw: "mapped.example.test:443", Host: "mapped.example.test", Port: 443, Proto: "tcp",
		IPs: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.9")}})
	sideIs(t, "an address a row holds IPv4-mapped", SideAt(&byIP, agentdiff.OpConnect, "192.0.2.9:443", true), agentdiff.Asks, "")
}

// Of the ask scopes that cover a place the one with the longest path is the question's, and a deny_read named only
// by the path it was declared at, which resolves elsewhere, still takes the question away.
func TestAskedWritesNameTheNearestScopeAndStopAtADeclaredDenyRead(t *testing.T) {
	w := newWorld(t)
	nested := w.compile(t, "landlock", head+"  ask: [./askme/, ./askme/sec/]\n")
	sideIs(t, "the inner scope", SideAt(nested, agentdiff.OpWrite, w.at("askme/sec/f"), true), agentdiff.Asks, "fs.ask[./askme/sec/]")
	sideIs(t, "the outer scope", SideAt(nested, agentdiff.OpWrite, w.at("askme/g"), true), agentdiff.Asks, "fs.ask[./askme/]")

	if err := os.MkdirAll(w.at("elsewhere"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(w.at("elsewhere"), w.at("askme/link")); err != nil {
		t.Fatal(err)
	}
	linked := w.compile(t, "landlock", head+"  ask: [./askme/]\n  deny_read: [./askme/link/]\n")
	sideIs(t, "beneath a deny_read declared by a link", SideAt(linked, agentdiff.OpWrite, w.at("askme/link/f"), true), agentdiff.Refuses, "fs.deny_read[./askme/link/]")
	sideIs(t, "beside it", SideAt(linked, agentdiff.OpWrite, w.at("askme/g"), true), agentdiff.Asks, "fs.ask[./askme/]")
}

// A place the core cannot decide, or that is not spelled host:port, is unknown and says so.
func TestAPlaceThatIsNoActionIsUnknown(t *testing.T) {
	w := newWorld(t)
	rt := w.compile(t, "landlock", head+"net:\n  allow: [192.0.2.1:443]\n")
	for op, at := range map[agentdiff.Op]string{agentdiff.OpRead: "", agentdiff.OpWrite: "", agentdiff.OpRun: ""} {
		if got := SideAt(rt, op, at, true); got.Verdict != agentdiff.Unknown || !strings.Contains(got.Why, "no action it can decide") {
			t.Errorf("%s of the empty path: %+v, want unknown, no action it can decide", op, got)
		}
	}
	for _, at := range []string{":443", "nohostport", "192.0.2.1:", "192.0.2.1:x"} {
		if got := SideAt(rt, agentdiff.OpConnect, at, true); got.Verdict != agentdiff.Unknown || !strings.Contains(got.Why, "is not host:port") {
			t.Errorf("connect to %q: %+v, want unknown, not host:port", at, got)
		}
	}
	sideIs(t, "a well-formed place", SideAt(rt, agentdiff.OpConnect, "192.0.2.1:443", true), agentdiff.Allows, "")
}
