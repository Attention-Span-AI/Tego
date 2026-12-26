// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestConnectToAnEarlierAddressOfARotatingName is the connect decision over a name whose answer rotates (R7, ADR
// 0176): a program that resolved the name before the set's last lookup connects to the address it got then. The
// connect is made and recorded under the name's entry, as one to the latest answer is; an earlier address in a
// class a host name never admits is refused under the entry's name, as a latest one is; an address no lookup
// answered is unmatched; and five minutes after the lookup that last answered it, so is the earlier address.
func TestConnectToAnEarlierAddressOfARotatingName(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	now := start
	lookup := &rebindResolver{}
	answer := func(at time.Duration, set *dns.Set, addrs ...string) {
		t.Helper()
		lookup.mu.Lock()
		lookup.addrs = lookup.addrs[:0]
		for _, a := range addrs {
			lookup.addrs = append(lookup.addrs, netip.MustParseAddr(a))
		}
		lookup.mu.Unlock()
		now = start.Add(at)
		if err := set.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	host := netRule("rotating.example:443", "rotating.example", 443, "93.184.216.34")
	host.Static, host.ResolvedAt = false, start
	rules := []agent.NetRule{host}
	set := dns.NewSet(rules, nil, dns.Options{Lookup: lookup, Now: func() time.Time { return now }})
	pol := testPolicy(rules, nil, nil)
	pol.Resolver = staticResolver{set: set}

	answer(time.Minute, set, "93.184.216.35", "169.254.169.254") // lookup N
	answer(2*time.Minute, set, "93.184.216.36")                  // lookup N+1

	const entry = "net[rotating.example:443]"
	check := func(name, dst, rule, host string, allowed bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			ap := netip.MustParseAddrPort(dst)
			resp, ev, f := connectOnce(t, pol, sockaddrIn4(ap.Addr().String(), ap.Port()))
			if allowed != (len(f.connects) == 1) {
				t.Fatalf("connect performed = %v, want %v", len(f.connects) == 1, allowed)
			}
			wantVerdict, wantReason := record.VerdictAllow, record.Reason("")
			if !allowed {
				wantVerdict, wantReason = record.VerdictRefused, record.ReasonNetNotAllowed
				if resp.Error != -int32(unix.EACCES) {
					t.Errorf("errno %d, want EACCES", resp.Error)
				}
			}
			if ev.Rule != rule || ev.Verdict != wantVerdict || ev.Reason != wantReason {
				t.Errorf("event %s/%s/%s, want %s/%s/%s", ev.Rule, ev.Verdict, ev.Reason, rule, wantVerdict, wantReason)
			}
			var p record.NetPayload
			if err := ev.DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			if p.Host != host || p.Dst != dst {
				t.Errorf("payload %+v, want host %q dst %s", p, host, dst)
			}
			if err := ev.Validate(); err != nil {
				t.Errorf("event does not validate: %v", err)
			}
		})
	}
	check("the latest answer", "93.184.216.36:443", entry, "rotating.example", true)
	check("the address lookup N answered", "93.184.216.35:443", entry, "rotating.example", true)
	check("the address compile answered", "93.184.216.34:443", entry, "rotating.example", true)
	check("an earlier address in a refused class", "169.254.169.254:443", agent.DeniedResolvedRule("rotating.example:443"), "rotating.example", false)
	check("an address no lookup answered", "93.184.216.37:443", ruleUnmatched, "", false)

	now = start.Add(time.Minute + dns.KeepEarlier) // five minutes after lookup N, with no lookup since N+1
	check("the address lookup N answered, past its time", "93.184.216.35:443", ruleUnmatched, "", false)
	check("the latest answer, later", "93.184.216.36:443", entry, "rotating.example", true)
}

// namesResolver answers each name with the addresses the test set for it last.
type namesResolver struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
}

func (r *namesResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]netip.Addr(nil), r.answers[host]...), nil
}

// rotatingEntry is a host entry on port 443 of verdict v, compiled at start with ip as its answer, which the set's
// lookups re-resolve; a raw "tcp://" entry is TCP's alone.
func rotatingEntry(raw, host string, v agent.Verdict, start time.Time, ip string) agent.NetRule {
	r := netRule(raw, host, 443, ip)
	r.Static, r.ResolvedAt, r.Verdict = false, start, v
	if strings.HasPrefix(raw, agent.ProtoTCP+"://") {
		r.Proto = agent.ProtoTCP
	}
	return r
}

// earlierFixture is a policy whose net.allow entries and net.ask scopes the test re-resolves on a clock it moves, so
// what a name answered before the last lookup is one of its earlier answers.
type earlierFixture struct {
	now    time.Time
	lookup *namesResolver
	allow  *dns.Set
	ask    *dns.Set // nil without net.ask scopes
	pol    *Policy
}

func newEarlierFixture(t *testing.T, start time.Time, allow, asks []agent.NetRule) *earlierFixture {
	t.Helper()
	e := &earlierFixture{now: start, lookup: &namesResolver{answers: map[string][]netip.Addr{}}}
	opts := dns.Options{Lookup: e.lookup, Now: func() time.Time { return e.now }}
	e.allow = dns.NewSet(allow, nil, opts)
	e.pol = testPolicy(allow, nil, nil)
	e.pol.Resolver = staticResolver{set: e.allow}
	if len(asks) > 0 {
		e.ask = dns.NewSet(asks, nil, opts)
		e.pol.Rules.Contract = &agent.Contract{Net: &agent.NetSection{}}
		e.pol.Rules.NetAsk = asks
		e.pol.Rules.AskConfig = &agent.AskConfig{Hold: agent.AskHoldConnect, Timeout: agent.Duration(time.Minute), MaxPending: 4}
	}
	return e
}

// lookupAt moves the clock to at and re-resolves every entry: each name in answers answers its address.
func (e *earlierFixture) lookupAt(t *testing.T, at time.Time, answers map[string]string) {
	t.Helper()
	e.lookup.mu.Lock()
	for host, a := range answers {
		e.lookup.answers[host] = []netip.Addr{netip.MustParseAddr(a)}
	}
	e.lookup.mu.Unlock()
	e.now = at
	for _, s := range []*dns.Set{e.allow, e.ask} {
		if s == nil {
			continue
		}
		if err := s.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

// earlierConnect is what one TCP connect through an earlierFixture did: how often a person was asked, whether the
// connect was made, and its net line.
type earlierConnect struct {
	asked     int
	connected bool
	line      *record.Event
}

// connect drives one TCP connect to dst under the live blocks given (nil: none); a person asked approves it.
func (e *earlierFixture) connect(t *testing.T, dst string, blocks *liveblock.Set) earlierConnect {
	t.Helper()
	const addr = 0x40000
	ap := netip.MustParseAddrPort(dst)
	f := newFake()
	f.put(addr, sockaddrIn4(ap.Addr().String(), ap.Port()))
	f.sockType, f.sockProto, f.sockDomain = unix.SOCK_STREAM, unix.IPPROTO_TCP, unix.AF_INET
	l, sink := newTestLoopOpts(t, f, e.pol, Options{LiveBlocks: func() *liveblock.Set { return blocks }})
	if e.ask != nil {
		l.askResolver = staticResolver{set: e.ask}
	}
	var c earlierConnect
	l.ask = func(context.Context, ask.Request) (ask.Decision, error) {
		c.asked++
		return ask.Decision{Approved: true, By: "uid:1 pid:2"}, nil
	}
	l.handle(notifFor(connectNR(), 4242, 5, addr, unix.SizeofSockaddrInet4))
	c.connected = len(f.connects) == 1
	for _, ev := range sink.all() {
		if ev.Kind == record.KindNet {
			if c.line != nil {
				t.Fatalf("two net lines for one connect: %+v and %+v", c.line, ev)
			}
			c.line = ev
		}
	}
	if c.line == nil {
		t.Fatal("no net line for the connect")
	}
	return c
}

// TestALiveBlockOnTheNameThatAnswersASharedAddressRefusesIt: foo, declared first, answered an address a minute ago
// and bar answers it now. A live block on bar refuses a connect to that address, because the connect is matched to
// bar, the entry whose latest answer holds it, and a block by name is matched by the host of the entry the connect
// is matched to (ADR 0176 decision 5).
func TestALiveBlockOnTheNameThatAnswersASharedAddressRefusesIt(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	e := newEarlierFixture(t, start, []agent.NetRule{
		rotatingEntry("foo.example:443", "foo.example", agent.VerdictAllow, start, "93.184.216.34"),
		rotatingEntry("bar.example:443", "bar.example", agent.VerdictAllow, start, "93.184.216.40"),
	}, nil)
	e.lookupAt(t, start.Add(time.Minute), map[string]string{"foo.example": "93.184.216.41", "bar.example": "93.184.216.34"})
	c := e.connect(t, "93.184.216.34:443", liveSet(t, "net", "bar.example"))
	if want := liveblock.Rule(liveblock.KindNet, "bar.example"); c.connected || c.line.Rule != want || c.line.Verdict != record.VerdictRefused {
		t.Fatalf("connect made %v, line %s %s; want it refused under %s", c.connected, c.line.Rule, c.line.Verdict, want)
	}
	if c := e.connect(t, "93.184.216.34:443", nil); !c.connected || c.line.Rule != "net[bar.example:443]" {
		t.Fatalf("with no block: connect made %v under %s, want it made under net[bar.example:443]", c.connected, c.line.Rule)
	}
}

// TestALiveBlockOnTheNameRefusesItsEarlierAddress: a live block on a host name refuses a connect to an address the
// name answered before the set's last lookup, as it refuses one to its latest answer (ADR 0176 decision 5).
func TestALiveBlockOnTheNameRefusesItsEarlierAddress(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	e := newEarlierFixture(t, start, []agent.NetRule{
		rotatingEntry("rotating.example:443", "rotating.example", agent.VerdictAllow, start, "93.184.216.34"),
	}, nil)
	e.lookupAt(t, start.Add(time.Minute), map[string]string{"rotating.example": "93.184.216.35"})
	e.now = start.Add(2 * time.Minute)
	for _, dst := range []string{"93.184.216.34:443", "93.184.216.35:443"} {
		c := e.connect(t, dst, liveSet(t, "net", "rotating.example"))
		if want := liveblock.Rule(liveblock.KindNet, "rotating.example"); c.connected || c.line.Rule != want {
			t.Errorf("%s: connect made %v under %s, want it refused under %s", dst, c.connected, c.line.Rule, want)
		}
	}
}

// TestAnAskNamesEarlierAddressIsAskedAbout: a net.ask host name keeps its earlier answers as a net.allow one does,
// so a connect to an address it answered before the ask set's last lookup is put to a person rather than refused
// unasked; five minutes after the lookup that last answered it, it is refused unasked (ADR 0176 decision 6).
func TestAnAskNamesEarlierAddressIsAskedAbout(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	e := newEarlierFixture(t, start, nil, []agent.NetRule{
		rotatingEntry("tcp://ask.example:443", "ask.example", agent.VerdictAsk, start, "93.184.216.50"),
	})
	e.lookupAt(t, start.Add(time.Minute), map[string]string{"ask.example": "93.184.216.51"})
	e.now = start.Add(2 * time.Minute)
	if c := e.connect(t, "93.184.216.50:443", nil); c.asked != 1 || !c.connected || c.line.Rule != "net[tcp://ask.example:443]" {
		t.Fatalf("an earlier address of the ask name: asked %d, connected %v under %s; want asked once and connected under net[tcp://ask.example:443]",
			c.asked, c.connected, c.line.Rule)
	}
	e.now = start.Add(dns.KeepEarlier)
	if c := e.connect(t, "93.184.216.50:443", nil); c.asked != 0 || c.connected || c.line.Rule != ruleUnmatched {
		t.Fatalf("past its five minutes: asked %d, connected %v under %s; want refused %s unasked", c.asked, c.connected, c.line.Rule, ruleUnmatched)
	}
}

// TestAnAllowNamesEarlierAddressComesBeforeAnAskNamesLatest is the cost ADR 0176 states for an ask entry: an address
// a net.allow name answered before its last lookup, which a net.ask name answers now, is allowed under the allow
// entry without asking while the allow name still holds it, because the ask scopes are consulted only for a
// destination no allow entry admits; once its five minutes are up, a person is asked.
func TestAnAllowNamesEarlierAddressComesBeforeAnAskNamesLatest(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	e := newEarlierFixture(t, start,
		[]agent.NetRule{rotatingEntry("api.example:443", "api.example", agent.VerdictAllow, start, "93.184.216.34")},
		[]agent.NetRule{rotatingEntry("tcp://cdn.example:443", "cdn.example", agent.VerdictAsk, start, "93.184.216.60")})
	e.lookupAt(t, start.Add(time.Minute), map[string]string{"api.example": "93.184.216.35", "cdn.example": "93.184.216.34"})
	e.now = start.Add(2 * time.Minute)
	if c := e.connect(t, "93.184.216.34:443", nil); c.asked != 0 || !c.connected || c.line.Rule != "net[api.example:443]" {
		t.Fatalf("inside the allow name's five minutes: asked %d, connected %v under %s; want connected unasked under net[api.example:443]",
			c.asked, c.connected, c.line.Rule)
	}
	e.now = start.Add(dns.KeepEarlier)
	if c := e.connect(t, "93.184.216.34:443", nil); c.asked != 1 || !c.connected || c.line.Rule != "net[tcp://cdn.example:443]" {
		t.Fatalf("past the allow name's five minutes: asked %d, connected %v under %s; want asked once under net[tcp://cdn.example:443]",
			c.asked, c.connected, c.line.Rule)
	}
}
