// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// knownAddr is the address Tego's own first lookup of every name returned, movedAddr the one the names answer now.
const (
	knownAddr = "192.0.2.1"
	movedAddr = "203.0.113.9"
	// sceneResolver is the machine's resolver in a missScene.
	sceneResolver = "127.0.0.53:53"
)

// waiting is how many notifications wait for lookups now.
func (w *lookWaiters) waiting() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.all
}

// passTime moves a synctest bubble's clock on by d; no real time passes. Use it nowhere else.
func passTime(d time.Duration) { <-time.After(d) }

// movedLookup answers every name with what answer gives, after hold, or never when silent.
type movedLookup struct {
	calls  atomic.Int64
	silent atomic.Bool
	hold   time.Duration
	answer func(host string) []netip.Addr
}

func (m *movedLookup) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	m.calls.Add(1)
	if m.silent.Load() {
		<-ctx.Done()
		return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
	}
	if m.hold > 0 {
		select {
		case <-time.After(m.hold):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if m.answer != nil {
		return m.answer(host), nil
	}
	return []netip.Addr{netip.MustParseAddr(movedAddr)}, nil
}

// missScene is a loop whose names answer another address than the one Tego knows.
type missScene struct {
	t      *testing.T
	f      *fakeKernel
	l      *Loop
	sink   *testSink
	lookup *movedLookup
	allow  *dns.Set
	blocks atomic.Pointer[liveblock.Set]
	next   atomic.Uint64
	asked  int
}

// missName is a contract's entry for a host on port 443, of which Tego knows knownAddr and has nothing due for an hour.
func missName(raw, host, proto string) agent.NetRule {
	r := namedRule(raw, host, 443, proto, knownAddr)
	r.TTL, r.PublicAnswer = time.Hour, true
	return r
}

type missSetup struct {
	allow, asks []agent.NetRule
	model       string // a guarded model's host on 443
	lookup      *movedLookup
	resolver    agent.Resolver // looks the names of allow up in place of lookup
	noNames     bool           // the loop is given no names to look up again
	edit        func(*Policy)
}

func newMissScene(t *testing.T, in missSetup) *missScene {
	t.Helper()
	s := &missScene{t: t, f: newFake(), sink: &testSink{}, lookup: in.lookup}
	if s.lookup == nil {
		s.lookup = &movedLookup{}
	}
	s.f.sockType, s.f.sockProto = unix.SOCK_STREAM, unix.IPPROTO_TCP
	pol := testPolicy(in.allow, nil, nil)
	pol.Rules.Contract = &agent.Contract{Net: &agent.NetSection{}}
	if in.model != "" {
		pol = guardPolicy(backend.TierLandlock, in.allow, agent.ModelEndpoint{Host: in.model, Port: 443})
		pol.Rules.Contract.Net = &agent.NetSection{}
	}
	if in.resolver == nil {
		in.resolver = s.lookup
	}
	s.allow = dns.NewSet(in.allow, []netip.AddrPort{netip.MustParseAddrPort(sceneResolver)}, dns.Options{Lookup: in.resolver})
	pol.Resolver = s.allow
	opts := Options{kernel: s.f, Workers: 1, LandlockTruncate: true, lookup: s.lookup, LiveBlocks: s.blocks.Load}
	names := []dns.Follower{{Set: s.allow, After: func() {
		s.f.mu.Lock()
		defer s.f.mu.Unlock()
		s.f.sockSteps = append(s.f.sockSteps, "rows")
	}}}
	if len(in.asks) > 0 {
		for i := range in.asks {
			in.asks[i].Verdict = agent.VerdictAsk
		}
		pol.Rules.NetAsk = in.asks
		pol.Rules.AskConfig = &agent.AskConfig{Hold: agent.AskHoldConnect, Timeout: agent.Duration(time.Minute), MaxPending: 4}
		set := dns.NewSet(in.asks, nil, dns.Options{Lookup: s.lookup})
		opts.AskResolver = set
		names = append(names, dns.Follower{Set: set})
		opts.Ask = func(context.Context, ask.Request) (ask.Decision, error) {
			s.asked++
			return ask.Decision{Approved: true, By: "uid:1 pid:2"}, nil
		}
	}
	if !in.noNames {
		opts.Names = names
	}
	if in.edit != nil {
		in.edit(pol)
	}
	l, err := New(testListener(), pol, s.sink, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	s.l = l
	t.Cleanup(l.again.Close)
	s.lookup.calls.Store(0) // the guard's first lookup is New's
	return s
}

// missResult is what one call came to.
type missResult struct {
	errno    int32
	answered bool
	line     *record.Event
	what     string
	took     time.Duration
}

// connect drives one connect to dst from a thread of its own.
func (s *missScene) connect(dst string) missResult { return s.connectUntil(dst, nil) }

// connectUntil is connect in a run that ends when done is closed.
func (s *missScene) connectUntil(dst string, done chan struct{}) missResult {
	ap := netip.MustParseAddrPort(dst)
	sa := sockaddrIn4(ap.Addr().String(), ap.Port())
	id := s.next.Add(1)
	at := 0x40000 + id*0x100
	s.f.put(at, sa)
	defer func() { // the fake searches its regions in turn, which ten thousand calls would feel
		s.f.mu.Lock()
		defer s.f.mu.Unlock()
		s.f.regions = slices.DeleteFunc(s.f.regions, func(r region) bool { return r.addr == at })
	}()
	return s.handle(notifFor(connectNR(), int(4000+id), 5, at, uint64(len(sa))), id, dst, done)
}

func (s *missScene) handle(n *notif, id uint64, dst string, done chan struct{}) missResult {
	n.id, n.done, n.recvAt = id, done, time.Now()
	s.sink.mu.Lock()
	lines := len(s.sink.events)
	s.sink.mu.Unlock()
	answers := s.f.respCount()
	s.l.handle(n)
	out := missResult{took: time.Since(n.recvAt)}
	s.f.mu.Lock()
	for _, r := range s.f.responses[answers:] {
		if r.ID == id {
			out.errno, out.answered = -r.Error, true
		}
	}
	s.f.mu.Unlock()
	s.sink.mu.Lock()
	defer s.sink.mu.Unlock()
	for _, ev := range s.sink.events[lines:] {
		var p record.NetPayload
		if ev.Kind == record.KindNet && ev.PID == n.pid && ev.DecodePayload(&p) == nil {
			if out.line != nil {
				s.t.Errorf("two lines for one call to %s", dst)
			}
			out.line, out.what = ev, p.What
		}
	}
	return out
}

func (s *missScene) wantMade(dst string, r missResult, rule string) {
	s.t.Helper()
	if r.errno != 0 || r.line == nil || r.line.Verdict != record.VerdictAllow || r.line.Rule != rule {
		s.t.Errorf("%s: errno %d, line %+v, want it made under %s", dst, r.errno, r.line, rule)
	}
}

func (s *missScene) wantRefused(dst string, r missResult, rule string) {
	s.t.Helper()
	if !r.answered || r.errno != int32(unix.EACCES) || r.line == nil || r.line.Verdict != record.VerdictRefused || r.line.Rule != rule {
		s.t.Errorf("%s: answered %v errno %d, line %+v, want EACCES under %s", dst, r.answered, r.errno, r.line, rule)
	}
}

// TestAMissedAddressIsLookedUpBeforeItIsRefused: the first call to an address an allowed name answers now, and answered
// none of Tego's own lookups, is made. The tier's rows have the address before the connect.
func TestAMissedAddressIsLookedUpBeforeItIsRefused(t *testing.T) {
	const dst = movedAddr + ":443"
	api := func(proto string) []agent.NetRule {
		return []agent.NetRule{missName(proto+"://api.example.com:443", "api.example.com", proto)}
	}
	t.Run("connect", func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: api(agent.ProtoTCP)})
		s.wantMade(dst, s.connect(dst), "net[tcp://api.example.com:443]")
		if want := []string{"rows", "connect"}; !slices.Equal(s.f.sockSteps, want) || s.lookup.calls.Load() != 1 {
			t.Errorf("steps %v after %d lookups, want %v after one", s.f.sockSteps, s.lookup.calls.Load(), want)
		}
	})
	t.Run("UDP connect", func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: api(agent.ProtoUDP)})
		s.f.sockType, s.f.sockProto = unix.SOCK_DGRAM, unix.IPPROTO_UDP
		s.wantMade(dst, s.connect(dst), "net[udp://api.example.com:443]")
	})
	t.Run("a name lookup's address probe", func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: api(agent.ProtoTCP)})
		s.f.sockType, s.f.sockProto, s.f.shutErr = unix.SOCK_DGRAM, unix.IPPROTO_UDP, unix.ENOTCONN
		s.wantMade(dst, s.connect(dst), ruleLookupProbe)
	})
	t.Run("datagram", func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: api(agent.ProtoUDP)})
		s.f.sockType, s.f.sockProto = unix.SOCK_DGRAM, unix.IPPROTO_UDP
		sa := sockaddrIn4(movedAddr, 443)
		s.f.put(0x60000, sa)
		s.f.put(0x61000, []byte("hello"))
		r := s.handle(notifFor(nrFor(t, "sendto"), 5000, 5, 0x61000, 5, 0, 0x60000, uint64(len(sa))), 90, dst, nil)
		s.wantMade(dst, r, "net[udp://api.example.com:443]")
	})
	t.Run("net.ask", func(t *testing.T) {
		s := newMissScene(t, missSetup{asks: api(agent.ProtoTCP)})
		s.wantMade(dst, s.connect(dst), "net[tcp://api.example.com:443]")
		if s.asked != 1 {
			t.Errorf("a person was asked %d times, want once, after the lookup", s.asked)
		}
	})
	t.Run("a model's port", func(t *testing.T) {
		answer := func(host string) []netip.Addr {
			if host == "model.example.com" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.77")}
			}
			return []netip.Addr{netip.MustParseAddr(movedAddr)}
		}
		s := newMissScene(t, missSetup{allow: api(agent.ProtoTCP), model: "model.example.com", lookup: &movedLookup{answer: answer}})
		s.wantMade(dst, s.connect(dst), "net[tcp://api.example.com:443]")
	})
	t.Run("a batch, sent again", func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: api(agent.ProtoUDP)})
		c := s.l.table.Load()
		d := parseSockaddr(sockaddrIn4(movedAddr, 443))
		s.l.lookLater(c, target{proto: protoUDP}, []dest{d}, []verdictOf{refuse(ruleUnmatched)})
		testutil.Eventually(t, func() bool { return s.l.decide(c, nil, d, protoUDP, false, false).allowed },
			"the batch's destination is admitted by the lookup it asked for")
	})
}

// TestOnlyAMissIsLookedUp: a destination refused for a reason of its own, or on a port no name is allowed on, is refused
// at once and nothing is looked up for it.
func TestOnlyAMissIsLookedUp(t *testing.T) {
	api := missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)
	blocked := liveBlockOf(liveblock.KindNet, movedAddr+":443")
	for _, tc := range []struct {
		name string
		in   missSetup
		dst  string
		live *liveblock.Set
		rule string
		udp  bool
	}{
		{name: "another port", dst: movedAddr + ":8443", rule: ruleUnmatched},
		{name: "another protocol", dst: movedAddr + ":443", rule: ruleUnmatched, udp: true,
			in: missSetup{allow: []agent.NetRule{api}, edit: func(p *Policy) { p.Rules.Net[0].Proto = agent.ProtoUnix }}},
		{name: "loopback", dst: "127.0.0.1:443", rule: ruleUnmatched},
		{name: "the metadata endpoint", dst: "169.254.169.254:443", rule: ruleUnmatched},
		{name: "a private address, the name's first answer being public", dst: "10.0.0.7:443", rule: ruleUnmatched},
		{name: "a live block names it", dst: movedAddr + ":443", rule: ruleUnmatched, live: blocked},
		{name: "an entry that names an address", dst: movedAddr + ":443", rule: ruleUnmatched,
			in: missSetup{allow: []agent.NetRule{netRule("192.0.2.1:443", "192.0.2.1", 443, "192.0.2.1")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.in.allow == nil {
				tc.in.allow = []agent.NetRule{api}
			}
			s := newMissScene(t, tc.in)
			s.blocks.Store(tc.live)
			if tc.udp {
				s.f.sockType, s.f.sockProto = unix.SOCK_DGRAM, unix.IPPROTO_UDP
			}
			s.wantRefused(tc.dst, s.connect(tc.dst), tc.rule)
			if n := s.lookup.calls.Load(); n != 0 {
				t.Errorf("%d lookups, want none", n)
			}
		})
	}
	t.Run("an observe run", func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: []agent.NetRule{api}, edit: func(p *Policy) { p.Observe = true }})
		if s.connect(movedAddr + ":443"); s.lookup.calls.Load() != 0 {
			t.Error("an observe run looked a name up for a destination it refuses nothing of")
		}
	})
}

// TestAStrangerIsLookedUpOnceAMinute: an address the names do not answer is refused as it always was, with the words that
// say so, and for a minute after a complete round it causes neither a lookup nor a wait.
func TestAStrangerIsLookedUpOnceAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const dst = "198.51.100.200:443"
		s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)},
			lookup: &movedLookup{hold: 20 * time.Millisecond}})
		start := time.Now()
		for time.Since(start) < 59*time.Second {
			r := s.connect(dst)
			s.wantRefused(dst, r, ruleUnmatched)
			if r.what != "an address Tego's own lookups of api.example.com did not return" {
				t.Errorf("the line says %q", r.what)
			}
			if first := time.Since(start) < time.Second; first != (r.took == 20*time.Millisecond) || !first && r.took != 0 {
				t.Errorf("after %v the connect took %v, want only the first one to wait for the lookup", time.Since(start), r.took)
			}
			passTime(3 * time.Second)
		}
		if n := s.lookup.calls.Load(); n != 1 {
			t.Errorf("%d lookups in a minute, want one", n)
		}
		passTime(2 * time.Second)
		s.connect(dst)
		if n := s.lookup.calls.Load(); n != 2 {
			t.Errorf("%d lookups after more than a minute, want a second", n)
		}
	})
}

// TestASilentResolverHoldsOneConnect: with a resolver that does not answer, the first missed connect is refused after the
// bound and no later one waits; a connect an entry admits is never held.
func TestASilentResolverHoldsOneConnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lookup := &movedLookup{}
		lookup.silent.Store(true)
		s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)}, lookup: lookup})
		if r := s.connect(movedAddr + ":443"); r.took != dns.AgainTimeout {
			t.Errorf("the first connect was refused after %v, want %v", r.took, dns.AgainTimeout)
		}
		for i := range 40 {
			dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 443).String()
			r := s.connect(dst)
			s.wantRefused(dst, r, ruleUnmatched)
			if r.took != 0 {
				t.Errorf("a later connect waited %v", r.took)
			}
			if r := s.connect(knownAddr + ":443"); r.errno != 0 || r.took != 0 {
				t.Errorf("an admitted connect came to errno %d after %v", r.errno, r.took)
			}
			passTime(time.Second)
		}
		lookup.silent.Store(false)
		passTime(dns.AgainWindow)
		s.connect("198.51.100.99:443") // looked up for, not waited for
		synctest.Wait()
		s.wantMade(movedAddr, s.connect(movedAddr+":443"), "net[tcp://api.example.com:443]")
	})
}

// TestOnlySoManyWait: connects to at most maxLookPlaces destinations wait at a time, and at most maxLookWaits of them; one
// more is refused at once, and says that the lookup had not ended.
func TestOnlySoManyWait(t *testing.T) {
	for _, tc := range []struct {
		name                string
		many, places, waits int
	}{
		{"destinations", maxLookPlaces + 5, maxLookPlaces + 5, maxLookPlaces},
		{"connects to one destination", maxStandby + 5, 1, maxLookWaits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lookup := &movedLookup{}
				lookup.silent.Store(true)
				s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)}, lookup: lookup})
				var waited, atOnce atomic.Int64
				var all sync.WaitGroup
				for i := range tc.many {
					all.Go(func() {
						dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i%tc.places + 1)}), 443).String()
						r := s.connect(dst)
						if r.took == dns.AgainTimeout {
							waited.Add(1)
							return
						}
						atOnce.Add(1)
						if r.took != 0 || r.what != "an address Tego did not know for api.example.com yet: Tego's own lookup had not ended" {
							t.Errorf("one that did not wait to the end took %v, and its line says %q", r.took, r.what)
						}
					})
				}
				all.Wait()
				if int(waited.Load()) != tc.waits || int(atOnce.Load()) != tc.many-tc.waits {
					t.Errorf("%d waited and %d did not, want %d and %d", waited.Load(), atOnce.Load(), tc.waits, tc.many-tc.waits)
				}
				if s.l.lookWaits.waiting() != 0 || len(s.l.lookWaits.places) != 0 || s.f.fdBalance() != 0 {
					t.Errorf("%d waits, %d places and %d descriptors left", s.l.lookWaits.waiting(), len(s.l.lookWaits.places), s.f.fdBalance())
				}
				if n := lookup.calls.Load(); n != 1 {
					t.Errorf("%d lookups for connects made together, want one", n)
				}
			})
		})
	}
}

// TestAWaitEndsWithWhatItWaitsFor: a connect waiting for a lookup is let go at once when the run ends, its task dies or a
// pause drains the loop.
func TestAWaitEndsWithWhatItWaitsFor(t *testing.T) {
	const dst = movedAddr + ":443"
	for _, tc := range []struct {
		name     string
		end      func(s *missScene, done chan struct{})
		within   time.Duration
		answered bool
	}{
		{"the run ends", func(_ *missScene, done chan struct{}) { close(done) }, 0, false},
		{"the task dies", func(s *missScene, _ chan struct{}) {
			s.f.mu.Lock()
			defer s.f.mu.Unlock()
			s.f.stale = map[uint64]bool{1: true}
		}, lookTick, false},
		{"a pause", func(s *missScene, _ chan struct{}) { s.l.draining.Store(true) }, lookTick, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lookup := &movedLookup{hold: 1500 * time.Millisecond}
				s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)}, lookup: lookup})
				done, got := make(chan struct{}), make(chan missResult, 1)
				go func() { got <- s.connectUntil(dst, done) }()
				passTime(520 * time.Millisecond)
				synctest.Wait()
				s.f.mu.Lock()
				if len(s.f.responses) != 0 || s.l.lookWaits.waiting() != 1 {
					t.Errorf("before the end: %d answers, %d waits, want a waiting connect", len(s.f.responses), s.l.lookWaits.waiting())
				}
				s.f.mu.Unlock()
				tc.end(s, done)
				r := <-got
				if over := r.took - 520*time.Millisecond; over > tc.within {
					t.Errorf("the wait went on for %v, want at most %v", over, tc.within)
				}
				if r.answered != tc.answered || (r.line != nil) != tc.answered || len(s.f.connects) != 0 {
					t.Errorf("answered %v, line %+v, %d connects, want answered %v and nothing connected", r.answered, r.line, len(s.f.connects), tc.answered)
				}
				if tc.answered {
					s.wantRefused(dst, r, ruleUnmatched)
					if r.what != "an address Tego did not know for api.example.com yet: Tego's own lookup had not ended" {
						t.Errorf("the line says %q", r.what)
					}
				}
				if s.f.fdBalance() != 0 || s.l.lookWaits.waiting() != 0 {
					t.Errorf("%d descriptors and %d waits left", s.f.fdBalance(), s.l.lookWaits.waiting())
				}
				passTime(2 * time.Second)
			})
		})
	}
}

// TestTheDecisionAfterTheWaitIsTheOneInForce: a live block placed while a connect waits, on the address or on the name,
// refuses it although the lookup brought its address; so does the model's name when it answers the same address, and the
// class of an address the name may not admit.
func TestTheDecisionAfterTheWaitIsTheOneInForce(t *testing.T) {
	// Made by each test on its own clock: an answer from before the entry's last lookup is not taken.
	api := func() []agent.NetRule {
		return []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)}
	}
	for _, tc := range []struct {
		name, value string
	}{{"the address", movedAddr + ":443"}, {"the name", "api.example.com:443"}} {
		t.Run("a live block on "+tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newMissScene(t, missSetup{allow: api(), lookup: &movedLookup{hold: 100 * time.Millisecond}})
				got := make(chan missResult, 1)
				go func() { got <- s.connect(movedAddr + ":443") }()
				passTime(50 * time.Millisecond)
				s.blocks.Store(liveBlockOf(liveblock.KindNet, tc.value))
				r := <-got
				rule := liveblock.Entry{Kind: liveblock.KindNet, Value: tc.value}.Rule()
				if r.errno != int32(unix.EACCES) || r.line.Rule != rule || len(s.f.connects) != 0 {
					t.Errorf("errno %d under %s with %d connects, want the block's refusal", r.errno, r.line.Rule, len(s.f.connects))
				}
			})
		})
	}
	t.Run("the model's own address", func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: api(), model: "model.example.com", lookup: &movedLookup{answer: func(string) []netip.Addr {
			return []netip.Addr{netip.MustParseAddr(movedAddr)}
		}}})
		// New's own lookup of the model's name has returned the address already; forget it, as if the name had just moved.
		s.l.guard.Load().eps.Store(&[]guardEndpoint{{rule: "models[model.example.com:443]", host: "model.example.com", port: 443, named: true,
			local: &atomic.Bool{}, addrs: []netip.Addr{netip.MustParseAddr("198.51.100.77")}}})
		s.wantRefused(movedAddr, s.connect(movedAddr+":443"), "models[model.example.com:443]")
		if len(s.f.connects) != 0 {
			t.Error("the model's address was connected to")
		}
	})
	t.Run("an answer the name may not admit", func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: api(), lookup: &movedLookup{answer: func(string) []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("127.0.0.1")}
		}}})
		s.connect(movedAddr + ":443")
		if s.lookup.calls.Load() != 1 {
			t.Fatal("the name was not looked up")
		}
		for _, a := range []string{"10.0.0.7:443", "169.254.169.254:443", "127.0.0.1:443"} {
			s.wantRefused(a, s.connect(a), agent.DeniedResolvedRule("tcp://api.example.com:443"))
		}
	})
}

// TestARefusalOnAModelsPortSaysWhoseAddressItIsNot: the words about the allowed names stand beside a refusal on a
// model's port as well, and name the net.ask names too.
func TestARefusalOnAModelsPortSaysWhoseAddressItIsNot(t *testing.T) {
	api := missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)
	docs := missName("tcp://docs.example.com:443", "docs.example.com", agent.ProtoTCP)
	const stranger = "198.51.100.200:443"
	for _, tc := range []struct {
		name string
		in   missSetup
		rule string
		what string
	}{
		{"allow", missSetup{allow: []agent.NetRule{api}, model: "model.example.com"}, "models.port[model.example.com:443]",
			"an address Tego's own lookups of api.example.com did not return"},
		{"allow and ask", missSetup{allow: []agent.NetRule{api}, asks: []agent.NetRule{docs}, model: "model.example.com"}, "models.port[model.example.com:443]",
			"an address Tego's own lookups of api.example.com and docs.example.com did not return"},
		{"ask alone, no model", missSetup{asks: []agent.NetRule{docs}}, ruleUnmatched,
			"an address Tego's own lookups of docs.example.com did not return"},
		{"no name", missSetup{model: "model.example.com"}, "models.port[model.example.com:443]", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newMissScene(t, tc.in)
			r := s.connect(stranger)
			s.wantRefused(stranger, r, tc.rule)
			if r.what != tc.what {
				t.Errorf("the line says %q, want %q", r.what, tc.what)
			}
			if err := r.line.Validate(); err != nil {
				t.Errorf("the line does not validate: %v", err)
			}
		})
	}
}

// TestAStormOfRefusedAddressesIsBounded: ten thousand different addresses on the allowed port, over a minute, cost no more
// lookups than the rounds a run may start, leave nothing behind, and hold no admitted connect.
func TestAStormOfRefusedAddressesIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)},
			lookup: &movedLookup{hold: 5 * time.Millisecond}})
		before := runtime.NumGoroutine()
		start := time.Now()
		const storm = 10_000
		held := 0
		for i := range storm {
			dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 443).String()
			if r := s.connect(dst); r.errno != int32(unix.EACCES) {
				t.Fatalf("%s: errno %d", dst, r.errno)
			} else if r.took > 0 {
				held++
			}
			if i%100 == 0 {
				if r := s.connect(knownAddr + ":443"); r.errno != 0 || r.took != 0 {
					t.Fatalf("an admitted connect came to errno %d after %v", r.errno, r.took)
				}
			}
			passTime(6 * time.Millisecond)
		}
		took := time.Since(start)
		most := int64(dns.AgainRounds) * (int64(took/dns.AgainWindow) + 1)
		if n := s.lookup.calls.Load(); n > most {
			t.Errorf("%d lookups in %v, want at most %d", n, took, most)
		}
		t.Logf("%d refused addresses in %v: %d lookups, %d connects waited", storm, took, s.lookup.calls.Load(), held)
		synctest.Wait()
		if after := runtime.NumGoroutine(); after > before {
			t.Errorf("%d goroutines, %d before", after, before)
		}
		if s.f.fdBalance() != 0 || len(s.l.missedAddrs.at) > 2*dns.AgainRounds*maxLookPlaces {
			t.Errorf("%d descriptors, %d remembered addresses left", s.f.fdBalance(), len(s.l.missedAddrs.at))
		}
	})
}

// TestTheShareOfFirstConnectsThatPass measures what the lookups out of turn change, on a clock of the test's own, for the
// two ways a service's addresses move. A caching resolver on the machine gives every program the address it holds, and
// takes another of the pool every 20 seconds. A service without one between gives each caller any address of the pool.
func TestTheShareOfFirstConnectsThatPass(t *testing.T) {
	const tries = 200
	share := func(t *testing.T, pool int, cached, before bool) (passed int, most time.Duration) {
		synctest.Test(t, func(t *testing.T) {
			rng, pause := rand.New(rand.NewPCG(1, 2)), rand.New(rand.NewPCG(3, 4))
			var mu sync.Mutex
			var held netip.Addr
			var until time.Time
			ask := func() netip.Addr {
				mu.Lock()
				defer mu.Unlock()
				if !cached || !time.Now().Before(until) {
					held, until = netip.AddrFrom4([4]byte{203, 0, 113, byte(rng.IntN(pool) + 1)}), time.Now().Add(20*time.Second)
				}
				return held
			}
			api := missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)
			api.TTL = time.Minute
			s := newMissScene(t, missSetup{allow: []agent.NetRule{api}, noNames: before,
				lookup: &movedLookup{hold: 5 * time.Millisecond, answer: func(string) []netip.Addr { return []netip.Addr{ask()} }}})
			ctx, cancel := context.WithCancel(t.Context())
			ended := make(chan error, 1)
			go func() { ended <- s.allow.Run(ctx, 5*time.Second) }()
			for range tries {
				r := s.connect(netip.AddrPortFrom(ask(), 443).String())
				if r.errno == 0 {
					passed++
				}
				most = max(most, r.took)
				passTime(10*time.Second + time.Duration(pause.IntN(1000))*time.Millisecond)
			}
			cancel()
			if err := <-ended; err != nil {
				t.Error(err)
			}
		})
		return passed, most
	}
	for _, tc := range []struct {
		name   string
		pool   int
		cached bool
		atMost int // of 200, before
		least  int // of 200, after
	}{
		{"a caching resolver, 8 addresses", 8, true, 190, 200},
		{"a caching resolver, 64 addresses", 64, true, 150, 200},
		{"every caller another of 64 addresses", 64, false, 30, 40},
	} {
		t.Run(tc.name, func(t *testing.T) {
			was, _ := share(t, tc.pool, tc.cached, true)
			is, most := share(t, tc.pool, tc.cached, false)
			t.Logf("of %d first connects %d passed without the lookups out of turn and %d with them; the longest wait was %v", tries, was, is, most)
			if was > tc.atMost || is < tc.least || most > 5*time.Millisecond {
				t.Errorf("want at most %d without, at least %d with, and no wait longer than the lookup", tc.atMost, tc.least)
			}
		})
	}
}

// TestLookupWaitsDoNotHoldTheWorkers runs a real loop of one worker: while connects wait for a silent resolver every other
// syscall of the run is answered, and the run's end does not wait for the lookups.
func TestLookupWaitsDoNotHoldTheWorkers(t *testing.T) {
	lookup := &movedLookup{}
	lookup.silent.Store(true)
	s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)}, lookup: lookup})
	for i := range uint64(3) {
		s.f.put(0x40000+i*0x100, sockaddrIn4(movedAddr, 443))
		s.f.queue(sysNotif{ID: i + 1, Pid: uint32(4000 + i), Data: sysData(connectNR(), 5, 0x40000+i*0x100, 16)})
	}
	s.f.put(0x60000, cstr("/work/x"))
	s.f.queue(mkdirNotif(t, 50, 4100))
	start := time.Now()
	stop := runLoop(t, s.l)
	waitFor(t, func() bool { return s.f.respCount() == 1 && s.l.lookWaits.waiting() == 3 })
	s.f.mu.Lock()
	if s.f.responses[0].ID != 50 {
		t.Errorf("answered %d, want the mkdir while the connects wait", s.f.responses[0].ID)
	}
	s.f.mu.Unlock()
	stop()
	if d := time.Since(start); d >= dns.AgainTimeout {
		t.Errorf("the run took %v to end, as long as the lookups", d)
	}
	if s.f.respCount() != 1 || s.f.fdBalance() != 0 {
		t.Errorf("%d answers and %d descriptors at the end, want one answer and none left", s.f.respCount(), s.f.fdBalance())
	}
}

// TestAnAdmittedConnectCostsNothingMore: a connect an entry admits allocates as much in a loop that can look names up
// again as in one that cannot.
func TestAnAdmittedConnectCostsNothingMore(t *testing.T) {
	cost := func(noNames bool) float64 {
		s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)}, noNames: noNames})
		sa := sockaddrIn4(knownAddr, 443)
		s.f.put(0x40000, sa)
		n := notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(sa)))
		c, r := s.l.table.Load(), s.l.newReader(n)
		d := parseSockaddr(sa)
		return testing.AllocsPerRun(100, func() {
			t := target{proto: protoTCP, dec: s.l.decide(c, r, d, protoTCP, true, false)}
			if !t.dec.allowed || !s.l.lookAgain(n, c, r, &t, d, true) {
				panic("not admitted")
			}
		})
	}
	if with, without := cost(false), cost(true); with != without {
		t.Errorf("%v allocations with names to look up again, %v without", with, without)
	}
}
