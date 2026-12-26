// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// onceResolver is a caching resolver whose first answer after the end of a TTL is given to its asker alone: the next
// question brings another address, which is then everybody's until the TTL ends again. A name in still always has the one
// address.
type onceResolver struct {
	mu    sync.Mutex
	ttl   time.Duration
	hold  time.Duration
	still func(host string) bool
	next  uint32
	names map[string]*onceName
	asked int
}

type onceName struct {
	held  netip.Addr
	until time.Time
	first bool // the one address was given since until
}

func (o *onceResolver) answer(host string) netip.Addr {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.asked++
	if o.still != nil && o.still(host) {
		return netip.MustParseAddr(knownAddr)
	}
	n := o.names[host]
	if n == nil {
		if o.names == nil {
			o.names = map[string]*onceName{}
		}
		n = &onceName{held: netip.MustParseAddr(knownAddr), until: time.Now().Add(o.ttl)}
		o.names[host] = n
	}
	if time.Now().Before(n.until) {
		return n.held
	}
	o.next++
	fresh := netip.AddrFrom4([4]byte{203, 0, 113, byte(o.next%250 + 1)})
	if !n.first {
		n.first = true
		return fresh
	}
	n.held, n.until, n.first = fresh, time.Now().Add(o.ttl), false
	return fresh
}

func (o *onceResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	if o.hold > 0 {
		select {
		case <-time.After(o.hold):
		case <-ctx.Done():
			return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
		}
	}
	return []netip.Addr{o.answer(host)}, nil
}

// aheadScene is a missScene over names on port 443 whose lookups resolver answers, with the ordinary refresh running.
func aheadScene(t *testing.T, resolver agent.Resolver, names ...string) *missScene {
	t.Helper()
	var allow []agent.NetRule
	for _, host := range names {
		r := missName("tcp://"+host+":443", host, agent.ProtoTCP)
		r.ResolvedAt, r.TTL = time.Now(), time.Minute
		allow = append(allow, r)
	}
	s := newMissScene(t, missSetup{allow: allow, resolver: resolver})
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- s.allow.Run(ctx, 5*time.Second) }()
	t.Cleanup(func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	})
	return s
}

// ask is a program's question for host: its connect to the machine's resolver, and the answer.
func (s *missScene) ask(o *onceResolver, host string) (netip.Addr, missResult) {
	r := s.connect(sceneResolver)
	if r.errno != 0 {
		s.t.Errorf("the connect to the resolver failed with errno %d", r.errno)
	}
	return o.answer(host), r
}

// TestTheFirstAskerIsTego: the first answer after the end of a TTL is given to one asker alone. A program that asks then
// and connects is let through, since Tego has asked before it; without that it is refused, and no lookup after it helps.
func TestTheFirstAskerIsTego(t *testing.T) {
	refused := func(t *testing.T, ahead bool, gap time.Duration) (n int) {
		synctest.Test(t, func(t *testing.T) {
			o := &onceResolver{ttl: time.Minute, hold: 5 * time.Millisecond}
			s := aheadScene(t, o, "api.example.com")
			for range 60 {
				passTime(gap)
				var to netip.Addr
				if ahead {
					to, _ = s.ask(o, "api.example.com")
				} else {
					to = o.answer("api.example.com")
				}
				if r := s.connect(netip.AddrPortFrom(to, 443).String()); r.errno != 0 {
					n++
				}
			}
		})
		return n
	}
	for _, gap := range []time.Duration{10100 * time.Millisecond, 31 * time.Second} {
		t.Run(gap.String(), func(t *testing.T) {
			without, with := refused(t, false, gap), refused(t, true, gap)
			t.Logf("of 60 requests %v apart %d were refused without Tego's asking first, %d with it", gap, without, with)
			if without == 0 || with != 0 {
				t.Errorf("want some and none")
			}
		})
	}
}

// TestWhatAskingFirstCostsAndMisses measures the two sides of how long a name rests between two lookups ahead: how many
// lookups a minute it adds for a contract of ten names, two of them with addresses that change, and how many of the
// requests to a changing one are refused, for programs that ask at different paces.
func TestWhatAskingFirstCostsAndMisses(t *testing.T) {
	names := []string{"api.example.com", "cdn.example.com"}
	for i := range 8 {
		names = append(names, fmt.Sprintf("still%d.example.com", i))
	}
	for _, tc := range []struct {
		gap     time.Duration // on average
		lookups int           // Tego's in a minute, at most
		refused int           // of a hundred requests, at most
	}{
		{200 * time.Millisecond, 150, 1},
		{time.Second, 150, 1},
		{3 * time.Second, 125, 1},
		{8 * time.Second, 90, 1},
		{30 * time.Second, 35, 1},
	} {
		t.Run(tc.gap.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := &onceResolver{ttl: time.Minute, hold: 5 * time.Millisecond, still: func(host string) bool { return host[0] == 's' }}
				s := aheadScene(t, o, names...)
				pause := rand.New(rand.NewPCG(5, 6))
				const minutes = 60
				start, requests, refused := time.Now(), 0, 0
				for time.Since(start) < minutes*time.Minute {
					passTime(tc.gap/2 + time.Duration(pause.Int64N(int64(tc.gap))))
					to, _ := s.ask(o, "api.example.com")
					requests++
					if r := s.connect(netip.AddrPortFrom(to, 443).String()); r.errno != 0 {
						refused++
					}
				}
				o.mu.Lock()
				lookups := (o.asked - requests) / minutes
				o.mu.Unlock()
				share := float64(refused) / float64(requests) * 100
				t.Logf("a request every %v: %d lookups of Tego's a minute beside %d of the program's; %d of %d requests refused (%.1f in 100)",
					tc.gap, lookups, requests/minutes, refused, requests, share)
				if lookups > tc.lookups || share > float64(tc.refused) {
					t.Errorf("want at most %d lookups a minute and %d refused in 100", tc.lookups, tc.refused)
				}
			})
		})
	}
}

// TestAQuestionWaitsAMoment: a program's question to the resolver waits for Tego's lookups for aheadLimit at the most; two
// at once wait for the same ones; a name whose lookup failed is not waited for again.
func TestAQuestionWaitsAMoment(t *testing.T) {
	const host = "api.example.com"
	for _, tc := range []struct {
		name          string
		hold          time.Duration
		first, second time.Duration // how long the first questions wait, and one a while later
	}{
		{"a quick resolver", 5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond},
		{"a slow one", time.Second, aheadLimit, aheadLimit},
		{"a silent one", time.Hour, aheadLimit, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lookup := &movedLookup{hold: tc.hold}
				s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://"+host+":443", host, agent.ProtoTCP)}, lookup: lookup})
				passTime(time.Hour)
				lookup.calls.Store(0)
				var both sync.WaitGroup
				for range 2 {
					both.Go(func() {
						r := s.connect(sceneResolver)
						if r.errno != 0 || r.line == nil || r.line.Rule != ruleResolver || r.took != tc.first {
							t.Errorf("errno %d after %v, line %+v, want the question let go after %v", r.errno, r.took, r.line, tc.first)
						}
					})
				}
				both.Wait()
				if n := lookup.calls.Load(); n != 1 {
					t.Errorf("%d lookups for two questions at once, want one", n)
				}
				passTime(time.Minute)
				if r := s.connect(sceneResolver); r.errno != 0 || r.took != tc.second {
					t.Errorf("a later question: errno %d after %v, want it let go after %v", r.errno, r.took, tc.second)
				}
				passTime(dns.AgainTimeout)
				if s.l.lookWaits.waiting() != 0 || s.f.fdBalance() != 0 {
					t.Errorf("%d waits and %d descriptors left", s.l.lookWaits.waiting(), s.f.fdBalance())
				}
			})
		})
	}
}

// TestOnlyAQuestionIsAskedBefore: what is no question to the machine's resolver, a run without a name and one that only
// observes have nothing looked up ahead.
func TestOnlyAQuestionIsAskedBefore(t *testing.T) {
	// Made by each test on its own clock, which the age of the last answer is read against.
	api := func() []agent.NetRule {
		return []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)}
	}
	for _, tc := range []struct {
		name  string
		allow func() []agent.NetRule
		edit  func(*Policy)
		dst   string
		want  int64
	}{
		{"a question", api, nil, sceneResolver, 1},
		{"a connect an entry admits", api, nil, knownAddr + ":443", 0},
		{"no name", func() []agent.NetRule {
			return []agent.NetRule{netRule("192.0.2.1:443", "192.0.2.1", 443, "192.0.2.1")}
		}, nil, sceneResolver, 0},
		{"an observe run", api, func(p *Policy) { p.Observe = true }, sceneResolver, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newMissScene(t, missSetup{allow: tc.allow(), edit: tc.edit})
				passTime(time.Minute)
				if r := s.connect(tc.dst); r.errno != 0 {
					t.Errorf("errno %d", r.errno)
				}
				synctest.Wait()
				if n := s.lookup.calls.Load(); n != tc.want {
					t.Errorf("%d lookups, want %d", n, tc.want)
				}
			})
		})
	}
	t.Run("a batch of questions does not wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newMissScene(t, missSetup{allow: api(), lookup: &movedLookup{hold: 5 * time.Millisecond}})
			passTime(time.Minute)
			start := time.Now()
			d := parseSockaddr(sockaddrIn4("127.0.0.53", 53))
			s.l.lookLater(s.l.table.Load(), target{proto: protoUDP}, []dest{d}, []verdictOf{{rule: ruleResolver, allowed: true}})
			if time.Since(start) != 0 {
				t.Error("the batch waited")
			}
			passTime(10 * time.Millisecond)
			if n := s.lookup.calls.Load(); n != 1 {
				t.Errorf("%d lookups, want one", n)
			}
		})
	})
}

// TestADatagramThatWaitedIsReadAgain: a datagram that waited for a lookup, its own destination's or the one before a
// question, is continued only if the program's memory still holds the address that was decided, and for sendmsg the same
// header without a route; and only if no live block on it has come meanwhile.
func TestADatagramThatWaitedIsReadAgain(t *testing.T) {
	const nameAt, bodyAt, hdrAt, iovAt, ctlAt = 0x60000, 0x61000, 0x62000, 0x63000, 0x64000
	other := sockaddrIn4("198.51.100.200", 443)
	for _, tc := range []struct {
		name string
		call string
		dst  string
		port uint16
		edit func(s *missScene, sa, hdr []byte) // what the program does while the call waits
		rule string
	}{
		{"sendto, unchanged", "sendto", movedAddr, 443, nil, "net[udp://api.example.com:443]"},
		{"sendto, another address", "sendto", movedAddr, 443, func(_ *missScene, sa, _ []byte) { copy(sa, other) }, ruleSendChanged},
		{"a question, unchanged", "sendto", "127.0.0.53", 53, nil, ruleResolver},
		{"a question, another address", "sendto", "127.0.0.53", 53, func(_ *missScene, sa, _ []byte) { copy(sa, other) }, ruleSendChanged},
		{"a question, the resolver blocked", "sendto", "127.0.0.53", 53, func(s *missScene, _, _ []byte) { s.blocks.Store(liveBlockOf(liveblock.KindNet, sceneResolver)) },
			liveblock.Entry{Kind: liveblock.KindNet, Value: sceneResolver}.Rule()},
		{"sendmsg, unchanged", "sendmsg", movedAddr, 443, nil, "net[udp://api.example.com:443]"},
		{"sendmsg, another address", "sendmsg", movedAddr, 443, func(_ *missScene, sa, _ []byte) { copy(sa, other) }, ruleSendChanged},
		{"sendmsg, control messages added", "sendmsg", movedAddr, 443, func(_ *missScene, _, hdr []byte) {
			putU64(hdr[msgControlOff:], ctlAt)
			putU64(hdr[msgControlLenOff:], 24)
		}, ruleSendChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := missName("udp://api.example.com:443", "api.example.com", agent.ProtoUDP)
				s := newMissScene(t, missSetup{allow: []agent.NetRule{api}, lookup: &movedLookup{hold: 100 * time.Millisecond}})
				passTime(time.Minute)
				s.f.sockType, s.f.sockProto = unix.SOCK_DGRAM, unix.IPPROTO_UDP
				sa, hdr, iov := sockaddrIn4(tc.dst, tc.port), make([]byte, msgHdrSize), make([]byte, iovecSize)
				putU64(iov[iovecBaseOff:], bodyAt)
				putU64(iov[iovecLenOff:], 5)
				putU64(hdr[msgNameOff:], nameAt)
				putU64(hdr[msgNameLenOff:], uint64(len(sa)))
				putU64(hdr[msgIovOff:], iovAt)
				putU64(hdr[msgIovLenOff:], 1)
				s.f.put(nameAt, sa)
				s.f.put(bodyAt, []byte("hello"))
				s.f.put(hdrAt, hdr)
				s.f.put(iovAt, iov)
				n := notifFor(nrFor(t, "sendto"), 5000, 5, bodyAt, 5, 0, nameAt, uint64(len(sa)))
				if tc.call == "sendmsg" {
					n = notifFor(nrFor(t, "sendmsg"), 5000, 5, hdrAt, 0)
				}
				got := make(chan missResult, 1)
				go func() { got <- s.handle(n, 90, tc.dst, nil) }()
				passTime(50 * time.Millisecond)
				if tc.edit != nil {
					s.f.mu.Lock()
					tc.edit(s, sa, hdr)
					s.f.mu.Unlock()
				}
				r := <-got
				last, _ := s.f.lastResp()
				continued := last.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0
				if r.took != 100*time.Millisecond || continued != (tc.edit == nil) || r.line == nil || r.line.Rule != tc.rule {
					t.Errorf("after %v: continued %v, line %+v, want continued %v under %s", r.took, continued, r.line, tc.edit == nil, tc.rule)
				}
			})
		})
	}
}

// TestTheModelsAddressIsTheModelsFirst: an allowed name and the model's name both answer one new address, one a while
// after the other. No connect reaches it through the allowed name, whether it waits for the lookups, comes while they are
// under way for another reason, or follows a lookup that another port of the allowed name was due.
func TestTheModelsAddressIsTheModelsFirst(t *testing.T) {
	const model, api = "model.example.com", "api.example.com"
	for _, late := range []string{model, api} {
		for _, behind := range []time.Duration{0, time.Millisecond, 50 * time.Millisecond, 1500 * time.Millisecond} {
			for _, via := range []string{"the connect itself", "a question", "another port"} {
				t.Run(fmt.Sprintf("%s %v behind, %s", late, behind, via), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						var own atomic.Bool
						lookup := &movedLookup{answer: func(host string) []netip.Addr {
							if !own.Load() {
								return []netip.Addr{netip.MustParseAddr("198.51.100.77")} // New's own lookup of the model's name
							}
							if host == late {
								passTime(behind)
							}
							return []netip.Addr{netip.MustParseAddr(movedAddr)}
						}}
						second := missName("tcp://"+api+":8443", api, agent.ProtoTCP)
						second.Port = 8443
						s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://"+api+":443", api, agent.ProtoTCP), second}, model: model, lookup: lookup})
						own.Store(true)
						passTime(time.Minute)
						var first sync.WaitGroup
						switch via {
						case "a question":
							first.Go(func() { s.connect(sceneResolver) })
						case "another port":
							first.Go(func() { s.connect("198.51.100.200:8443") })
						}
						for range 40 {
							if r := s.connect(movedAddr + ":443"); r.errno == 0 {
								t.Fatalf("a connect to the model's address was made under %s", r.line.Rule)
							}
							passTime(100 * time.Microsecond)
						}
						passTime(2 * time.Second)
						s.wantRefused(movedAddr, s.connect(movedAddr+":443"), "models["+model+":443]")
						first.Wait()
					})
				})
			}
		}
	}
}

// TestTheModelsAddressStaysTheModels: nor does a connect reach it when a question's lookups and a refused destination's
// overlap and the model's name answers the second with another address, or when an ordinary lookup of the allowed names
// brings it.
func TestTheModelsAddressStaysTheModels(t *testing.T) {
	const model, api = "model.example.com", "api.example.com"
	one := func(addr string) []netip.Addr { return []netip.Addr{netip.MustParseAddr(addr)} }
	t.Run("overlapping lookups", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var models, apis atomic.Int64
			s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://"+api+":443", api, agent.ProtoTCP)}, model: model,
				lookup: &movedLookup{answer: func(host string) []netip.Addr {
					if host == model {
						switch models.Add(1) {
						case 1:
							return one("198.51.100.77") // New's own
						case 2:
							passTime(60 * time.Millisecond)
							return one(movedAddr)
						}
						return one("203.0.113.10")
					}
					if apis.Add(1) == 1 {
						passTime(60 * time.Millisecond)
						return one(movedAddr)
					}
					passTime(200 * time.Millisecond)
					return one("203.0.113.10")
				}}})
			passTime(time.Minute)
			var both sync.WaitGroup
			both.Go(func() { s.connect(sceneResolver) })
			passTime(20 * time.Millisecond)
			both.Go(func() { s.connect("198.51.100.200:443") })
			both.Wait()
			if models.Load() != 3 || apis.Load() != 2 || s.allow.Match(netip.MustParseAddrPort(movedAddr+":443"), protoTCP) == nil {
				t.Fatalf("the lookups did not overlap: %d of the model's name, %d of the other", models.Load(), apis.Load())
			}
			s.wantRefused(movedAddr, s.connect(movedAddr+":443"), "models["+model+":443]")
		})
	})
	t.Run("an ordinary lookup", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var models atomic.Int64
			allow := missName("tcp://"+api+":443", api, agent.ProtoTCP)
			allow.ResolvedAt, allow.TTL = time.Now(), time.Minute
			s := newMissScene(t, missSetup{allow: []agent.NetRule{allow}, model: model, lookup: &movedLookup{answer: func(host string) []netip.Addr {
				if host == model && models.Add(1) == 1 {
					return one("198.51.100.77")
				}
				return one(movedAddr)
			}}})
			passTime(time.Minute)
			if err := s.allow.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			if s.allow.Match(netip.MustParseAddrPort(movedAddr+":443"), protoTCP) == nil {
				t.Fatal("the allowed name does not hold the address")
			}
			s.wantRefused(movedAddr, s.connect(movedAddr+":443"), "models["+model+":443]")
		})
	})
}

// TestABlockThatLandsWhileAQuestionWaits: a connect to the resolver that waits is refused by a live block that lands
// meanwhile, as one that comes then is.
func TestABlockThatLandsWhileAQuestionWaits(t *testing.T) {
	for _, proto := range []string{protoTCP, protoUDP} {
		t.Run(proto, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)},
					lookup: &movedLookup{hold: 200 * time.Millisecond}})
				if proto == protoUDP {
					s.f.sockType, s.f.sockProto = unix.SOCK_DGRAM, unix.IPPROTO_UDP
				}
				passTime(time.Minute)
				got := make(chan missResult, 1)
				go func() { got <- s.connect(sceneResolver) }()
				passTime(50 * time.Millisecond)
				s.blocks.Store(liveBlockOf(liveblock.KindNet, sceneResolver))
				r := <-got
				if rule := (liveblock.Entry{Kind: liveblock.KindNet, Value: sceneResolver}).Rule(); r.errno == 0 || r.line.Rule != rule || len(s.f.connects) != 0 || r.took != 200*time.Millisecond {
					t.Errorf("errno %d under %s after %v with %d connects, want the block's refusal", r.errno, r.line.Rule, r.took, len(s.f.connects))
				}
			})
		})
	}
}

// TestManyConnectsToOneNewAddress: a program that opens forty connections at once to an allowed host whose address has
// just changed gets them all, after one lookup.
func TestManyConnectsToOneNewAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)},
			lookup: &movedLookup{hold: 5 * time.Millisecond}})
		var all sync.WaitGroup
		for range 40 {
			all.Go(func() { s.wantMade(movedAddr, s.connect(movedAddr+":443"), "net[tcp://api.example.com:443]") })
		}
		all.Wait()
		if n := s.lookup.calls.Load(); n != 1 {
			t.Errorf("%d lookups, want one", n)
		}
	})
}

// TestTheStageAfterALookupIsDeciding: a pause that times out later names what the handler does then, not the lookup.
func TestTheStageAfterALookupIsDeciding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)},
			lookup: &movedLookup{hold: 5 * time.Millisecond}})
		sa := sockaddrIn4(movedAddr, 443)
		n := notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(sa)))
		n.recvAt = time.Now()
		c, r, d := s.l.table.Load(), s.l.newReader(n), parseSockaddr(sa)
		tg := target{proto: protoTCP, dec: s.l.decide(c, r, d, protoTCP, true, false)}
		if !s.l.lookAgain(n, c, r, &tg, d, true) || !tg.dec.allowed {
			t.Fatal("not admitted")
		}
		if n.stage != stageDeciding || time.Duration(n.stageAt) != 5*time.Millisecond {
			t.Errorf("the stage is %q since %v, want deciding since the lookup's end", stageWords[n.stage], time.Duration(n.stageAt))
		}
	})
}

// TestABlockedNameIsNotProbed: a live block on a name refuses a lookup's address probe to its address as it refuses the
// connect there, whether or not the block itself knows the address.
func TestABlockedNameIsNotProbed(t *testing.T) {
	s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP)}})
	s.f.sockType, s.f.sockProto, s.f.shutErr = unix.SOCK_DGRAM, unix.IPPROTO_UDP, unix.ENOTCONN
	s.wantMade(knownAddr, s.connect(knownAddr+":443"), ruleLookupProbe)
	s.blocks.Store(liveBlockOf(liveblock.KindNet, "api.example.com:443"))
	r := s.connect(knownAddr + ":443")
	if r.errno != int32(unix.EACCES) || r.line == nil || r.line.Verdict != record.VerdictRefused {
		t.Errorf("errno %d, line %+v, want the probe refused", r.errno, r.line)
	}
}

// TestTheWordsWhenTheLookupsAreUsedUp: a refusal past the lookups a run may make in a minute says that, and not that a
// lookup did not return the address.
func TestTheWordsWhenTheLookupsAreUsedUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Two ports of a name each: one alone never uses up the rounds, since a name rests AgainSpacing.
		docs := missName("tcp://docs.example.com:8443", "docs.example.com", agent.ProtoTCP)
		docs.Port = 8443
		s := newMissScene(t, missSetup{allow: []agent.NetRule{missName("tcp://api.example.com:443", "api.example.com", agent.ProtoTCP), docs}})
		for i := range dns.AgainRounds + 1 {
			want := "an address Tego's own lookups of api.example.com did not return"
			port := uint16(443)
			if i%2 == 1 {
				want, port = "an address Tego's own lookups of docs.example.com did not return", 8443
			}
			if i == dns.AgainRounds {
				want = "an address Tego did not know for api.example.com yet: Tego had just made as many lookups as it makes in a minute"
			}
			if r := s.connect(netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), port).String()); r.what != want {
				t.Errorf("connect %d: the line says %q, want %q", i, r.what, want)
			}
			passTime(dns.AgainSpacing / 2)
		}
	})
}
