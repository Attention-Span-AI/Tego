// SPDX-License-Identifier: AGPL-3.0-only

package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// passTime moves a synctest bubble's clock on by d, and waits for what else falls due at that moment; no real time
// passes. Use it nowhere else.
func passTime(d time.Duration) {
	<-time.After(d)
	synctest.Wait()
}

// settle waits until r has nothing left worth waiting for, and returns how long that took.
func settle(r *Round) time.Duration {
	start := time.Now()
	for {
		ended, more := r.Next()
		if !more {
			return time.Since(start)
		}
		<-ended
	}
}

// namesOn is a set over one entry on port 443 for each host, whose first answer is 192.0.2.1 and is not due for an hour.
func namesOn(lookup agent.Resolver, hosts ...string) *Set {
	var rules []agent.NetRule
	for _, h := range hosts {
		r := hostRule(h, 443, "192.0.2.1")
		r.ResolvedAt, r.TTL = time.Now(), time.Hour
		rules = append(rules, r)
	}
	return NewSet(rules, nil, Options{Lookup: lookup})
}

func holds443(s *Set, addr string) bool {
	return s.Match(netip.AddrPortFrom(netip.MustParseAddr(addr), 443), ProtoTCP) != nil
}

// TestAgainBringsWhatTheNameAnswersNow: a lookup out of turn makes the name's answer its latest in every set that names
// it, at once, and keeps the address it had, as an ordinary lookup does.
func TestAgainBringsWhatTheNameAnswersNow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lk := newLookup()
		lk.answers["api.example.test"] = [][]netip.Addr{addrs("203.0.113.9")}
		var order []string
		refuses, allows := namesOn(lk, "api.example.test"), namesOn(lk, "api.example.test", "other.example.test")
		told := false // the answers of the two names can come in one step or in two
		a := NewAgain(Follower{}, Follower{Set: refuses, After: func() {
			order = append(order, "refuses")
			if !told && holds443(allows, "203.0.113.9") {
				t.Error("the set that allows held the address before what follows the set that refuses knew it")
			}
			told = told || holds443(refuses, "203.0.113.9")
		}}, Follower{Set: allows, After: func() { order = append(order, "allows") }})
		defer a.Close()
		r := a.Look(443)
		settle(r)
		if !holds443(refuses, "203.0.113.9") || !holds443(allows, "203.0.113.9") || !holds443(allows, "192.0.2.1") {
			t.Error("a set lacks the new address, or lost the one it had")
		}
		if !slices.Equal(order[:min(len(order), 2)], []string{"refuses", "allows"}) || lk.callCount("api.example.test") != 1 {
			t.Errorf("told %v after %d lookups, want one lookup and the refusing set first", order, lk.callCount("api.example.test"))
		}
		if n := lk.callCount("other.example.test"); n != 1 {
			t.Errorf("the port's other name was looked up %d times, want once", n)
		}
	})
}

// TestAgainIsBounded: however often a port is asked for, a name is looked up once in AgainSpacing and a run starts
// AgainRounds rounds in AgainWindow; another port's names and a port of no name cost nothing.
func TestAgainIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lk := newLookup()
		lk.answers["api.example.test"] = [][]netip.Addr{addrs("203.0.113.9")}
		a := NewAgain(Follower{Set: namesOn(lk, "api.example.test")})
		defer a.Close()
		start := time.Now()
		var at []time.Duration
		for time.Since(start) < 3*AgainWindow {
			before := lk.callCount("api.example.test")
			settle(a.Look(443))
			a.Look(8443)
			if lk.callCount("api.example.test") != before {
				at = append(at, time.Since(start))
			}
			passTime(100 * time.Millisecond)
		}
		if len(at) != 3*AgainRounds {
			t.Errorf("%d lookups in three minutes, want %d", len(at), 3*AgainRounds)
		}
		for i := 1; i < len(at); i++ {
			if at[i]-at[i-1] < AgainSpacing {
				t.Errorf("two lookups of one name %v apart, want at least %v", at[i]-at[i-1], AgainSpacing)
			}
		}
	})
	synctest.Test(t, func(t *testing.T) {
		// Many names, each asked for by a port of its own: the names' spacing does not bound these, the rounds do.
		lk := newLookup()
		var rules []agent.NetRule
		for i := range 100 {
			host := string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.test"
			lk.answers[host] = [][]netip.Addr{addrs("203.0.113.9")}
			r := hostRule(host, 1000+i)
			rules = append(rules, r)
		}
		a := NewAgain(Follower{Set: NewSet(rules, nil, Options{Lookup: lk})})
		defer a.Close()
		for i := range 100 {
			settle(a.Look(uint16(1000 + i)))
		}
		total := 0
		for host := range lk.answers {
			total += lk.callCount(host)
		}
		if total != AgainRounds {
			t.Errorf("%d lookups at once, want %d", total, AgainRounds)
		}
	})
}

// TestASilentResolverIsWaitedForOnce: a name whose lookup does not answer in time is looked up again, but nobody waits
// for it, until it answers; the names beside it are waited for as ever.
func TestASilentResolverIsWaitedForOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lk := &partlySilent{silent: map[string]bool{"dead.example.test": true}}
		s := namesOn(lk, "dead.example.test", "live.example.test")
		a := NewAgain(Follower{Set: s})
		defer a.Close()
		first := a.Look(443)
		if d := settle(first); d != AgainTimeout {
			t.Errorf("the first round took %v, want its whole %v", d, AgainTimeout)
		}
		if first.Answered() {
			t.Error("a round with a name that had answered before and did not now says it was complete")
		}
		if !holds443(s, "203.0.113.9") || !holds443(s, "192.0.2.1") {
			t.Error("the name that answered did not get its address, or the other lost its own")
		}
		for range 3 {
			passTime(AgainSpacing)
			r := a.Look(443)
			if d := settle(r); d != 0 {
				t.Errorf("a later round was waited for %v, want no wait for a name that does not answer", d)
			}
			if !r.Answered() {
				t.Error("a round is not complete because a name fails that failed before")
			}
			passTime(AgainTimeout)
		}
		lk.set("dead.example.test", false)
		settle(a.Look(443))
		passTime(AgainTimeout)
		lk.set("dead.example.test", true)
		if d := settle(a.Look(443)); d != AgainTimeout {
			t.Errorf("after the name had answered, the round was waited for %v, want %v", d, AgainTimeout)
		}
	})
}

// partlySilent answers 203.0.113.9 for every name but the silent ones, whose lookups end with their context.
type partlySilent struct {
	mu     sync.Mutex
	silent map[string]bool
}

func (p *partlySilent) set(host string, silent bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.silent[host] = silent
}

func (p *partlySilent) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	p.mu.Lock()
	silent := p.silent[host]
	p.mu.Unlock()
	if silent {
		<-ctx.Done()
	}
	if ctx.Err() != nil {
		return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
	}
	return addrs("203.0.113.9"), nil
}

// TestSilentNamesLeaveRoomForTheOthers: more names that do not answer than lookups run at a time, and a name behind them
// in the queue that does. The next round no longer waits for them; this one is over after its time all the same.
func TestSilentNamesLeaveRoomForTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lk := &partlySilent{silent: map[string]bool{}}
		var hosts []string
		for i := range 3 * againParallel {
			host := string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.test"
			hosts = append(hosts, host)
			lk.silent[host] = true
		}
		a := NewAgain(Follower{Set: namesOn(lk, hosts...)})
		defer a.Close()
		if d := settle(a.Look(443)); d != AgainTimeout {
			t.Errorf("the round took %v, want %v", d, AgainTimeout)
		}
	})
}

// TestALookupOutOfTurnDoesNotWaitForAnOrdinaryOne: a refresh held up by a name that does not answer stops neither the
// lookup out of turn nor its answer, and when its own older answer comes at last it is an earlier one, not the latest.
func TestALookupOutOfTurnDoesNotWaitForAnOrdinaryOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slow := &slowFirst{hold: 3 * time.Second, first: addrs("198.51.100.7"), then: addrs("203.0.113.9")}
		s := NewSet([]agent.NetRule{hostRule("api.example.test", 443)}, nil, Options{Lookup: slow, Timeout: 5 * time.Second})
		done := make(chan error, 1)
		go func() { done <- s.Refresh(t.Context()) }()
		passTime(time.Second)
		a := NewAgain(Follower{Set: s})
		defer a.Close()
		if d := settle(a.Look(443)); d != 0 || !holds443(s, "203.0.113.9") {
			t.Errorf("after %v the set does not hold the answer of the lookup out of turn", d)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if latest := s.snap.Load().rules[0].addrs; !slices.Equal(latest, addrs("203.0.113.9")) || !holds443(s, "198.51.100.7") {
			t.Errorf("the latest answer is %v and the older one is held: %v", latest, holds443(s, "198.51.100.7"))
		}
	})
}

// TestAReaderFindsNothingThatWasNotFollowed: an ordinary refresh begun behind a round's lookup stores the new address
// first, and its caller has not told what follows the set yet. The round's own answer changes nothing, and yet a reader
// who waited for it finds the address with the follower told.
func TestAReaderFindsNothingThatWasNotFollowed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slow := &slowFirst{hold: 500 * time.Millisecond, first: addrs("203.0.113.9"), then: addrs("203.0.113.9")}
		r := hostRule("api.example.test", 443, "192.0.2.1")
		r.ResolvedAt = time.Now()
		s := NewSet([]agent.NetRule{r}, nil, Options{Lookup: slow})
		passTime(r.TTL - 100*time.Millisecond) // due for the ordinary refresh in 100 ms
		followed := 0
		a := NewAgain(Follower{Set: s, After: func() { followed++ }})
		defer a.Close()
		round := a.Look(443)
		passTime(200 * time.Millisecond)
		if err := s.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !holds443(s, "203.0.113.9") {
			t.Fatal("the ordinary refresh did not store the address")
		}
		settle(round)
		a.Read(func() {
			if followed != 1 {
				t.Errorf("what follows the set was told %d times, want once", followed)
			}
		})
	})
}

// TestALiveNameIsAskedBeforeSilentOnes: more names that do not answer than lookups run at a time stand before one that
// does. The first round shows which they are; the second asks for the live one first.
func TestALiveNameIsAskedBeforeSilentOnes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lk := &partlySilent{silent: map[string]bool{}}
		var hosts []string
		for i := range againParallel {
			host := string(rune('a'+i)) + ".example.test"
			hosts = append(hosts, host)
			lk.silent[host] = true
		}
		s := namesOn(lk, append(hosts, "live.example.test")...)
		a := NewAgain(Follower{Set: s})
		defer a.Close()
		settle(a.Look(443))
		if holds443(s, "203.0.113.9") {
			t.Fatal("the live name was asked in the first round, which this test does not mean to show")
		}
		passTime(time.Second)
		if d := settle(a.Look(443)); d != 0 || !holds443(s, "203.0.113.9") {
			t.Errorf("after %v of the second round the live name's address is held: %v, want it at once", d, holds443(s, "203.0.113.9"))
		}
	})
}

// lateNames answers 203.0.113.9 for every name, each after its own time.
type lateNames map[string]time.Duration

func (l lateNames) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	select {
	case <-time.After(l[host]):
		return addrs("203.0.113.9"), nil
	case <-ctx.Done():
		return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
	}
}

// TestARefusedNamesAnswerComesFirst: whenever a set that allows holds an address a round brought, the set that refuses
// holds it too, however late the refused name's answer is and whichever port the round was for. A refused name that does
// not answer in a round's time is not waited for again.
func TestARefusedNamesAnswerComesFirst(t *testing.T) {
	entry := func(host string, port int) agent.NetRule {
		r := hostRule(host, port, "192.0.2.1")
		r.ResolvedAt, r.TTL = time.Now(), time.Hour
		return r
	}
	ahead := func(a *Again) *Round { return a.Ahead() }
	look := func(port uint16) func(*Again) *Round { return func(a *Again) *Round { return a.Look(port) } }
	for _, tc := range []struct {
		name string
		late time.Duration
		ask  func(*Again) *Round
	}{
		{"a refused destination's port", 50 * time.Millisecond, look(443)},
		{"nearly a round late", 1900 * time.Millisecond, look(443)},
		{"another port of the allowed name", 50 * time.Millisecond, look(8443)},
		{"a question", 50 * time.Millisecond, ahead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lk := lateNames{"model.example.test": tc.late}
				refuses := NewSet([]agent.NetRule{entry("model.example.test", 443)}, nil, Options{Lookup: lk})
				allows := NewSet([]agent.NetRule{entry("api.example.test", 443), entry("api.example.test", 8443)}, nil, Options{Lookup: lk})
				a := NewAgain(Follower{Set: refuses, Refuses: true}, Follower{Set: allows})
				defer a.Close()
				passTime(time.Minute)
				r := tc.ask(a)
				for range int(tc.late/(10*time.Millisecond)) - 1 {
					passTime(10 * time.Millisecond)
					if holds443(allows, "203.0.113.9") && !holds443(refuses, "203.0.113.9") {
						t.Fatal("the address is allowed before the set that refuses it holds it")
					}
				}
				if settle(r); !holds443(allows, "203.0.113.9") || !holds443(refuses, "203.0.113.9") {
					t.Error("a set lacks the address after the round")
				}
			})
		})
	}
	t.Run("a refused name looked up a moment ago", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			lk := lateNames{}
			refuses := NewSet([]agent.NetRule{entry("model.example.test", 443)}, nil, Options{Lookup: lk})
			allows := NewSet([]agent.NetRule{entry("api.example.test", 443), entry("b.example.test", 8443), entry("api.example.test", 8443)}, nil, Options{Lookup: lk})
			a := NewAgain(Follower{Set: refuses, Refuses: true}, Follower{Set: allows})
			defer a.Close()
			settle(a.Look(443))
			passTime(time.Second)
			if n := refuses.Stats().Lookups; n != 1 {
				t.Fatalf("%d lookups of the refused name, want one", n)
			}
			settle(a.Look(8443)) // b.example.test is due, and stands on no port of the model's
			if n := refuses.Stats().Lookups; n != 1 {
				t.Errorf("%d lookups of the refused name, want none for a name beside it on no port", n)
			}
			passTime(1500 * time.Millisecond)
			settle(a.Look(8443)) // api.example.test is due, and stands on the model's port too
			if n := refuses.Stats().Lookups; n != 2 {
				t.Errorf("%d lookups of the refused name, want a second, whatever its rest", n)
			}
		})
	})
	t.Run("a refused name that does not answer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			lk := lateNames{"model.example.test": time.Hour}
			refuses := NewSet([]agent.NetRule{entry("model.example.test", 443)}, nil, Options{Lookup: lk})
			allows := NewSet([]agent.NetRule{entry("api.example.test", 443)}, nil, Options{Lookup: lk})
			a := NewAgain(Follower{Set: refuses, Refuses: true}, Follower{Set: allows})
			defer a.Close()
			if d := settle(a.Look(443)); d != AgainTimeout || !holds443(allows, "203.0.113.9") {
				t.Errorf("after %v the allowed name's address is held: %v, want it after %v", d, holds443(allows, "203.0.113.9"), AgainTimeout)
			}
			passTime(time.Second)
			if d := settle(a.Look(443)); d != 0 {
				t.Errorf("the next round was waited for %v, want no wait for a name that does not answer", d)
			}
		})
	})
}

// scripted answers the n-th lookup of a host (n from 1) with the address say gives, after the time it gives; no address is
// a failure of the resolver's.
type scripted struct {
	mu    sync.Mutex
	calls map[string]int
	say   func(host string, n int) (after time.Duration, addr string)
}

func (s *scripted) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[host]++
	after, addr := s.say(host, s.calls[host])
	s.mu.Unlock()
	select {
	case <-time.After(after):
	case <-ctx.Done():
		return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
	}
	if addr == "" {
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	return addrs(addr), nil
}

// asked is how many lookups of names were made, and of all.
func (s *scripted) asked() (names, lookups int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.calls {
		lookups += n
	}
	return len(s.calls), lookups
}

// TestALateAnswerIsHeld: of two lookups of a name that overlap, the first to begin can be the last to end. Its address is
// then held as an earlier answer in every set, so the set that refuses has each address the set that allows was given.
func TestALateAnswerIsHeld(t *testing.T) {
	const early, later = "203.0.113.9", "203.0.113.10"
	say := func(host string, n int) (time.Duration, string) {
		switch {
		case n == 1:
			return 60 * time.Millisecond, early
		case host == "model.example.test":
			return time.Millisecond, later
		}
		return 200 * time.Millisecond, later
	}
	for name, overlap := range map[string]func(t *testing.T, a *Again, refuses *Set){
		"a refused destination": func(_ *testing.T, a *Again, _ *Set) { a.Look(443) },
		"an ordinary lookup of the refused name": func(t *testing.T, _ *Again, refuses *Set) {
			if err := refuses.Refresh(t.Context()); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lk := &scripted{say: say}
				r := hostRule("model.example.test", 443, "192.0.2.1")
				r.ResolvedAt, r.TTL = time.Now(), time.Minute
				refuses, allows := NewSet([]agent.NetRule{r}, nil, Options{Lookup: lk}), namesOn(lk, "api.example.test")
				a := NewAgain(Follower{Set: refuses, Refuses: true}, Follower{Set: allows})
				defer a.Close()
				passTime(time.Minute)
				a.Ahead()
				passTime(20 * time.Millisecond)
				overlap(t, a, refuses)
				for _, after := range []time.Duration{time.Millisecond, 100 * time.Millisecond, time.Second, 3 * time.Minute} {
					passTime(after)
					if holds443(allows, early) && !holds443(refuses, early) {
						t.Fatalf("%v later the set that allows holds an address the set that refuses lacks", after)
					}
				}
				if !holds443(allows, early) || !holds443(refuses, later) {
					t.Errorf("the allowed name's first answer is held: %v, the refused name's latest: %v", holds443(allows, early), holds443(refuses, later))
				}
				if passTime(KeepEarlier); holds443(refuses, early) {
					t.Error("a late answer is held past its time")
				}
			})
		})
	}
}

// TestALateAnswerTakesItsPlace: a late answer's addresses stand among the earlier ones by the time its lookup began, an
// address answered later keeps its later time, and the latest answer stays the latest.
func TestALateAnswerTakesItsPlace(t *testing.T) {
	now := time.Now()
	s := namesOn(nil, "api.example.test")
	answer := func(ago time.Duration, given ...string) {
		s.merge(now.Add(-ago), []looked{{host: "api.example.test", addrs: addrs(given...)}})
	}
	s.snap.Load().rules[0].resolvedAt = now.Add(-10 * time.Second)
	answer(8*time.Second, "203.0.113.1")
	answer(4*time.Second, "203.0.113.2")
	answer(2*time.Second, "203.0.113.3")
	answer(6*time.Second, "203.0.113.4", "203.0.113.3", "203.0.113.2") // begun third, ended last
	r := s.snap.Load().rules[0]
	var got []string
	for _, e := range r.earlier {
		got = append(got, e.addr.String()+" "+now.Sub(e.at).String())
	}
	if want := []string{"192.0.2.1 10s", "203.0.113.1 8s", "203.0.113.4 6s", "203.0.113.2 4s"}; !slices.Equal(got, want) {
		t.Errorf("earlier addresses %q, want %q", got, want)
	}
	if !slices.Equal(r.addrs, addrs("203.0.113.3")) || !r.resolvedAt.Equal(now.Add(-2*time.Second)) {
		t.Errorf("the latest answer is %v of %v ago", r.addrs, now.Sub(r.resolvedAt))
	}
}

// TestAnOrdinaryLookupComesAfterTheRefusedNames: a Set's own Refresh looks up the refused names on its names' ports too,
// and writes nothing before their answers; it waits for a refused name that does not answer once.
func TestAnOrdinaryLookupComesAfterTheRefusedNames(t *testing.T) {
	const shared = "203.0.113.9"
	due := func(host string, port int) agent.NetRule {
		r := hostRule(host, port, "192.0.2.1")
		r.ResolvedAt, r.TTL = time.Now(), time.Minute
		return r
	}
	synctest.Test(t, func(t *testing.T) {
		var late atomic.Int64
		lk := &scripted{say: func(host string, _ int) (time.Duration, string) {
			if host == "api.example.test" {
				return time.Millisecond, shared
			}
			return time.Duration(late.Load()), shared
		}}
		refuses := NewSet([]agent.NetRule{hostRule("model.example.test", 443, "192.0.2.1"), hostRule("far.example.test", 8443, "192.0.2.1")}, nil, Options{Lookup: lk})
		allows := NewSet([]agent.NetRule{due("api.example.test", 443)}, nil, Options{Lookup: lk})
		a := NewAgain(Follower{Set: refuses, Refuses: true}, Follower{Set: allows})
		defer a.Close()
		refresh := func(models time.Duration) (took time.Duration) {
			t.Helper()
			late.Store(int64(models))
			passTime(time.Minute)
			start, ended := time.Now(), make(chan time.Duration, 1)
			go func() {
				if err := allows.Refresh(t.Context()); err != nil {
					t.Error(err)
				}
				ended <- time.Since(start)
			}()
			for {
				select {
				case took = <-ended:
					return took
				case <-time.After(10 * time.Millisecond):
					if holds443(allows, shared) && !holds443(refuses, shared) {
						t.Fatal("the address is allowed before the set that refuses it holds it")
					}
				}
			}
		}
		if took := refresh(300 * time.Millisecond); took != 300*time.Millisecond || !holds443(allows, shared) || !holds443(refuses, shared) {
			t.Errorf("an ordinary lookup took %v; the address is allowed: %v, refused: %v", took, holds443(allows, shared), holds443(refuses, shared))
		}
		if _, lookups := lk.asked(); lookups != 2 {
			t.Errorf("%d lookups, want the allowed name's and that of the refused name on its port", lookups)
		}
		if took := refresh(time.Hour); took != AgainTimeout {
			t.Errorf("an ordinary lookup beside a silent refused name took %v, want %v", took, AgainTimeout)
		}
		if took := refresh(time.Hour); took != time.Millisecond {
			t.Errorf("the next one took %v, want no wait for a name that does not answer", took)
		}
		passTime(time.Minute)
		late.Store(0)
		if settle(a.Look(443)); !holds443(refuses, shared) { // the refused name answers again, and is waited for again
			t.Fatal("the refused name's answer is not held")
		}
		late.Store(int64(time.Hour))
		passTime(time.Minute)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		if err := allows.Refresh(ctx); err == nil || time.Since(start) != 100*time.Millisecond {
			t.Errorf("a refresh whose run ends meanwhile came to %v after %v", err, time.Since(start))
		}
		a.Close()
		if took := refresh(time.Hour); took != time.Millisecond {
			t.Errorf("one after the end of the run took %v", took)
		}
	})
}

// TestManyNames: a contract of a thousand names has each of them looked up, those asked for longest ago first, whatever a
// round's time holds; and never more than AgainLookups of one kind in AgainWindow.
func TestManyNames(t *testing.T) {
	const names = 1000
	hosts := make([]string, names)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("n%04d.example.test", i)
	}
	for _, tc := range []struct {
		name  string
		takes time.Duration
		ask   func(a *Again) *Round
	}{
		{"refused destinations, slow answers", 100 * time.Millisecond, func(a *Again) *Round { return a.Look(443) }},
		{"questions, slow answers", 100 * time.Millisecond, (*Again).Ahead},
		{"questions, answers at once", 0, (*Again).Ahead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lk := &scripted{say: func(string, int) (time.Duration, string) { return tc.takes, "203.0.113.9" }}
				a := NewAgain(Follower{Set: namesOn(lk, hosts...)})
				defer a.Close()
				passTime(time.Minute)
				if r := tc.ask(a); tc.takes > 0 {
					if settle(r); r.Answered() || !r.Open() || r.Spent() {
						t.Errorf("a round too short for its names: answered %v, open %v, spent %v", r.Answered(), r.Open(), r.Spent())
					}
				}
				passTime(AgainWindow)
				_, before := lk.asked()
				for minute := range 3 {
					start := time.Now()
					for time.Since(start) < AgainWindow {
						r := tc.ask(a)
						if settle(r); r.Answered() && len(r.lookups) < names {
							t.Errorf("a round of %d lookups says it has asked for every name", len(r.lookups))
						}
						passTime(time.Second)
					}
					asked, lookups := lk.asked()
					if n := lookups - before; n > AgainLookups {
						t.Errorf("minute %d: %d lookups, want at most %d", minute+1, n, AgainLookups)
					}
					if before = lookups; minute == 0 && asked != names {
						t.Errorf("%d of %d names were looked up in the first minute", asked, names)
					}
				}
			})
		})
	}
}

// TestARefusedNamesAnswerIsNotTheOthers: a round in which only a refused name was answered has said nothing of an address
// the allowed names may have.
func TestARefusedNamesAnswerIsNotTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lk := &scripted{say: func(host string, n int) (time.Duration, string) {
			if host == "api.example.test" && n <= 2 {
				return time.Millisecond, ""
			}
			return time.Millisecond, "203.0.113.9"
		}}
		a := NewAgain(Follower{Set: namesOn(lk, "model.example.test"), Refuses: true}, Follower{Set: namesOn(lk, "api.example.test")})
		defer a.Close()
		for i, want := range []bool{false, false, true} {
			r := a.Look(443)
			if settle(r); r.Answered() != want {
				t.Errorf("round %d: Answered %v, want %v", i+1, r.Answered(), want)
			}
			passTime(3 * time.Second)
		}
	})
}

// TestAheadIsBoundedApart: a program that asks without a pause has a name looked up every AheadMoving at the most once its
// answer has changed, every AheadStill before, in AgainRounds rounds a minute, one at a time; and all that takes nothing
// from the lookups for a refused destination.
func TestAheadIsBoundedApart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lk := newLookup()
		lk.answers["still.example.test"] = [][]netip.Addr{addrs("192.0.2.1")}
		lk.answers["moving.example.test"] = [][]netip.Addr{addrs("203.0.113.9")}
		s := namesOn(lk, "still.example.test", "moving.example.test")
		a := NewAgain(Follower{Set: s})
		defer a.Close()
		passTime(AheadStill)
		settle(a.Ahead())
		start := time.Now()
		for time.Since(start) < AgainWindow-100*time.Millisecond {
			passTime(100 * time.Millisecond)
			settle(a.Ahead())
		}
		still, moving := lk.callCount("still.example.test"), lk.callCount("moving.example.test")
		// The two do not always fall into one round, so the rounds are used up some seconds before the minute.
		if most := int(AgainWindow / AheadStill); still > most || still < most*2/3 {
			t.Errorf("a name whose answer does not change was looked up %d times in a minute, want at most %d and not far fewer", still, most)
		}
		if moving > AgainRounds || moving < AgainRounds*2/3 {
			t.Errorf("a name whose answer changed was looked up %d times in a minute, want at most %d and not far fewer", moving, AgainRounds)
		}
		before := lk.callCount("still.example.test")
		if settle(a.Look(443)); lk.callCount("still.example.test") != before+1 {
			t.Error("a name looked up ahead was not looked up for a refused destination")
		}
	})
	synctest.Test(t, func(t *testing.T) {
		lk := lateNames{"api.example.test": time.Second}
		a := NewAgain(Follower{Set: namesOn(lk, "api.example.test")})
		defer a.Close()
		passTime(AheadStill)
		first := a.Ahead()
		passTime(100 * time.Millisecond)
		if second := a.Ahead(); second != first {
			t.Error("a second round began while the first was under way")
		}
		if d := settle(a.Look(443)); d != time.Second {
			t.Errorf("a refused destination waited %v, want the round of its own to run beside the other", d)
		}
	})
}

// slowFirst takes hold over its first lookup and answers it with first; every later one it answers at once with then.
type slowFirst struct {
	mu          sync.Mutex
	calls       int
	hold        time.Duration
	first, then []netip.Addr
}

func (l *slowFirst) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	l.mu.Lock()
	l.calls++
	n := l.calls
	l.mu.Unlock()
	if n > 1 {
		return l.then, nil
	}
	select {
	case <-time.After(l.hold):
		return l.first, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TestAFailedLookupOutOfTurnTakesNothing: a name the resolver says has no address, or fails, keeps the addresses it had,
// and only the first counts as an answer.
func TestAFailedLookupOutOfTurnTakesNothing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		answered bool
	}{
		{"no such host", &net.DNSError{Err: "no such host", Name: "api.example.test", IsNotFound: true}, true},
		{"the server failed", errors.New("SERVFAIL"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lk := newLookup()
			lk.setErr("api.example.test", tc.err)
			s := namesOn(lk, "api.example.test")
			a := NewAgain(Follower{Set: s})
			defer a.Close()
			r := a.Look(443)
			settle(r)
			if !holds443(s, "192.0.2.1") || r.Answered() != tc.answered {
				t.Errorf("the address is kept: %v, answered %v, want true and %v", holds443(s, "192.0.2.1"), r.Answered(), tc.answered)
			}
		})
	}
}

// TestCloseEndsTheLookupsUnderWay: nothing of an Again outlives Close, and nothing starts after it.
func TestCloseEndsTheLookupsUnderWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := namesOn(&partlySilent{silent: map[string]bool{"dead.example.test": true}}, "dead.example.test")
		a := NewAgain(Follower{Set: s})
		r := a.Look(443)
		start := time.Now()
		a.Close()
		if d := time.Since(start); d != 0 {
			t.Errorf("Close took %v", d)
		}
		settle(r)
		if _, more := a.Look(443).Next(); more {
			t.Error("a lookup started after Close")
		}
		(*Again)(nil).Close()
		if NewAgain(Follower{}) != nil {
			t.Error("an Again over no set")
		}
	})
}
