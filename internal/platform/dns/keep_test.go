// SPDX-License-Identifier: AGPL-3.0-only

package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// rotatingLookup answers each lookup of a name with addresses no earlier lookup of it gave, as a round-robin name
// or a CDN with a short TTL does: lookup n of host h answers per addresses 10.h.n.1 and up, h being the number in
// the host's name ("h3.example.test"), 0 without one.
type rotatingLookup struct {
	mu    sync.Mutex
	per   int
	calls map[string]int
}

func (r *rotatingLookup) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	r.calls[host]++
	return rotated(host, r.calls[host], r.per), nil
}

// rotated is the answer rotatingLookup gives lookup n of host, n from 1.
func rotated(host string, n, per int) []netip.Addr {
	var h int
	_, _ = fmt.Sscanf(host, "h%d.", &h)
	out := make([]netip.Addr, per)
	for i := range per {
		out[i] = netip.AddrFrom4([4]byte{10, byte(h), byte(n), byte(i + 1)})
	}
	return out
}

// clockSet is a set over host entries on port 443 whose clock the test moves.
type clockSet struct {
	*Set
	t     *testing.T
	now   time.Time
	rules []agent.NetRule
}

// newClockSet is a set over one entry per host, each compiled at start with 192.0.2.1 as its answer and ttl
// between its lookups.
func newClockSet(t *testing.T, start time.Time, opts Options, ttl time.Duration, hosts ...string) *clockSet {
	t.Helper()
	c := &clockSet{t: t, now: start}
	for _, h := range hosts {
		r := hostRule(h, 443, "192.0.2.1")
		r.ResolvedAt, r.TTL = start, ttl
		c.rules = append(c.rules, r)
	}
	opts.Now = func() time.Time { return c.now }
	c.Set = NewSet(c.rules, nil, opts)
	return c
}

// refreshAt moves the clock to start+d and refreshes.
func (c *clockSet) refreshAt(start time.Time, d time.Duration) {
	c.t.Helper()
	c.now = start.Add(d)
	if err := c.Refresh(context.Background()); err != nil {
		c.t.Fatal(err)
	}
}

func (c *clockSet) admits(addr string) bool {
	return c.Match(netip.AddrPortFrom(netip.MustParseAddr(addr), 443), ProtoTCP) != nil
}

// TestRotatingNameKeepsTheAddressOfItsEarlierAnswer is the refusal a person saw on an allowed name: a program of
// the run looks the name up itself and connects a little later, and in between the set's own lookup has brought
// another address of the same name. The address the name answered at lookup N must still be admitted after lookup
// N+1 (ADR 0176).
func TestRotatingNameKeepsTheAddressOfItsEarlierAnswer(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	s := newClockSet(t, start, Options{Lookup: &rotatingLookup{per: 1}}, time.Minute, "rotating.example.test")

	s.refreshAt(start, time.Minute) // lookup N answers 10.0.1.1
	if !s.admits("10.0.1.1") {
		t.Fatal("the address lookup N answered is not admitted")
	}
	s.refreshAt(start, 2*time.Minute) // lookup N+1 answers 10.0.2.1
	if !s.admits("10.0.2.1") {
		t.Fatal("the address lookup N+1 answered is not admitted")
	}
	if !s.admits("10.0.1.1") {
		t.Error("the address lookup N answered is refused after lookup N+1: a program that resolved the name a minute ago is refused an allowed host")
	}
	if !s.admits("192.0.2.1") {
		t.Error("the address the name answered at compile, two minutes ago, is refused")
	}
	if s.admits("10.0.3.1") {
		t.Error("an address no lookup has answered yet is admitted")
	}
}

// TestAnEarlierAddressIsRefusedAfterFiveMinutes is the bound (ADR 0176 decisions 1 and 2): an address is admitted
// for KeepEarlier after the last lookup that answered it and not a moment longer, judged when a destination is
// matched, with no lookup in between; and an address the name answers again is a latest one again, with a new time.
func TestAnEarlierAddressIsRefusedAfterFiveMinutes(t *testing.T) {
	if KeepEarlier != 5*time.Minute {
		t.Fatalf("KeepEarlier is %v: ADR 0176, SEMANTICS §5 and OPERATIONS say five minutes", KeepEarlier)
	}
	start := time.Unix(1_700_000_000, 0)
	lk := newLookup()
	lk.answers["rotating.example.test"] = [][]netip.Addr{addrs("192.0.2.2"), addrs("192.0.2.1"), addrs("192.0.2.3")}
	s := newClockSet(t, start, Options{Lookup: lk}, time.Minute, "rotating.example.test")

	s.refreshAt(start, time.Minute) // answers .2: .1 was last answered at the start
	s.now = start.Add(KeepEarlier - time.Second)
	if !s.admits("192.0.2.1") {
		t.Fatal("an earlier address is refused a second before its five minutes are up")
	}
	s.now = start.Add(KeepEarlier)
	if s.admits("192.0.2.1") {
		t.Fatal("an earlier address is admitted five minutes after the last lookup that answered it")
	}
	if got := s.Refreshed(s.rules)[0].IPs; !slices.Equal(got, addrs("192.0.2.2")) {
		t.Fatalf("the rows would hold %v five minutes after .1 was last answered, want the latest answer alone", got)
	}
	if !s.admits("192.0.2.2") {
		t.Fatal("the latest answer is refused")
	}

	// The name answers .1 again: it is the latest answer, and .2 is now the earlier one, timed from the lookup
	// that last answered it (one minute in), not from this one.
	s.refreshAt(start, 6*time.Minute)
	if got := s.Refreshed(s.rules)[0].IPs; !slices.Equal(got, addrs("192.0.2.1")) {
		t.Fatalf("after .1 is answered again the entry holds %v, want .1 alone: .2 was last answered five minutes before", got)
	}
	s.refreshAt(start, 7*time.Minute) // answers .3: .1 was last answered at six minutes
	s.now = start.Add(11*time.Minute - time.Second)
	if !s.admits("192.0.2.1") {
		t.Error("an address answered again does not get its five minutes from the lookup that answered it again")
	}
	s.now = start.Add(11 * time.Minute)
	if s.admits("192.0.2.1") {
		t.Error("an address answered again is admitted five minutes after that lookup")
	}
}

// TestAnAnswerOfUnknownTimeIsNotKept: a table whose entry carries no resolution time gives no time to count an
// earlier address from, so the first successful lookup replaces it whole.
func TestAnAnswerOfUnknownTimeIsNotKept(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	rule := hostRule("rotating.example.test", 443, "192.0.2.1")
	now := start
	s := NewSet([]agent.NetRule{rule}, nil, Options{Lookup: &rotatingLookup{per: 1}, Now: func() time.Time { return now }})
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := s.Refreshed([]agent.NetRule{rule})[0].IPs; !slices.Equal(got, addrs("10.0.1.1")) {
		t.Fatalf("the entry holds %v, want the answer alone", got)
	}
}

// TestAnEntryHoldsAtMostThirtyTwoEarlierAddresses is the cap on one entry (ADR 0176 decision 3): a name whose every
// answer is twelve new addresses holds its latest answer whole and the 32 earlier addresses answered last.
func TestAnEntryHoldsAtMostThirtyTwoEarlierAddresses(t *testing.T) {
	if MaxEarlier != 32 {
		t.Fatalf("MaxEarlier is %d: ADR 0176, SEMANTICS §5 and OPERATIONS say 32", MaxEarlier)
	}
	const per, host = 12, "h0.example.test"
	start := time.Unix(1_700_000_000, 0)
	s := newClockSet(t, start, Options{Lookup: &rotatingLookup{per: per}, MinTTL: time.Second}, 10*time.Second, host)
	const lookups = 6 // 10 s apart: every answer is inside its five minutes
	for n := 1; n <= lookups; n++ {
		s.refreshAt(start, time.Duration(n)*10*time.Second)
	}
	got := s.Refreshed(s.rules)[0].IPs
	if len(got) != per+MaxEarlier {
		t.Fatalf("the entry holds %d addresses, want the latest %d and %d earlier", len(got), per, MaxEarlier)
	}
	// Answers 6 (latest), 5 and 4 whole, and of answer 3 the 8 that are left once the entry holds 32.
	want := slices.Concat(rotated(host, 3, per)[4:], rotated(host, 4, per), rotated(host, 5, per), rotated(host, 6, per))
	if !slices.Equal(got, want) {
		t.Errorf("the entry holds\n%v, want the addresses answered last\n%v", got, want)
	}
	for _, gone := range slices.Concat(addrs("192.0.2.1"), rotated(host, 1, per), rotated(host, 2, per), rotated(host, 3, per)[:4]) {
		if s.Match(netip.AddrPortFrom(gone, 443), ProtoTCP) != nil {
			t.Errorf("%v, answered longest ago, is still admitted past the cap", gone)
		}
	}
}

// TestARunHoldsAtMostItsCapOfEarlierAddresses is the cap on a whole set (ADR 0176 decision 3): sixteen names that
// each reach their own cap hold 256 earlier addresses between them, every latest answer whole, and what went is
// what was answered longest ago.
func TestARunHoldsAtMostItsCapOfEarlierAddresses(t *testing.T) {
	if MaxEarlierPerSet != 256 {
		t.Fatalf("MaxEarlierPerSet is %d: ADR 0176, SEMANTICS §5 and OPERATIONS say 256", MaxEarlierPerSet)
	}
	const per, names = 12, 16
	hosts := make([]string, names)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("h%d.example.test", i)
	}
	start := time.Unix(1_700_000_000, 0)
	s := newClockSet(t, start, Options{Lookup: &rotatingLookup{per: per}, MinTTL: time.Second}, 10*time.Second, hosts...)
	const lookups = 6
	for n := 1; n <= lookups; n++ {
		s.refreshAt(start, time.Duration(n)*10*time.Second)
	}
	earlier := 0
	for i, r := range s.Refreshed(s.rules) {
		earlier += len(r.IPs) - per
		for _, a := range slices.Concat(rotated(hosts[i], lookups, per), rotated(hosts[i], lookups-1, per)) {
			if !slices.Contains(r.IPs, a) {
				t.Fatalf("%s lost %v, of its latest answer or the one before: the cap drops what was answered longest ago", hosts[i], a)
			}
		}
		for _, a := range rotated(hosts[i], 3, per) {
			if slices.Contains(r.IPs, a) {
				t.Fatalf("%s still holds %v of its third answer while the run is over its cap", hosts[i], a)
			}
		}
	}
	if earlier != MaxEarlierPerSet {
		t.Fatalf("the set holds %d earlier addresses, want %d", earlier, MaxEarlierPerSet)
	}
}

// TestMaxStaleBoundsAnEarlierAddress is ADR 0176 decision 4: a contract that bounds how long an answer may be used
// past its TTL bounds an earlier address by the same time, when that is less than five minutes; nothing makes it
// longer.
func TestMaxStaleBoundsAnEarlierAddress(t *testing.T) {
	for _, tc := range []struct {
		stale time.Duration
		// lookup is when the lookup that drops the compiled address runs: a bounded grant is renewed ahead of
		// its deadline (due), so at max_stale 0 that is before the 60 s TTL.
		lookup time.Duration
		keep   time.Duration
	}{
		{0, 50 * time.Second, time.Minute},
		{30 * time.Second, time.Minute, 90 * time.Second},
		{24 * time.Hour, time.Minute, KeepEarlier},
	} {
		t.Run(tc.stale.String(), func(t *testing.T) {
			start := time.Unix(1_700_000_000, 0)
			s := newClockSet(t, start, Options{Lookup: &rotatingLookup{per: 1}, MaxStale: &tc.stale}, time.Minute, "rotating.example.test")
			s.refreshAt(start, tc.lookup) // answers 10.0.1.1; 192.0.2.1 was last answered at the start
			if !s.admits("10.0.1.1") {
				t.Fatal("the fixture needs the lookup to have brought the new address")
			}
			s.now = start.Add(tc.keep - time.Second)
			if !s.admits("192.0.2.1") {
				t.Errorf("the earlier address is refused a second before %v", tc.keep)
			}
			s.now = start.Add(tc.keep)
			if s.admits("192.0.2.1") {
				t.Errorf("the earlier address is admitted %v after its last answer under max_stale %v", tc.keep, tc.stale)
			}
		})
	}
}

// TestAFailedLookupRenewsNoEarlierAddress is ADR 0176 decision 7 beside R8a: while lookups fail the latest answer
// stays, and an earlier address still runs out five minutes after the lookup that last answered it.
func TestAFailedLookupRenewsNoEarlierAddress(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	lk := newLookup()
	lk.answers["rotating.example.test"] = [][]netip.Addr{addrs("192.0.2.2")}
	s := newClockSet(t, start, Options{Lookup: lk}, time.Minute, "rotating.example.test")
	s.refreshAt(start, time.Minute)
	lk.setErr("rotating.example.test", errors.New("SERVFAIL"))
	for m := 2; m <= 4; m++ {
		s.refreshAt(start, time.Duration(m)*time.Minute)
	}
	if st := s.Stats(); st.Failures != 3 {
		t.Fatalf("the fixture needs three failed lookups, got %+v", st)
	}
	if !s.admits("192.0.2.1") || !s.admits("192.0.2.2") {
		t.Fatal("a failed lookup dropped an address inside its time")
	}
	s.refreshAt(start, KeepEarlier)
	if s.admits("192.0.2.1") {
		t.Error("failed lookups kept an earlier address past its five minutes")
	}
	if !s.admits("192.0.2.2") {
		t.Error("a failed lookup dropped the latest answer (R8a)")
	}
}

// TestRefreshedHoldsEarlierAddressesUntilTheirTime: what a second enforcer is handed (tier 2's rows) is what Match
// admits, earlier addresses included, sorted, each once; the resolved-address check drops an earlier address as it
// drops a latest one (ADR 0176 decisions 5 and 8); and base is never modified.
func TestRefreshedHoldsEarlierAddressesUntilTheirTime(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	var refuse atomic.Bool
	denied := func(_ agent.NetRule, a netip.Addr) (string, bool) {
		return "test", refuse.Load() && a == netip.MustParseAddr("10.0.1.1")
	}
	s := newClockSet(t, start, Options{Lookup: &rotatingLookup{per: 2}, ResolvedDenied: denied}, time.Minute, "rotating.example.test")
	s.refreshAt(start, time.Minute)   // 10.0.1.1 and .2
	s.refreshAt(start, 2*time.Minute) // 10.0.2.1 and .2
	got := s.Refreshed(s.rules)[0]
	if want := addrs("10.0.1.1", "10.0.1.2", "10.0.2.1", "10.0.2.2", "192.0.2.1"); !slices.Equal(got.IPs, want) {
		t.Fatalf("Refreshed holds %v, want %v", got.IPs, want)
	}
	if !got.ResolvedAt.Equal(start.Add(2 * time.Minute)) {
		t.Errorf("ResolvedAt %v, want the latest lookup's time", got.ResolvedAt)
	}
	refuse.Store(true) // the check now refuses an earlier address, as when this host is given it
	got = s.Refreshed(s.rules)[0]
	if want := addrs("10.0.1.2", "10.0.2.1", "10.0.2.2", "192.0.2.1"); !slices.Equal(got.IPs, want) || !slices.Equal(got.Denied, addrs("10.0.1.1")) {
		t.Fatalf("with the check refusing 10.0.1.1: IPs %v Denied %v", got.IPs, got.Denied)
	}
	refuse.Store(false)
	s.now = start.Add(KeepEarlier) // the compile answer's time is up; no lookup
	if want := addrs("10.0.1.1", "10.0.1.2", "10.0.2.1", "10.0.2.2"); !slices.Equal(s.Refreshed(s.rules)[0].IPs, want) {
		t.Fatalf("at five minutes Refreshed holds %v, want %v", s.Refreshed(s.rules)[0].IPs, want)
	}
	s.now = start.Add(time.Minute + KeepEarlier)
	if want := addrs("10.0.2.1", "10.0.2.2"); !slices.Equal(s.Refreshed(s.rules)[0].IPs, want) {
		t.Fatalf("at six minutes Refreshed holds %v, want the latest answer %v", s.Refreshed(s.rules)[0].IPs, want)
	}
	if !slices.Equal(s.rules[0].IPs, addrs("192.0.2.1")) {
		t.Errorf("Refreshed modified base: %v", s.rules[0].IPs)
	}
}

// TestGateHostsNamesTheEntryOfAnEarlierAddress: a `net to` gate rule is scored on the names GateHosts gives, so an
// address an entry admits as an earlier answer must come with the entry's name, or the gate would not see a
// connect the entry lets through (ADR 0176 decision 5); past its time neither admits it.
func TestGateHostsNamesTheEntryOfAnEarlierAddress(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	s := newClockSet(t, start, Options{Lookup: &rotatingLookup{per: 1}}, time.Minute, "rotating.example.test")
	s.refreshAt(start, time.Minute)
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	if hosts, all := s.GateHosts(dst, ProtoTCP); !all || !slices.Equal(hosts, []string{"rotating.example.test"}) {
		t.Fatalf("GateHosts of an earlier address = %v, %v; Match admits it under the entry", hosts, all)
	}
	s.now = start.Add(KeepEarlier)
	if hosts, _ := s.GateHosts(dst, ProtoTCP); len(hosts) != 0 || s.Match(dst, ProtoTCP) != nil {
		t.Fatalf("past its time GateHosts = %v and Match = %v", hosts, s.Match(dst, ProtoTCP))
	}
}

// TestASharedAddressIsMatchedToTheNameThatAnswersItNow: foo, declared first, answered X a minute ago and bar answers
// it now. Match names bar, the entry whose latest answer holds X, as it did before entries kept earlier answers: the
// event's host and a live block by name are matched to the entry Match names, and a program that connects to X now
// most likely asked for bar. Only when no latest answer holds an address does an earlier answer decide, and a refusing
// entry decides whatever answer holds it (ADR 0176 decision 5).
func TestASharedAddressIsMatchedToTheNameThatAnswersItNow(t *testing.T) {
	const foo, bar = "foo.example.test", "bar.example.test"
	for _, tc := range []struct {
		name                   string
		fooVerdict, barVerdict agent.Verdict
		barAnswers             string
		want                   string
	}{
		{"two allow entries", agent.VerdictAllow, agent.VerdictAllow, "192.0.2.10", bar},
		{"two ask entries", agent.VerdictAsk, agent.VerdictAsk, "192.0.2.10", bar},
		{"no latest answer holds it", agent.VerdictAllow, agent.VerdictAllow, "192.0.2.40", foo},
		{"a refusing entry holds it as an earlier answer", agent.VerdictRefused, agent.VerdictAllow, "192.0.2.10", foo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Unix(1_700_000_000, 0)
			now := start
			fooRule, barRule := hostRule(foo, 443, "192.0.2.10"), hostRule(bar, 443, "192.0.2.20")
			fooRule.ResolvedAt, barRule.ResolvedAt = start, start
			fooRule.Verdict, barRule.Verdict = tc.fooVerdict, tc.barVerdict
			lk := newLookup()
			lk.answers[foo] = [][]netip.Addr{addrs("192.0.2.30")}
			lk.answers[bar] = [][]netip.Addr{addrs(tc.barAnswers)}
			s := NewSet([]agent.NetRule{fooRule, barRule}, nil, Options{Lookup: lk, Now: func() time.Time { return now }})
			now = start.Add(time.Minute)
			if err := s.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			m := s.Match(netip.MustParseAddrPort("192.0.2.10:443"), ProtoTCP)
			if m == nil {
				t.Fatal("no entry admits 192.0.2.10, which foo answered a minute ago")
			}
			if m.Host != tc.want {
				t.Errorf("Match names %s for 192.0.2.10, want %s", m.Host, tc.want)
			}
		})
	}
}

// TestMatchReadsEarlierAddressesDuringRefresh runs matches of an earlier address while refreshes rebuild the
// entry's earlier list. A stored list is never written again (rule.earlier): the race detector sees a write while a
// match reads, and a plain run checks afterwards that every snapshot a refresh replaced still holds the earlier
// addresses it held when it was replaced. The clock moves a second at every reading and a minute before every refresh,
// so whatever the goroutines' order, the cap is reached and addresses run out between refreshes, and the lists are
// rebuilt.
func TestMatchReadsEarlierAddressesDuringRefresh(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	var tick atomic.Int64
	rule := hostRule("h0.example.test", 443, "192.0.2.1")
	rule.ResolvedAt, rule.TTL = start, time.Second
	s := NewSet([]agent.NetRule{rule}, nil, Options{Lookup: &rotatingLookup{per: 12}, MinTTL: time.Second,
		Now: func() time.Time { return start.Add(time.Duration(tick.Add(1)) * time.Second) }})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				s.Match(netip.MustParseAddrPort("10.0.1.1:443"), ProtoTCP)
				s.GateHosts(netip.MustParseAddrPort("10.0.2.1:443"), ProtoTCP)
				s.Refreshed([]agent.NetRule{rule})
			}
		})
	}
	// replaced is each snapshot a refresh replaced, with a copy of its earlier lists taken before that refresh.
	type stored struct {
		snap    *snapshot
		earlier [][]answered
	}
	var replaced []stored
	wg.Go(func() {
		for range 40 {
			old := stored{snap: s.snap.Load()}
			for _, r := range old.snap.rules {
				old.earlier = append(old.earlier, slices.Clone(r.earlier))
			}
			replaced = append(replaced, old)
			tick.Add(60)
			if err := s.Refresh(context.Background()); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Wait()
	for i, old := range replaced {
		for j, r := range old.snap.rules {
			if !slices.Equal(r.earlier, old.earlier[j]) {
				t.Fatalf("the earlier addresses of the snapshot refresh %d replaced were written afterwards:\n%v\nwas\n%v",
					i+1, r.earlier, old.earlier[j])
			}
		}
	}
}
