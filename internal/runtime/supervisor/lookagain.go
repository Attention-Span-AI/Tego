// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// A service can answer the name lookup of a program with one address and Tego's own, a minute earlier, with another. The
// connect that follows then names an address no entry admits, on a port an entry allows for a name. Such a miss makes
// the port's names due at once and waits for the answers, then decides again (lookAgain). That cannot bring an address the
// name server gave to one asker alone, as the first one after the end of a TTL can be. So Tego asks first: a program's
// question to the machine's resolver waits a moment for Tego's own lookups (lookAhead). ADR 0176, note of 2026-12-25;
// dns.Again holds the bounds on the lookups.
const (
	// maxLookPlaces is how many destinations of a run are waited for at a time; a connect to one more is decided as it
	// stands. Connects to one destination share its place.
	maxLookPlaces = 8
	// maxLookWaits is how many notifications wait at a time, for whatever lookup. Each holds a goroutine, a duplicate of the
	// agent's socket and one of the pool's standbys, of which some are left for the relays, the held opens and the
	// questions to a person.
	maxLookWaits = maxStandby - 16
	// lookLimit is the most a missed destination waits: a round's own limit, and the moment its last answers take.
	lookLimit = dns.AgainTimeout + lookTick
	// aheadLimit is the most a program's own question waits.
	aheadLimit = 250 * time.Millisecond
	// missMemory is how long an address the lookups did not bring is refused without another: the interval of the
	// ordinary lookups, which go on.
	missMemory = time.Minute
	// lookTick is how often a wait looks whether its task is still there and a pause wants it over.
	lookTick = 50 * time.Millisecond
)

// lookState says what a missed destination's lookups came to, for the words of its refusal (aboutRefused).
type lookState uint8

const (
	lookedUp  lookState = iota // they ended without it, or none was made
	lookOpen                   // the decision did not wait for their end
	lookSpent                  // the run had used the lookups it may make (dns.AgainRounds)
)

// lookWaiters counts the notifications that wait for lookups, and the destinations they wait for.
type lookWaiters struct {
	mu     sync.Mutex
	all    int
	places map[netip.AddrPort]int
}

// take counts one more wait and reports whether it may begin; give ends it. The zero AddrPort is no destination: a
// question's wait takes no place.
func (w *lookWaiters) take(ap netip.AddrPort) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.all >= maxLookWaits || ap.IsValid() && w.places[ap] == 0 && len(w.places) >= maxLookPlaces {
		return false
	}
	w.all++
	if ap.IsValid() {
		if w.places == nil {
			w.places = map[netip.AddrPort]int{}
		}
		w.places[ap]++
	}
	return true
}

func (w *lookWaiters) give(ap netip.AddrPort) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.all--
	if !ap.IsValid() {
		return
	}
	if w.places[ap]--; w.places[ap] == 0 {
		delete(w.places, ap)
	}
}

// missedAddrs are the destinations a complete round of lookups did not bring, with the time it ended. Only one that
// waited for a round is added, so the rounds' own bound and maxLookPlaces bound it.
type missedAddrs struct {
	mu sync.Mutex
	at map[netip.AddrPort]time.Time
}

func (m *missedAddrs) has(ap netip.AddrPort, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	at, ok := m.at[ap]
	return ok && now.Sub(at) < missMemory
}

func (m *missedAddrs) add(ap netip.AddrPort, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.at == nil {
		m.at = map[netip.AddrPort]time.Time{}
	}
	for old, at := range m.at {
		if now.Sub(at) >= missMemory {
			delete(m.at, old)
		}
	}
	m.at[ap] = now
}

// lookAhead has the names of the contract looked up before the program's own question, a connect or a datagram the
// ordinary decision admits as the machine's resolver, goes out, and waits for the answers. The program then gets an answer
// Tego has, or a later one, which the resolver goes on giving. A question that waited is decided once more, since a live
// block can have come meanwhile. It does nothing for any other destination, in a run without names and in one that only
// observes. False means the notification needs nothing more, as lookAgain's does.
func (l *Loop) lookAhead(n *notif, c *compiled, r *reader, t *target, d dest, connectOp bool) bool {
	if l.again == nil || t.dec.rule != ruleResolver || c.pol.Observe {
		return true
	}
	if !l.awaitLookups(n, l.again.Ahead(), netip.AddrPort{}, aheadLimit, func() bool { return false }) {
		return false
	}
	if n.parked {
		l.again.Read(func() { t.dec = l.decide(c, r, d, t.proto, connectOp, t.guarded) })
	}
	return true
}

// lookAgain has the names allowed on a missed destination's port looked up, waits for the answers and leaves in t.dec what
// the ordinary decision then says of the destination: under the live blocks, the models[] guard and the addresses of that
// moment. Nothing about the wait admits anything. It runs before the gate, a person and the relay, which act on the
// decision it leaves. False means the notification needs nothing more: its task is gone, or the run is ending.
//
// A connect on a non-blocking socket waits as one on a blocking socket does. Nearly every client uses one, and many of
// them take a refusal as final, so refusing it at once would leave the allowed host unreached. The names' own resolver
// has as a rule just answered the program, and answers again within milliseconds; one that does not is waited for once
// (dns.Again), dns.AgainTimeout at the most.
func (l *Loop) lookAgain(n *notif, c *compiled, r *reader, t *target, d dest, connectOp bool) bool {
	if t.dec.allowed || !l.missed(c, t, d, connectOp) || !l.mayBeNamed(c, t, d, connectOp) {
		return true
	}
	round := l.lookUp(d.ap)
	if round == nil {
		return true
	}
	found := func() bool {
		l.again.Read(func() { t.dec = l.decide(c, r, d, t.proto, connectOp, t.guarded) })
		return !l.missed(c, t, d, connectOp)
	}
	if !l.awaitLookups(n, round, d.ap, lookLimit, found) {
		return false
	}
	if l.missed(c, t, d, connectOp) {
		switch {
		case round.Answered():
			l.missedAddrs.add(d.ap, time.Now())
		case round.Open():
			t.dec.look = lookOpen
		case round.Spent():
			t.dec.look = lookSpent
		}
	}
	return true
}

// awaitLookups waits until found reports true, asked at once and after every answer, or round has no lookup left worth
// waiting for; at most limit, and not at all when too many wait already for ap or anything else (lookWaiters). Its last
// question to found comes after the last answer it waited for. False means the notification needs nothing more: its task
// is gone, or the run is ending.
func (l *Loop) awaitLookups(n *notif, round *dns.Round, ap netip.AddrPort, limit time.Duration, found func() bool) bool {
	over, tick := time.NewTimer(limit), time.NewTicker(lookTick)
	defer over.Stop()
	defer tick.Stop()
	for parked := false; ; parked = true {
		ended, more := round.Next()
		if found() || !more {
			return true
		}
		if !parked {
			if !l.lookWaits.take(ap) {
				return true
			}
			defer l.lookWaits.give(ap)
			// Never on one of the pool's own workers: four such connects would stop every other syscall of the run.
			if l.spawn != nil && !l.backfill(n) && !n.replaced {
				return true
			}
			n.parked = true
			l.at(n, stageLookup)
			defer l.at(n, stageDeciding)
		}
		for waiting := true; waiting; {
			select {
			case <-ended:
				waiting = false
			case <-over.C:
				return true
			case <-n.done:
				n.detached = true // the listener's close ends the syscall, as it does a relay's (relay)
				l.settle(n)
				return false
			case <-tick.C:
				if !l.valid(n) {
					return false
				}
				if l.draining.Load() {
					return true // a pause waits less for its answers than a lookup may take (Quiesce)
				}
			}
		}
	}
}

// lookUp makes the names of ap's port due and returns the lookups under way for them. nil means that a complete round
// has already failed to bring ap (missMemory), or that the loop was given no names.
func (l *Loop) lookUp(ap netip.AddrPort) *dns.Round {
	if l.again == nil || l.missedAddrs.has(ap, time.Now()) {
		return nil
	}
	return l.again.Look(ap.Port())
}

// missed reports whether t's decision is the want of an address: refused because no entry holds it, or because it is on a
// model's port and no entry holds it, and neither a net.ask entry (askConnect, askDatagram) nor a lookup probe's shape
// (relayLookupProbe) has another answer for it.
func (l *Loop) missed(c *compiled, t *target, d dest, connectOp bool) bool {
	if t.dec.allowed || t.dec.continued || !d.isInet() || !d.ok || t.dec.rule != ruleUnmatched && !isModelPortRule(t.dec.rule) {
		return false
	}
	if _, _, asked := l.netAskScope(c, d.ap, t.proto); asked {
		return false
	}
	return !connectOp || t.proto != protoUDP || !l.namedFor(c, d.ap, protoTCP)
}

// mayBeNamed reports whether some net.allow or net.ask entry gives the destination's port and protocol to a name that
// may come to answer its address. A UDP connect counts the names allowed over TCP: that is a lookup's address probe. An
// address refused for a reason of its own is none a lookup can help: a live block names it, or it is of a class no such
// name admits (loopback, link-local, the metadata endpoint, this host's own, private after a public answer).
func (l *Loop) mayBeNamed(c *compiled, t *target, d dest, connectOp bool) bool {
	addr := d.ap.Addr().Unmap().WithZone("")
	if c.pol.Observe || t.proto != protoTCP && t.proto != protoUDP || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	if _, blocked := c.liveInetAsked(d.ap, ""); blocked {
		return false
	}
	named := func(e agent.NetRule) bool {
		return e.FiltersResolved() && e.Port == int(d.ap.Port()) &&
			(agent.ProtocolMatches(e.Proto, t.proto) || connectOp && agent.ProtocolMatches(e.Proto, protoTCP)) &&
			!resolvedDenied(c.pol.Rules, e, addr)
	}
	return slices.ContainsFunc(c.pol.Rules.Net, named) || slices.ContainsFunc(c.pol.Rules.NetAsk, named)
}

// lookLater makes the lookups due that a batch's messages call for: those of the ports of its missed messages, and the
// ones that come before a question to the resolver. The batch itself does not wait: it is answered whole, for up to a
// thousand destinations. A program that sends it again finds the addresses.
func (l *Loop) lookLater(c *compiled, t target, dests []dest, decided []verdictOf) {
	asks := false
	for i, d := range dests {
		t.dec = decided[i]
		asks = asks || t.dec.rule == ruleResolver
		if l.missed(c, &t, d, false) && l.mayBeNamed(c, &t, d, false) {
			l.lookUp(d.ap)
		}
	}
	if asks && l.again != nil && !c.pol.Observe {
		l.again.Ahead()
	}
}

// isModelPortRule reports whether rule is agent.ModelPortRule's: a refusal of an address no entry names on the port of a
// model.
func isModelPortRule(rule string) bool { return strings.HasPrefix(rule, "models.port[") }
