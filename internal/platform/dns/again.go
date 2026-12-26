// SPDX-License-Identifier: AGPL-3.0-only

package dns

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// The bounds on lookups out of turn (Again; ADR 0176, note of 2026-12-25).
const (
	// AgainTimeout is the most one round of lookups takes, and so about the most a refused destination waits for one. A
	// resolver on the machine or its network answers in milliseconds; one that has not answered by then is not waited
	// for by the next.
	AgainTimeout = 2 * time.Second
	// AgainSpacing is how long a name rests between two lookups for refused destinations. It is no shorter than a round,
	// so a name is never looked up twice at a time for them, but for a Refuses one.
	AgainSpacing = 2 * time.Second
	// AgainRounds is how many rounds of each kind (Look, Ahead) a run starts within AgainWindow: one every two seconds on
	// average, however many destinations are refused and questions asked.
	AgainRounds = 30
	// AgainLookups is how many lookups those rounds of one kind start at most. A contract with a few dozen names never comes
	// to it; one with a thousand would otherwise have its resolver asked five hundred times a second.
	AgainLookups = 1200
	// AgainWindow is the time AgainRounds and AgainLookups are counted over.
	AgainWindow = time.Minute
	// AheadMoving is how old the last answer of a name whose answer has changed in this run is before Ahead looks it up,
	// and AheadStill the same for any other name. A resolver that keeps nothing passes these lookups on to the network.
	AheadMoving = 2 * time.Second
	AheadStill  = 5 * time.Second
	// againParallel is how many lookups of a round run at a time: more than a Refresh's, since a round has only
	// AgainTimeout and a few names that do not answer must not use it up for the others.
	againParallel = 16
	// againSlow is when a lookup that brought no answer has shown that the next one is not worth a wait.
	againSlow = AgainTimeout / 2
)

// Follower is a Set whose names Again looks up, and what follows the Set.
type Follower struct {
	Set *Set
	// After, when set, is called each time a round has written, before anyone waiting for the round is told: a second
	// enforcer of the same entries (Refreshed) takes the addresses there. It is called whether or not the round's own
	// answers changed the Set: an ordinary refresh can have stored a newer one and not told its follower yet.
	After func()
	// Refuses says the run is refused what the Set's names answer (a model's endpoint). A round that looks up another name
	// on one of their ports looks these up too, and writes no answer before theirs are in, or have not come in time; the
	// other Sets' own Refresh does the same (besideRefresh). So an address that both answer is never admitted first.
	Refuses bool
}

// Again looks names up out of turn: for a destination no entry admits on a port that some entry allows for a name
// (Look), since the program may hold an address the name answered it a moment ago and answered no lookup of the Sets;
// and before a program's own question goes to the resolver (Ahead), since the first answer after the end of a TTL can be
// one that nobody is given again. An answer becomes the name's latest in every Set that names it, exactly as one of
// Refresh does.
//
// The caller says when and for which port, never what: the names looked up are always the contract's own. Followers are
// written in the order given.
type Again struct {
	followers []Follower
	ctx       context.Context
	cancel    context.CancelFunc
	rounds    sync.WaitGroup

	// written is held for writing from the first Set's change to the last After, and for reading by Read.
	written sync.RWMutex

	mu      sync.Mutex // guards what follows, and is never held over a lookup
	names   map[string]*againName
	started [againKinds][]*againStart // the rounds started within AgainWindow
	ahead   *Round                    // the last one of Ahead
	wake    chan struct{}             // closed and replaced each time lookups end
	closed  bool
}

// againStart is one round's start and how many lookups it has, without those its time was too short to begin.
type againStart struct {
	at      time.Time
	lookups int
}

// againKind is what a round is for. Each kind has bounds of its own: a name looked up ahead a moment ago may still be
// looked up for a refused destination.
type againKind int

const (
	forMiss againKind = iota
	forQuestion
	forRefresh // the refused names beside a Set's own Refresh, which bounds them
	againKinds
)

// againName is what is known of a name's lookups out of turn.
type againName struct {
	turns [againKinds]againTurn
	// failing says the last one brought no answer; silent, that it took its time over that (againSlow).
	failing, silent bool
}

// againTurn is one kind's last lookup of a name: when it was started, and the lookup itself while it is under way.
type againTurn struct {
	at      time.Time
	current *againLookup
}

// againLookup is one name's lookup in one round.
type againLookup struct {
	host string
	kind againKind
	done bool
	// ok says the resolver answered, that the name has no address included.
	ok bool
	// idle says nobody waits for it: the name's last lookup was silent or, for a question, failed.
	idle bool
	// known says the name was already failing when this lookup began.
	known bool
	// refused says the name is looked up for a Set that refuses, and first that the round's answers wait for this one's
	// (Follower.Refuses).
	refused, first bool
	// cut says the round's time was over before this one had begun or could tell anything, and before is when the kind's
	// lookup before it was started: the name is due again at once.
	cut    bool
	before time.Time
	round  *againStart
	// silent says the name's last lookup was silent: it is started after the others, whose time it could use up.
	silent bool
}

// looked is what one lookup brought.
type looked struct {
	host  string
	addrs []netip.Addr
	err   error
	took  time.Duration
	of    *againLookup // nil in an ordinary refresh; the rest is for a round's alone
	begun bool
	cut   bool // againLookup.cut
}

// NewAgain is an Again over followers; one without a Set is left out, and with none left it is nil. Close ends it.
func NewAgain(followers ...Follower) *Again {
	followers = slices.DeleteFunc(slices.Clone(followers), func(f Follower) bool { return f.Set == nil })
	if len(followers) == 0 {
		return nil
	}
	a := &Again{followers: followers, names: map[string]*againName{}, wake: make(chan struct{})}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	for _, f := range followers {
		if !f.Refuses {
			f.Set.waitBefore(a.besideRefresh)
		}
	}
	return a
}

// besideRefresh starts the lookups that a Set's own Refresh of hosts waits for: those of the refused names beside them
// (Follower.Refuses). written returns once their answers are in the Sets or, as in every round, have not come in time.
func (a *Again) besideRefresh(ctx context.Context, hosts []string) (written func()) {
	r := &Round{a: a}
	a.mu.Lock()
	defer a.mu.Unlock()
	if refused := a.refusedBeside(hosts); len(refused) > 0 && !a.closed {
		a.begin(r, forRefresh, refused, nil)
	}
	return func() {
		for {
			ended, more := r.Next()
			if !more {
				return
			}
			select {
			case <-ended:
			case <-ctx.Done():
				return
			}
		}
	}
}

// Close stops the lookups in flight and waits for them.
func (a *Again) Close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	a.cancel()
	a.rounds.Wait()
}

// Read runs fn while no Set is half followed: an address of a round's that fn finds in a Set has reached that Set's
// After as well.
func (a *Again) Read(fn func()) {
	a.written.RLock()
	defer a.written.RUnlock()
	fn()
}

// Round is the lookups under way for one caller.
type Round struct {
	a       *Again
	lookups []*againLookup
	spent   bool
}

// Look starts a lookup of every name some entry gives port, but for the names looked up for a refused destination within
// AgainSpacing, and returns it together with such lookups of those names already under way. It holds none when each name
// was just looked up or the run has used its rounds (Spent): the answers are then in the Sets, some of them perhaps since
// the caller read them.
func (a *Again) Look(port uint16) *Round {
	var names []string
	for _, f := range a.followers {
		names = f.Set.names(names, func(p uint16) bool { return p == port && port != 0 })
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.start(forMiss, names, func(_ string, at time.Time) bool { return time.Since(at) >= AgainSpacing })
	for _, host := range names {
		// The program may hold the answer such a lookup is about to bring, and that answer may be given only once.
		if l := a.name(host).turns[forQuestion].current; l != nil {
			r.lookups = append(r.lookups, l)
		}
	}
	return r
}

// Ahead starts a lookup of every name of the Sets whose last answer is old enough (AheadMoving, AheadStill), and returns
// it. While one is under way it returns that one. Like Look's, a round can hold no lookup.
func (a *Again) Ahead() *Round {
	var names []string
	for _, f := range a.followers {
		names = f.Set.names(names, func(uint16) bool { return true })
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ahead != nil && slices.ContainsFunc(a.ahead.lookups, func(l *againLookup) bool { return !l.done }) {
		return a.ahead
	}
	a.ahead = a.start(forQuestion, names, func(host string, at time.Time) bool {
		age, moving := time.Since(at), false
		for _, f := range a.followers {
			if since, moved, ok := f.Set.lastAnswer(host); ok {
				age, moving = min(age, since), moving || moved
			}
		}
		return age >= AheadStill || moving && age >= AheadMoving
	})
	return a.ahead
}

// start starts a round of kind for those of names that rested says may be looked up again, given when kind last did, and
// for the refused names beside them. a.mu is held.
func (a *Again) start(kind againKind, names []string, rested func(host string, at time.Time) bool) *Round {
	r := &Round{a: a}
	if a.closed {
		return r
	}
	var hosts []string
	for _, host := range names {
		switch t := a.name(host).turns[kind]; {
		case t.current != nil:
			r.lookups = append(r.lookups, t.current)
		case rested(host, t.at):
			hosts = append(hosts, host)
		}
	}
	// Neither a round's time nor the run's lookups need be enough for all of them: those started longest ago come first.
	slices.SortStableFunc(hosts, func(x, y string) int { return a.name(x).turns[kind].at.Compare(a.name(y).turns[kind].at) })
	now := time.Now()
	if left := a.left(kind, now); len(hosts) > left {
		hosts, r.spent = hosts[:left], true
	}
	if len(hosts) > 0 {
		a.started[kind] = append(a.started[kind], a.begin(r, kind, a.refusedBeside(hosts), hosts))
	}
	return r
}

// left is how many lookups of kind the run may start now (AgainRounds, AgainLookups). a.mu is held.
func (a *Again) left(kind againKind, now time.Time) int {
	a.started[kind] = slices.DeleteFunc(a.started[kind], func(s *againStart) bool { return now.Sub(s.at) >= AgainWindow })
	if len(a.started[kind]) >= AgainRounds {
		return 0
	}
	left := AgainLookups
	for _, s := range a.started[kind] {
		left -= s.lookups
	}
	return max(left, 0)
}

// begin starts a round of kind and adds its lookups to r: those of the refused names, which the answers wait for, and those
// of hosts. a.mu is held.
func (a *Again) begin(r *Round, kind againKind, refused, hosts []string) *againStart {
	round := &againStart{at: time.Now()}
	due := make([]*againLookup, 0, len(refused)+len(hosts))
	for i, host := range slices.Concat(refused, hosts) {
		if i >= len(refused) && slices.Contains(refused, host) {
			continue
		}
		n := a.name(host)
		l := &againLookup{host: host, kind: kind, idle: n.silent || kind == forQuestion && n.failing, known: n.failing,
			refused: i < len(refused), first: i < len(refused) && !n.silent, silent: n.silent, before: n.turns[kind].at, round: round}
		n.turns[kind] = againTurn{at: round.at, current: l}
		due = append(due, l)
	}
	round.lookups = len(due)
	r.lookups = append(r.lookups, due...)
	a.rounds.Add(1)
	go a.round(due)
	return round
}

// name is what is known of host's lookups. a.mu is held.
func (a *Again) name(host string) *againName {
	n := a.names[host]
	if n == nil {
		n = &againName{}
		a.names[host] = n
	}
	return n
}

// refusedBeside returns the refused names (Follower.Refuses) on every port some entry gives one of hosts, and in turn those
// on every port of such a name: an answer is written into all entries of its name.
func (a *Again) refusedBeside(hosts []string) []string {
	var refused []string
	for all := slices.Clone(hosts); len(all) > 0; {
		var ports []uint16
		for _, f := range a.followers {
			ports = f.Set.ports(ports, all)
		}
		all = nil
		for _, f := range a.followers {
			if !f.Refuses {
				continue
			}
			for _, host := range f.Set.names(nil, func(p uint16) bool { return slices.Contains(ports, p) }) {
				if !slices.Contains(refused, host) {
					refused, all = append(refused, host), append(all, host)
				}
			}
		}
	}
	return refused
}

// Next reports whether a lookup worth waiting for is still under way, and gives the channel that is closed when some
// lookup ends. Taken before the Sets are read, it misses no answer that comes after the reading.
func (r *Round) Next() (ended <-chan struct{}, more bool) {
	r.a.mu.Lock()
	defer r.a.mu.Unlock()
	return r.a.wake, slices.ContainsFunc(r.lookups, func(l *againLookup) bool { return !l.done && !l.idle })
}

// Answered reports whether the round has said what it can of an address it did not bring: every name that was due was
// looked up, some name that is not refused was answered, and none failed that had answered before.
func (r *Round) Answered() bool {
	r.a.mu.Lock()
	defer r.a.mu.Unlock()
	some := false
	for _, l := range r.lookups {
		if l.cut || (!l.done || !l.ok) && !l.known {
			return false
		}
		some = some || l.ok && !l.refused
	}
	return some && !r.spent
}

// Open reports whether a lookup of the round has not ended, or the round's time ended first.
func (r *Round) Open() bool {
	r.a.mu.Lock()
	defer r.a.mu.Unlock()
	return slices.ContainsFunc(r.lookups, func(l *againLookup) bool { return !l.done || l.cut })
}

// Spent reports whether a name was due and not looked up, the run having used its lookups (AgainRounds, AgainLookups).
func (r *Round) Spent() bool { return r.spent }

// round does due's lookups and writes the answers as they come, those that came together in one step; none before the
// lookups that come first have ended.
func (a *Again) round(due []*againLookup) {
	defer a.rounds.Done()
	ctx, cancel := context.WithTimeout(a.ctx, AgainTimeout)
	defer cancel()
	// The answers are dated by each Set's own clock, from before the lookups began, as Refresh dates its own.
	began := make([]time.Time, len(a.followers))
	for i, f := range a.followers {
		began[i] = f.Set.now()
	}
	due = slices.Clone(due)
	slices.SortStableFunc(due, func(x, y *againLookup) int { return cmp.Compare(x.place(), y.place()) })
	work := make(chan *againLookup, len(due))
	first := 0
	for _, l := range due {
		work <- l
		if l.first {
			first++
		}
	}
	close(work)
	got := make(chan looked, len(due))
	for range min(len(due), againParallel) {
		go func() {
			for l := range work {
				res := looked{host: l.host, of: l, err: ctx.Err()}
				if res.begun = res.err == nil; res.begun {
					start := time.Now()
					res.addrs, res.err = a.resolver(l.host).LookupNetIP(ctx, "ip", l.host)
					res.took = time.Since(start)
				}
				res.cut = res.err != nil && ctx.Err() != nil && res.took < againSlow
				got <- res
			}
		}()
	}
	var answers []looked
	for left := len(due); left > 0; left-- {
		res := <-got
		answers = append(answers, res)
		if res.of.first {
			first--
		}
		if left > 1 && (first > 0 || len(got) > 0) {
			continue
		}
		if a.ctx.Err() == nil {
			a.write(began, answers)
		}
		a.end(answers)
		answers = nil
	}
}

// place orders a round's lookups: those the others' answers wait for, the rest, and last the ones that did not answer the
// last time.
func (l *againLookup) place() int {
	switch {
	case l.first:
		return 0
	case !l.silent:
		return 1
	}
	return 2
}

// resolver is the one the first Set that names host looks it up with.
func (a *Again) resolver(host string) agent.Resolver {
	for _, f := range a.followers {
		if f.Set.has(host) {
			return f.Set.lookup
		}
	}
	return net.DefaultResolver
}

// write gives the answers to every Set and tells what follows it.
func (a *Again) write(began []time.Time, answers []looked) {
	a.written.Lock()
	defer a.written.Unlock()
	for i, f := range a.followers {
		f.Set.merge(began[i], answers)
		if f.After != nil {
			f.After()
		}
	}
}

// end marks the answers' lookups done and wakes whoever waits.
func (a *Again) end(answers []looked) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, res := range answers {
		l, n := res.of, a.names[res.host]
		l.done, l.ok, l.cut = true, answeredLookup(res), res.cut
		if t := &n.turns[l.kind]; t.current == l { // a refused name can have been looked up again since
			t.current = nil
			if l.cut {
				t.at = l.before
			}
		}
		if !l.cut {
			n.failing, n.silent = !l.ok, !l.ok && res.took >= againSlow
		}
		if !res.begun {
			l.round.lookups--
		}
	}
	close(a.wake)
	a.wake = make(chan struct{})
}

// answeredLookup reports whether the resolver said something of the name, that it has no address included.
func answeredLookup(res looked) bool {
	var not *net.DNSError
	return res.err == nil || errors.As(res.err, &not) && not.IsNotFound
}
