// SPDX-License-Identifier: AGPL-3.0-only

package ask

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const (
	runBefore = "r-0123abcd-0123456789abc-abc123"
	runNow    = "r-0123abcd-0123456789abc-def456"
)

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// testClock is a clock a test moves.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// carriedEntry is a person's answer of the run before: id n, given a minute before t0.
func carriedEntry(n int, approved bool, op, rule, target string) record.StandingEntry {
	return record.StandingEntry{AskID: fmt.Sprintf("q-%032x", n), Run: runBefore, At: t0.Add(-time.Minute), Approved: approved, Op: op, Rule: rule, Target: target}
}

// carriedBroker is a broker of the run runNow that starts with entries, a clock the test moves and the events it emits.
func carriedBroker(t *testing.T, entries []record.StandingEntry, mutate ...func(*Options)) (*Broker, string, *recorder, *testClock) {
	t.Helper()
	rec, clk := &recorder{}, &testClock{t: t0}
	b, dir := testBroker(t, func(o *Options) {
		o.Emit, o.Timeout = rec.emit, 30*time.Second
		o.Run, o.Remember, o.Carried, o.Now = runNow, 7*24*time.Hour, entries, clk.now
		for _, m := range mutate {
			m(o)
		}
	})
	return b, dir, rec, clk
}

func openRequest(target string) Request {
	return Request{Op: "open", Target: target, Rule: "fs.ask[0]", Hold: HoldOpen, PID: os.Getpid(), TID: os.Getpid()}
}

func TestCarriedAnswersStandFromTheStart(t *testing.T) {
	approve, deny := carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md"), carriedEntry(2, false, "connect", "net.ask[0]", "127.0.0.1:443")
	b, _, rec, _ := carriedBroker(t, []record.StandingEntry{approve, deny})
	d, err := b.Request(context.Background(), openRequest("/srv/in/a.md"))
	if err != nil || !d.Approved || !d.Always || d.By != "standing:"+approve.AskID || d.StandingRun != runBefore {
		t.Fatalf("the carried approval = %+v, %v; want an immediate allow by standing:%s from %s", d, err, approve.AskID, runBefore)
	}
	d, err = b.Request(context.Background(), testRequest())
	if err != nil || d.Approved || d.Reason != ReasonDenied || d.By != "standing:"+deny.AskID || d.StandingRun != runBefore {
		t.Fatalf("the carried refusal = %+v, %v; want a standing refusal", d, err)
	}
	// Each use is the ask and answer pair a held request leaves, and the answer line names the run the person answered in.
	ev := rec.snapshot()
	if len(ev) != 4 || ev[1].Kind != "answer" || ev[1].Decision.StandingRun != runBefore || ev[3].Decision.StandingRun != runBefore {
		t.Fatalf("ledger events = %+v", ev)
	}
}

// TestACarriedAnswerIsReplacedByTheOnesNewAnswer: a person who answers the same key anew once the carried answer is gone
// gives an answer of this run, which names no earlier one.
func TestAnAnswerGivenHereNamesNoEarlierRun(t *testing.T) {
	b, dir, rec, clk := carriedBroker(t, []record.StandingEntry{carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")})
	clk.advance(8 * 24 * time.Hour)
	first := requestAsync(b, openRequest("/srv/in/a.md"))
	id := waitAsk(t, dir).AskID
	if _, err := AnswerFor(context.Background(), dir, os.Getpid(), id, false, true); err != nil {
		t.Fatal(err)
	}
	decisionWithin(t, first)
	d, err := b.Request(context.Background(), openRequest("/srv/in/a.md"))
	if err != nil || d.Approved || d.By != "standing:"+id || d.StandingRun != "" {
		t.Fatalf("a use of this run's own answer = %+v, %v; want the refusal given here, no earlier run named", d, err)
	}
	got := b.Standing()
	if len(got) != 1 || got[0].Entry.Run != runNow || got[0].Entry.Approved || !got[0].Until.IsZero() {
		t.Fatalf("Standing() = %+v, want the one answer of this run", got)
	}
	_ = rec
}

// TestAWallClockSteppedBackKeepsNoCarriedAnswerPastItsTime: the answer's end is also read on the monotonic clock, fixed when it
// came in, so a wall clock set back (the run's own agent cannot, but a clock can step) does not keep it by the size of the step.
func TestAWallClockSteppedBackKeepsNoCarriedAnswerPastItsTime(t *testing.T) {
	mono := time.Now()
	b, dir, _, clk := carriedBroker(t, []record.StandingEntry{carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")}, func(o *Options) { o.mono = func() time.Time { return mono } })
	if d, _ := b.Request(context.Background(), openRequest("/srv/in/a.md")); !d.Approved {
		t.Fatalf("the carried answer did not stand at the start: %+v", d)
	}
	mono = mono.Add(7 * 24 * time.Hour) // a week passes on the monotonic clock, while the wall clock reads the same moment
	_ = clk
	first := requestAsync(b, openRequest("/srv/in/a.md"))
	waitAsk(t, dir) // held for a person: the answer is past its time
	if got := b.Standing(); len(got) != 0 {
		t.Fatalf("an answer past its time on the monotonic clock is listed: %+v", got)
	}
	if _, err := AnswerFor(context.Background(), dir, os.Getpid(), waitAsk(t, dir).AskID, true, false); err != nil {
		t.Fatal(err)
	}
	decisionWithin(t, first)
}

func TestACarriedAnswerEndsAtItsTimeMidRun(t *testing.T) {
	b, dir, _, clk := carriedBroker(t, []record.StandingEntry{carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")})
	if d, _ := b.Request(context.Background(), openRequest("/srv/in/a.md")); !d.Approved {
		t.Fatalf("the carried answer did not stand at the start: %+v", d)
	}
	clk.advance(7*24*time.Hour - time.Minute + time.Second) // its request was held a minute before t0
	first := requestAsync(b, openRequest("/srv/in/a.md"))
	waitAsk(t, dir) // held for a person: the answer is past its time
	if got := b.Standing(); len(got) != 0 {
		t.Fatalf("an answer past its time is listed: %+v", got)
	}
	if _, err := AnswerFor(context.Background(), dir, os.Getpid(), waitAsk(t, dir).AskID, true, false); err != nil {
		t.Fatal(err)
	}
	decisionWithin(t, first)
}

// TestCarriedAndNewShareTheBound: a person who answers at the bound gets standing-full whether the answers that fill it are
// carried or new, and a forgotten answer makes room.
func TestCarriedAndNewShareTheBound(t *testing.T) {
	var entries []record.StandingEntry
	for i := range MaxStanding {
		entries = append(entries, carriedEntry(i+1, true, "open", "fs.ask[0]", fmt.Sprintf("/srv/%d", i)))
	}
	b, dir, _, _ := carriedBroker(t, entries)
	first := requestAsync(b, openRequest("/srv/new"))
	id := waitAsk(t, dir).AskID
	if _, err := AnswerFor(context.Background(), dir, os.Getpid(), id, true, true); !errors.Is(err, ErrStandingFull) {
		t.Fatalf("an always answer past the bound: %v, want ErrStandingFull", err)
	}
	if n, err := b.forget("uid:1 pid:1", entries[0].AskID, false); err != nil || n != 1 {
		t.Fatalf("forget: %d, %v", n, err)
	}
	if _, err := AnswerFor(context.Background(), dir, os.Getpid(), id, true, true); err != nil {
		t.Fatalf("an always answer after one was forgotten: %v", err)
	}
	decisionWithin(t, first)
}

func TestNewRefusesCarriedAnswersItWouldNotHaveKept(t *testing.T) {
	good := carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")
	with := func(f func(*record.StandingEntry)) []record.StandingEntry {
		e := good
		f(&e)
		return []record.StandingEntry{good, e}
	}
	for _, c := range []struct {
		name   string
		o      func(*Options)
		wanted []record.StandingEntry
	}{
		{"an operation no standing answer is kept for", nil, with(func(e *record.StandingEntry) { e.AskID, e.Op, e.Target = fmt.Sprintf("q-%032x", 2), "exec", "/bin/sh" })},
		{"the same key twice", nil, with(func(e *record.StandingEntry) { e.AskID = fmt.Sprintf("q-%032x", 2) })},
		{"an entry with no run", nil, with(func(e *record.StandingEntry) { e.AskID, e.Target, e.Run = fmt.Sprintf("q-%032x", 2), "/b", "" })},
		{"a second target on an open", nil, with(func(e *record.StandingEntry) { e.AskID, e.Target, e.Target2 = fmt.Sprintf("q-%032x", 2), "/b", "/c" })},
		{"no ask.remember", func(o *Options) { o.Remember = 0 }, []record.StandingEntry{good}},
		{"no run", func(o *Options) { o.Run = "" }, []record.StandingEntry{good}},
		{"more than the bound", nil, func() []record.StandingEntry {
			var es []record.StandingEntry
			for i := range MaxStanding + 1 {
				es = append(es, carriedEntry(i+1, true, "open", "fs.ask[0]", fmt.Sprintf("/srv/%d", i)))
			}
			return es
		}()},
	} {
		t.Run(c.name, func(t *testing.T) {
			opts := Options{UID: uint32(os.Getuid()), Timeout: time.Second, Authorize: func(Peer) error { return nil }, Emit: func(Event) error { return nil },
				Run: runNow, Remember: time.Hour, Carried: c.wanted}
			if c.o != nil {
				c.o(&opts)
			}
			if b, err := New(t.TempDir(), opts); err == nil {
				_ = b.Close()
				t.Fatal("New accepted the carried answers")
			} else if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("New = %v, want ErrUnavailable", err)
			}
		})
	}
}

// TestNewRefusesCarriedAnswersUnderOwnerOnly: where only root may answer once, no standing answer exists, so none is
// carried in whatever the caller read.
func TestNewRefusesCarriedAnswersUnderOwnerOnly(t *testing.T) {
	opts := Options{UID: uint32(os.Getuid()), Timeout: time.Second, Authorize: func(Peer) error { return nil }, Emit: func(Event) error { return nil },
		OwnerOnly: &OwnerOnlyAuthority{AgentUID: 1000, Check: func() error { return nil }},
		Run:       runNow, Remember: time.Hour, Carried: []record.StandingEntry{carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")}}
	if b, err := New(t.TempDir(), opts); err == nil {
		_ = b.Close()
		t.Fatal("a root-only approval broker took a carried answer")
	}
}

// TestForgetIsRecordedBeforeItIsRemoved: the event is emitted while the answer still stands; one that cannot be written
// keeps the answer standing, and only an accepted one removes it.
func TestForgetIsRecordedBeforeItIsRemoved(t *testing.T) {
	entry := carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")
	var b *Broker
	var stoodAtEmit []bool
	failFirst := true
	b, dir, rec, _ := carriedBroker(t, []record.StandingEntry{entry}, func(o *Options) {
		inner := o.Emit
		o.Emit = func(e Event) error {
			if e.Kind != "forget" {
				return inner(e)
			}
			b.mu.Lock()
			stoodAtEmit = append(stoodAtEmit, len(b.standing) == 1) // marked, not yet removed: the line comes first
			b.mu.Unlock()
			if failFirst {
				failFirst = false
				return errors.New("the ledger refused the line")
			}
			return inner(e)
		}
	})
	if n, err := b.forget("uid:1 pid:1", entry.AskID, false); err == nil || n != 0 {
		t.Fatalf("a forget whose line could not be written: %d, %v; want an error and nothing removed", n, err)
	}
	if d, _ := b.Request(context.Background(), openRequest("/srv/in/a.md")); !d.Approved {
		t.Fatal("an answer whose forget was not recorded stopped standing")
	}
	if n, err := b.forget("uid:1 pid:1", entry.AskID, false); err != nil || n != 1 {
		t.Fatalf("forget: %d, %v", n, err)
	}
	if len(stoodAtEmit) != 2 || !stoodAtEmit[0] || !stoodAtEmit[1] {
		t.Fatalf("the answer stood at the two emits: %v, want both true", stoodAtEmit)
	}
	var forgot *record.StandingEntry
	for _, e := range rec.snapshot() {
		if e.Kind == "forget" {
			forgot = e.Forgotten
			if e.By != "uid:1 pid:1" {
				t.Fatalf("the forget names %q", e.By)
			}
		}
	}
	if forgot == nil || forgot.AskID != entry.AskID || forgot.Target != "/srv/in/a.md" || forgot.Run != runBefore {
		t.Fatalf("the recorded forget = %+v, want the answer it took back", forgot)
	}
	first := requestAsync(b, openRequest("/srv/in/a.md"))
	waitAsk(t, dir) // asked again
	if _, err := b.forget("uid:1 pid:1", entry.AskID, false); !errors.Is(err, askproto.ErrNotStanding) {
		t.Fatalf("forgetting an answer twice: %v, want ErrNotStanding", err)
	}
	if _, err := AnswerFor(context.Background(), dir, os.Getpid(), waitAsk(t, dir).AskID, true, false); err != nil {
		t.Fatal(err)
	}
	decisionWithin(t, first)
}

func TestForgetAllTakesBackEveryAnswerAndStopsAtTheFirstThatCannotBeRecorded(t *testing.T) {
	var es []record.StandingEntry
	for i := range 4 {
		es = append(es, carriedEntry(i+1, i%2 == 0, "open", "fs.ask[0]", fmt.Sprintf("/srv/%d", i)))
	}
	emitted := 0
	b, _, _, _ := carriedBroker(t, es, func(o *Options) {
		inner := o.Emit
		o.Emit = func(e Event) error {
			if e.Kind == "forget" {
				if emitted++; emitted == 3 {
					return errors.New("the ledger refused the line")
				}
			}
			return inner(e)
		}
	})
	n, err := b.forget("uid:1 pid:1", "", true)
	if err == nil || n != 2 || len(b.Standing()) != 2 {
		t.Fatalf("forget --all with a refused third line: removed %d, %d left, %v; want 2 removed, 2 left and the error", n, len(b.Standing()), err)
	}
	if n, err = b.forget("uid:1 pid:1", "", true); err != nil || n != 2 || len(b.Standing()) != 0 {
		t.Fatalf("forget --all again: removed %d, %d left, %v", n, len(b.Standing()), err)
	}
	if n, err = b.forget("uid:1 pid:1", "", true); err != nil || n != 0 {
		t.Fatalf("forget --all with none standing: %d, %v; want 0 and no error", n, err)
	}
}

// TestForgetRefusesAnAgentPeer: the socket serves a forget as it serves an answer, to the person's uid or root and never to
// a process Authorize refuses (the launcher's peer check for a process in any run's scope).
func TestForgetRefusesAnAgentPeer(t *testing.T) {
	entry := carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")
	b, dir, _, _ := carriedBroker(t, []record.StandingEntry{entry}, func(o *Options) {
		o.Authorize = func(Peer) error { return ErrUnauthorized }
	})
	if _, err := ForgetFor(context.Background(), dir, os.Getpid(), entry.AskID); err == nil {
		t.Fatal("a refused peer forgot an answer")
	}
	if _, err := ForgetFor(context.Background(), dir, os.Getpid(), ""); err == nil {
		t.Fatal("a refused peer forgot every answer")
	}
	if got := b.Standing(); len(got) != 1 {
		t.Fatalf("Standing() = %+v after refused forgets, want the answer", got)
	}
	if _, _, err := StandingFor(context.Background(), dir, os.Getpid()); err == nil {
		t.Fatal("a refused peer listed the standing answers")
	}
}

// TestStandingAndForgetOverTheSocket: the person's side, end to end through the socket.
func TestStandingAndForgetOverTheSocket(t *testing.T) {
	es := []record.StandingEntry{carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md"), carriedEntry(2, false, "connect", "net.ask[0]", "127.0.0.1:443")}
	b, dir, rec, _ := carriedBroker(t, es)
	items, more, err := StandingFor(context.Background(), dir, os.Getpid())
	if err != nil || more != 0 || len(items) != 2 || items[0].AskID != es[0].AskID || items[0].Run != runBefore || items[0].Until.IsZero() || items[1].Approved {
		t.Fatalf("StandingFor = %+v, %d, %v", items, more, err)
	}
	if _, err := ForgetFor(context.Background(), dir, os.Getpid(), "q-"+strings.Repeat("0", 32)); !errors.Is(err, askproto.ErrNotStanding) {
		t.Fatalf("forgetting an answer that never stood: %v", err)
	}
	if n, err := ForgetFor(context.Background(), dir, os.Getpid(), es[0].AskID); err != nil || n != 1 {
		t.Fatalf("ForgetFor = %d, %v", n, err)
	}
	if n, err := ForgetFor(context.Background(), dir, os.Getpid(), ""); err != nil || n != 1 {
		t.Fatalf("ForgetFor all = %d, %v", n, err)
	}
	forgot := 0
	for _, e := range rec.snapshot() {
		if e.Kind == "forget" && strings.HasPrefix(e.By, fmt.Sprintf("uid:%d pid:%d", os.Getuid(), os.Getpid())) {
			forgot++
		}
	}
	if forgot != 2 || len(b.Standing()) != 0 {
		t.Fatalf("%d forget events with the person's uid and pid, %d answers left; want 2 and 0", forgot, len(b.Standing()))
	}
}

// TestTheEndSummaryHoldsOnlyPersonsAnswers: a timeout's standing refusal and a standing alternate are listed for a person to
// forget, apart by kind, and never of the kind a later run is passed.
func TestStandingKindsApartAPersonsAnswerFromATimeoutsRefusal(t *testing.T) {
	deadlines := newDeadlineClock()
	b, dir, _, _ := carriedBroker(t, nil, func(o *Options) { deadlines.use(o); o.TimeoutStands = true })
	unanswered := requestAsync(b, openRequest("/srv/never-answered"))
	deadlines.waitRunning(t, 1)
	deadlines.advance(time.Minute)
	if d := decisionWithin(t, unanswered); d.Reason != ReasonTimeout {
		t.Fatalf("the unanswered request: %+v", d)
	}
	first := requestAsync(b, testRequest())
	if _, err := AnswerFor(context.Background(), dir, os.Getpid(), waitAsk(t, dir).AskID, true, true); err != nil {
		t.Fatal(err)
	}
	decisionWithin(t, first)
	kinds := map[string]string{}
	for _, a := range b.Standing() {
		kinds[a.Entry.Target] = a.Kind
	}
	if kinds["/srv/never-answered"] != askproto.StandingTimeout || kinds["127.0.0.1:443"] != askproto.StandingAnswer || len(kinds) != 2 {
		t.Fatalf("kinds = %v", kinds)
	}
}

// TestTheDirectionRule is the property the whole feature serves: a request is answered without a person only by an entry
// of exactly its operation, rule, target and second target, and the answer is that entry's own, approval or refusal. A key one
// byte off, another operation of the same kind, or an entry past its time is held for a person, whatever else is carried.
func TestTheDirectionRule(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	ops := []struct{ op, hold string }{{"open", HoldOpen}, {OpRead, HoldOpen}, {"unlink", HoldMutation}, {"rename", HoldMutation}, {"mkdir", HoldMutation},
		{"connect", "connect"}, {"send", "connect"}}
	word := func(n int) string {
		const alpha = "abcxyz/._-é"
		var sb strings.Builder
		for range n {
			r := []rune(alpha)[rng.Intn(len([]rune(alpha)))]
			sb.WriteRune(r)
		}
		return sb.String()
	}
	type key struct{ op, rule, target, target2 string }
	request := func(k key, hold string) Request {
		return Request{Op: k.op, Rule: k.rule, Target: k.target, Target2: k.target2, Hold: hold, PID: os.Getpid(), TID: os.Getpid()}
	}
	for round := range 60 {
		clk := &testClock{t: t0}
		var entries []record.StandingEntry
		holds := map[key]string{}
		approved := map[key]bool{}
		ids := map[key]string{}
		for i := range 1 + rng.Intn(8) {
			o := ops[rng.Intn(len(ops))]
			k := key{o.op, "rule-" + word(3), "/" + word(1+rng.Intn(6)), ""}
			if o.hold == HoldMutation && rng.Intn(2) == 0 {
				k.target2 = "/" + word(1+rng.Intn(6))
			}
			if _, dup := holds[k]; dup {
				continue
			}
			e := record.StandingEntry{AskID: fmt.Sprintf("q-%032x", round*100+i+1), Run: runBefore, At: t0.Add(-time.Duration(1+rng.Intn(5)) * time.Hour),
				Approved: rng.Intn(2) == 0, Op: k.op, Rule: k.rule, Target: k.target, Target2: k.target2}
			entries = append(entries, e)
			holds[k], approved[k], ids[k] = o.hold, e.Approved, e.AskID
		}
		held := make(chan struct{}, 1)
		b, _, _, _ := carriedBroker(t, entries, func(o *Options) {
			o.Now = clk.now
			o.Pending = func(Request) {
				select {
				case held <- struct{}{}:
				default:
				}
			}
		})
		// decide asks for r and reports what answered it. A request no standing answer takes is held for a person: it is
		// cancelled as soon as it is listed, so no case waits for a deadline.
		decide := func(r Request) (d Decision, standing, wasHeld bool) {
			select {
			case <-held:
			default:
			}
			ctx, cancel := context.WithCancel(testutil.Context(t))
			defer cancel()
			done := make(chan Decision, 1)
			go func() { d, _ := b.Request(ctx, r); done <- d }()
			select {
			case d = <-done:
			case <-held:
				wasHeld = true
				cancel()
				d = <-done
			}
			return d, strings.HasPrefix(d.By, "standing:"), wasHeld
		}
		for k, hold := range holds {
			d, standing, _ := decide(request(k, hold))
			if !standing || d.Approved != approved[k] || d.By != "standing:"+ids[k] {
				t.Fatalf("round %d: the exact key %+v decided %+v, standing %v; want its own answer (approved %v)", round, k, d, standing, approved[k])
			}
			// one byte off in each of the four parts, and another operation of the same hold
			near := []key{{k.op, k.rule + "x", k.target, k.target2}, {k.op, k.rule, k.target + "x", k.target2}, {k.op, k.rule, string([]rune(k.target)[:len([]rune(k.target))-1]), k.target2}}
			if hold == HoldMutation {
				near = append(near, key{k.op, k.rule, k.target, k.target2 + "x"})
			}
			for _, o := range ops {
				if o.hold == hold && o.op != k.op {
					near = append(near, key{o.op, k.rule, k.target, k.target2})
				}
			}
			for _, nk := range near {
				if _, carried := holds[nk]; carried || nk.target == "" {
					continue
				}
				if d, standing, wasHeld := decide(request(nk, hold)); standing || d.Approved || !wasHeld {
					t.Fatalf("round %d: the near key %+v (of %+v) was answered without a person, or not held: %+v", round, nk, k, d)
				}
			}
		}
		clk.advance(30 * 24 * time.Hour)
		for k, hold := range holds {
			if d, standing, wasHeld := decide(request(k, hold)); standing || d.Approved || !wasHeld {
				t.Fatalf("round %d: %+v was answered after its time, or not held: %+v", round, k, d)
			}
		}
	}
}

// TestNoUseFollowsTheLineThatSaysAnAnswerIsGone: while a forget's line is being written the answer is no longer used: a
// request for its key is held for a person, and a forget whose line failed leaves the answer standing and used again.
func TestNoUseFollowsTheLineThatSaysAnAnswerIsGone(t *testing.T) {
	entry := carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")
	var b *Broker
	var during Decision
	var onPending func(Request)
	fail := true
	b, _, _, _ = carriedBroker(t, []record.StandingEntry{entry}, func(o *Options) {
		o.Pending = func(r Request) { onPending(r) }
		inner := o.Emit
		o.Emit = func(e Event) error {
			if e.Kind != "forget" {
				return inner(e)
			}
			// Held for a person, since the answer is being taken back: cancelled as soon as it is listed.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			listed := make(chan struct{}, 1)
			onPending = func(Request) { listed <- struct{}{}; cancel() }
			during, _ = b.Request(ctx, openRequest("/srv/in/a.md"))
			select {
			case <-listed:
			default:
				t.Error("the request was not held for a person while its answer was being taken back")
			}
			if fail {
				fail = false
				return errors.New("the ledger refused the line")
			}
			return inner(e)
		}
	})
	if _, err := b.forget("uid:1 pid:1", entry.AskID, false); err == nil {
		t.Fatal("a refused forget line was no error")
	}
	if during.Approved || strings.HasPrefix(during.By, "standing:") {
		t.Fatalf("an answer was used while its forget was being written: %+v", during)
	}
	if d, _ := b.Request(context.Background(), openRequest("/srv/in/a.md")); !d.Approved || d.By != "standing:"+entry.AskID {
		t.Fatalf("an answer whose forget failed is not used again: %+v", d)
	}
}

// TestStandingItemsKeepTheFileNamesOfLongTargets: two standing answers on files deep in one folder differ only in
// their names; the listing keeps the end of each target, so they list apart (cut at their end, both listed as the
// same 128 bytes and a person could not tell which to forget), and each is marked cut.
func TestStandingItemsKeepTheFileNamesOfLongTargets(t *testing.T) {
	deep := "/home/person/projects/" + strings.Repeat("nested/", 20)
	items, more := standingItems([]StandingAnswer{
		{Entry: carriedEntry(1, true, "open", "fs.ask[0]", deep+"token-staging.txt"), Kind: askproto.StandingAnswer},
		{Entry: carriedEntry(2, false, "open", "fs.ask[0]", deep+"token-production.txt"), Kind: askproto.StandingAnswer},
	})
	if more != 0 || len(items) != 2 {
		t.Fatalf("listed %d items, %d more; want 2 and none", len(items), more)
	}
	for i, name := range []string{"token-staging.txt", "token-production.txt"} {
		if it := items[i]; !it.TargetTruncated || len(it.Target) > askproto.MaxSummaryTarget || !strings.HasSuffix(it.Target, name) {
			t.Errorf("answer %d listed as %q (cut %v); want it cut to at most %d bytes, ending in %s",
				i+1, it.Target, it.TargetTruncated, askproto.MaxSummaryTarget, name)
		}
	}
}
