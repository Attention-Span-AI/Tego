// SPDX-License-Identifier: AGPL-3.0-only

package ask

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// gate holds the first event of kind in its Emit until it is released, and says when one is held.
type gate struct {
	kind    string
	once    sync.Once
	held    chan struct{}
	release chan struct{}
}

func newGate(kind string) *gate {
	return &gate{kind: kind, held: make(chan struct{}), release: make(chan struct{})}
}

func (g *gate) wrap(inner func(Event) error) func(Event) error {
	return func(e Event) error {
		if e.Kind == g.kind {
			g.once.Do(func() {
				close(g.held)
				<-g.release
			})
		}
		return inner(e)
	}
}

// forgettingMarked waits until the broker has marked the answer askID as being taken back.
func forgettingMarked(t *testing.T, b *Broker, askID string) {
	t.Helper()
	testutil.EventuallyErr(t, func() error {
		b.mu.Lock()
		defer b.mu.Unlock()
		for _, s := range b.standing {
			if s.askID == askID && s.forgetting {
				return nil
			}
		}
		return errors.New("the forget has not begun")
	}, "the forget has begun")
}

// TestAForgetWaitsForAUseThatAlreadyTookTheAnswer: a request that took a standing answer before a forget began writes its
// answer line and is handed its decision first; the forget's line comes after it. No use follows the line that says the
// answer is gone, and the request that took the answer first was allowed, as the answer stood when it took it.
func TestAForgetWaitsForAUseThatAlreadyTookTheAnswer(t *testing.T) {
	entry := carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")
	hold := newGate("ask")
	b, _, rec, _ := carriedBroker(t, []record.StandingEntry{entry}, func(o *Options) { o.Emit = hold.wrap(o.Emit) })
	used := make(chan Decision, 1)
	go func() {
		d, _ := b.Request(context.Background(), openRequest("/srv/in/a.md"))
		used <- d
	}()
	<-hold.held // the use has taken the answer and is writing its ask line
	forgot := make(chan error, 1)
	go func() {
		_, err := b.forget("uid:1 pid:1", entry.AskID, false)
		forgot <- err
	}()
	forgettingMarked(t, b, entry.AskID)
	close(hold.release)
	if err := <-forgot; err != nil {
		t.Fatalf("forget: %v", err)
	}
	if d := <-used; !d.Approved || d.By != "standing:"+entry.AskID {
		t.Fatalf("the use that took the answer first: %+v", d)
	}
	var order []string
	for _, e := range rec.snapshot() {
		order = append(order, e.Kind)
	}
	if want := []string{"ask", "answer", "forget"}; len(order) != 3 || order[0] != want[0] || order[1] != want[1] || order[2] != want[2] {
		t.Fatalf("the ledger's events are %v, want %v: the forget's line must follow the use's", order, want)
	}
}

// TestAForgetThatCannotWaitLeavesTheAnswerStanding: a use that does not finish keeps the forget from writing its line; the
// forget says so and gives up, and the answer is used again.
func TestAForgetThatCannotWaitLeavesTheAnswerStanding(t *testing.T) {
	old := forgetWait
	forgetWait = 100 * time.Millisecond
	t.Cleanup(func() { forgetWait = old })
	entry := carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")
	hold := newGate("ask")
	b, _, rec, _ := carriedBroker(t, []record.StandingEntry{entry}, func(o *Options) { o.Emit = hold.wrap(o.Emit) })
	used := make(chan Decision, 1)
	go func() {
		d, _ := b.Request(context.Background(), openRequest("/srv/in/a.md"))
		used <- d
	}()
	<-hold.held
	if n, err := b.forget("uid:1 pid:1", entry.AskID, false); !errors.Is(err, ErrForgetBusy) || n != 0 {
		t.Fatalf("a forget with a use unfinished: %d, %v; want ErrForgetBusy and nothing removed", n, err)
	}
	close(hold.release)
	<-used
	for _, e := range rec.snapshot() {
		if e.Kind == "forget" {
			t.Fatal("a forget line was written although a use had not finished")
		}
	}
	if got := b.Standing(); len(got) != 1 {
		t.Fatalf("Standing() = %+v after a forget that gave up, want the answer", got)
	}
	if d, _ := b.Request(context.Background(), openRequest("/srv/in/a.md")); !d.Approved || d.By != "standing:"+entry.AskID {
		t.Fatalf("the answer is not used again: %+v", d)
	}
}

// TestForgetTakesBackOnlyAPersonsOwnAnswers: a timeout's standing refusal and a standing alternate file stand for their
// run: a forget by id says they do not stand as an answer, and forget all leaves them.
func TestForgetTakesBackOnlyAPersonsOwnAnswers(t *testing.T) {
	person := carriedEntry(1, true, "open", "fs.ask[0]", "/srv/in/a.md")
	deadlines := newDeadlineClock()
	b, _, _, _ := carriedBroker(t, []record.StandingEntry{person}, func(o *Options) { deadlines.use(o); o.TimeoutStands = true })
	unanswered := requestAsync(b, openRequest("/srv/never-answered"))
	deadlines.waitRunning(t, 1)
	deadlines.advance(time.Minute)
	if d := decisionWithin(t, unanswered); d.Reason != ReasonTimeout {
		t.Fatalf("the unanswered request: %+v", d)
	}
	altKey := standingKey{"open", "fs.ask[0]", "/srv/alt", ""}
	altID := "q-" + "00000000000000000000000000000abc"
	b.mu.Lock()
	b.standing[altKey] = standing{askID: altID, alternate: "/srv/stand-in", at: t0, run: runNow}
	b.mu.Unlock()
	var timeoutID string
	for _, a := range b.Standing() {
		if a.Kind == askproto.StandingTimeout {
			timeoutID = a.Entry.AskID
		}
	}
	if timeoutID == "" {
		t.Fatal("no timeout refusal stands")
	}
	for _, id := range []string{timeoutID, altID} {
		if n, err := b.forget("uid:1 pid:1", id, false); !errors.Is(err, askproto.ErrNotStanding) || n != 0 {
			t.Fatalf("forget %s: %d, %v; want ErrNotStanding", id, n, err)
		}
	}
	if n, err := b.forget("uid:1 pid:1", "", true); err != nil || n != 1 {
		t.Fatalf("forget all: %d, %v; want the person's one answer", n, err)
	}
	kinds := map[string]int{}
	for _, a := range b.Standing() {
		kinds[a.Kind]++
	}
	if kinds[askproto.StandingTimeout] != 1 || kinds[askproto.StandingAlternate] != 1 || kinds[askproto.StandingAnswer] != 0 {
		t.Fatalf("after forget all the standing kinds are %v, want the timeout's refusal and the alternate left", kinds)
	}
}

// TestForgetUnderTheRootOnlyFloorIsAnAnswersRule: where only root may answer, a person's forget from another user is
// refused as an answer is.
func TestForgetUnderTheRootOnlyFloorIsAnAnswersRule(t *testing.T) {
	_, dir := testBroker(t, func(o *Options) {
		o.OwnerOnly = &OwnerOnlyAuthority{AgentUID: 1001, Check: func() error { return nil },
			readSnapshot: func(p Peer, authorize func(Peer) error) (Peer, error) { return p, authorize(p) }}
	})
	if os.Geteuid() == 0 {
		t.Skip("root is the floor's own answerer")
	}
	for _, id := range []string{"", "q-" + "00000000000000000000000000000abc"} {
		if _, err := ForgetFor(context.Background(), dir, os.Getpid(), id); !errors.Is(err, askproto.ErrOwnerOnly) {
			t.Fatalf("forget %q under the root-only floor: %v, want ErrOwnerOnly", id, err)
		}
	}
}
