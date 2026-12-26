// SPDX-License-Identifier: AGPL-3.0-only

package ask

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const removedFile = "/srv/in/a.md"

// removal asks to remove a file, or a link with covers false: the two have one key.
func removal(covers bool) Request {
	return Request{Op: record.FSUnlink, Target: removedFile, Rule: "fs.ask[0]", Hold: HoldMutation, CoversCreate: covers, PID: os.Getpid(), TID: os.Getpid()}
}

// TestOnlyAYesCoversTheCreate: a question that says a yes covers the create says so wherever a client reads it, and the
// decision covers the create when a person approved, for this request and for each one an "always" answers later.
func TestOnlyAYesCoversTheCreate(t *testing.T) {
	for _, tc := range []struct {
		covers, approve, always, want bool
	}{
		{covers: true, approve: true, want: true},
		{covers: true, approve: true, always: true, want: true},
		{covers: true, approve: false},
		{covers: true, approve: false, always: true},
		{covers: false, approve: true},
		{covers: false, approve: true, always: true},
	} {
		t.Run(fmt.Sprintf("covers=%v approve=%v always=%v", tc.covers, tc.approve, tc.always), func(t *testing.T) {
			rec := &recorder{}
			b, dir := testBroker(t, func(o *Options) { o.Emit = rec.emit })
			ch := requestAsync(b, removal(tc.covers))
			listed := waitAsk(t, dir)
			detail, err := DetailFor(context.Background(), dir, os.Getpid(), listed.AskID)
			if err != nil || listed.CoversCreate != tc.covers || detail.CoversCreate != tc.covers {
				t.Fatalf("listed %v, in full %v (%v); want %v", listed.CoversCreate, detail.CoversCreate, err, tc.covers)
			}
			if _, err := AnswerFor(context.Background(), dir, os.Getpid(), listed.AskID, tc.approve, tc.always); err != nil {
				t.Fatal(err)
			}
			if d := decisionWithin(t, ch); d.Approved != tc.approve || d.CoversCreate != tc.want {
				t.Fatalf("decision %+v, want it to cover the create %v", d, tc.want)
			}
			if asked := rec.snapshot()[0].Request.CoversCreate; asked != tc.covers {
				t.Fatalf("the ask line says %v, want %v", asked, tc.covers)
			}
			if !tc.always {
				return
			}
			d, err := b.Request(context.Background(), removal(tc.covers))
			if err != nil || !d.Always || d.Approved != tc.approve || d.CoversCreate != tc.want || rec.snapshot()[2].Request.CoversCreate != tc.want {
				t.Fatalf("a later use = %+v, %v; want it to cover the create %v, and its ask line to say so", d, err, tc.want)
			}
			items, _, err := StandingFor(context.Background(), dir, os.Getpid())
			if err != nil || len(items) != 1 || items[0].CoversCreate != tc.want {
				t.Fatalf("standing %+v, %v; want one that covers the create %v", items, err, tc.want)
			}
		})
	}
}

func TestATimeoutCoversNothing(t *testing.T) {
	for _, stands := range []bool{false, true} {
		clk := newDeadlineClock()
		b, _ := testBroker(t, func(o *Options) { clk.use(o); o.TimeoutStands = stands })
		if d := clk.timesOut(t, b, removal(true)); d.Approved || d.CoversCreate {
			t.Fatalf("stands %v: %+v", stands, d)
		}
	}
}

// TestAStandingYesCoversWhatItsOwnQuestionSaid: a yes to the removal of a link stands for the same name when it is a file,
// and covers no create then; nor does a yes about a file when the name is a link.
func TestAStandingYesCoversWhatItsOwnQuestionSaid(t *testing.T) {
	for _, answered := range []bool{false, true} {
		rec := &recorder{}
		b, dir := testBroker(t, func(o *Options) { o.Emit = rec.emit })
		ch := requestAsync(b, removal(answered))
		if _, err := AnswerFor(context.Background(), dir, os.Getpid(), waitAsk(t, dir).AskID, true, true); err != nil {
			t.Fatal(err)
		}
		decisionWithin(t, ch)
		d, err := b.Request(context.Background(), removal(!answered))
		if err != nil || !d.Approved || !d.Always || d.CoversCreate || rec.snapshot()[2].Request.CoversCreate {
			t.Fatalf("answered about a covering question %v, used for the other: %+v, %v", answered, d, err)
		}
	}
}

// TestAnAlwaysGivenToTheOtherQuestionCoversNothing: two held requests of one key, only one of them said to cover the
// create, are answered by one "always". A decision covers the create only where both the question that was answered and the
// request's own say so.
func TestAnAlwaysGivenToTheOtherQuestionCoversNothing(t *testing.T) {
	for _, answered := range []bool{false, true} {
		b, dir := testBroker(t, nil)
		covering, plain := requestAsync(b, removal(true)), requestAsync(b, removal(false))
		heldAskIDs(t, dir, 2)
		items, err := ListFor(context.Background(), dir, os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			if it.CoversCreate == answered {
				if _, err := AnswerFor(context.Background(), dir, os.Getpid(), it.AskID, true, true); err != nil {
					t.Fatal(err)
				}
			}
		}
		c, p := decisionWithin(t, covering), decisionWithin(t, plain)
		if !c.Approved || !p.Approved || c.CoversCreate != answered || p.CoversCreate {
			t.Fatalf("answered the covering question %v: it %+v, the other %+v", answered, c, p)
		}
	}
}

// TestAYesToTheRemovalLeavesANoToTheWriteStanding: a person who refused every write of the name is asked about the removal
// alone. A refusal that a timeout left is nobody's decision, and does not count.
func TestAYesToTheRemovalLeavesANoToTheWriteStanding(t *testing.T) {
	allowed := func(t *testing.T, b *Broker, dir string, want bool) {
		t.Helper()
		ch := requestAsync(b, removal(true))
		listed := waitAsk(t, dir)
		if _, err := AnswerFor(context.Background(), dir, os.Getpid(), listed.AskID, true, false); err != nil {
			t.Fatal(err)
		}
		if d := decisionWithin(t, ch); listed.CoversCreate != want || !d.Approved || d.CoversCreate != want {
			t.Fatalf("listed %v, decision %+v; want the create covered %v", listed.CoversCreate, d, want)
		}
	}
	t.Run("refused by a person", func(t *testing.T) {
		b, dir, _, _ := carriedBroker(t, []record.StandingEntry{carriedEntry(1, false, "open", "fs.ask[0]", removedFile)})
		allowed(t, b, dir, false)
	})
	t.Run("allowed by a person", func(t *testing.T) {
		b, dir, _, _ := carriedBroker(t, []record.StandingEntry{carriedEntry(1, true, "open", "fs.ask[0]", removedFile)})
		allowed(t, b, dir, true)
	})
	t.Run("refused by a timeout", func(t *testing.T) {
		clk := newDeadlineClock()
		b, dir := testBroker(t, func(o *Options) { clk.use(o); o.TimeoutStands = true })
		clk.timesOut(t, b, openRequest(removedFile))
		if d := testutil.Await(t, requestAsync(b, openRequest(removedFile)), "the standing refusal"); d.Approved || !d.Always {
			t.Fatalf("the timeout left no refusal: %+v", d)
		}
		allowed(t, b, dir, true)
	})
}

// TestACarriedYesCoversWhatItDidWhenGiven: an answer passed on from the run before covers the create when its entry says so.
func TestACarriedYesCoversWhatItDidWhenGiven(t *testing.T) {
	for _, covers := range []bool{false, true} {
		e := carriedEntry(1, true, record.FSUnlink, "fs.ask[0]", removedFile)
		e.CoversCreate = covers
		b, _, _, _ := carriedBroker(t, []record.StandingEntry{e})
		d, err := b.Request(context.Background(), removal(true))
		if err != nil || !d.Approved || d.StandingRun != runBefore || d.CoversCreate != covers {
			t.Fatalf("entry covers %v: %+v, %v", covers, d, err)
		}
		if got := b.Standing(); len(got) != 1 || got[0].Entry != e {
			t.Fatalf("Standing() = %+v, want %+v passed on as it came", got, e)
		}
	}
}

// TestAQuestionThatCannotCoverACreateIsRefused: only an unscored removal or move may say it covers the create.
func TestAQuestionThatCannotCoverACreateIsRefused(t *testing.T) {
	score := 60
	for name, change := range map[string]func(*Request){
		"":                  func(*Request) {},
		"a move":            func(r *Request) { r.Op, r.Target2 = record.FSRename, removedFile+"~" },
		"a link":            func(r *Request) { r.Op, r.Target2 = record.FSLink, removedFile+"~" },
		"a folder made":     func(r *Request) { r.Op = record.FSMkdir },
		"an open":           func(r *Request) { r.Op, r.Hold = "open", HoldOpen },
		"a scored question": func(r *Request) { r.Score = &score },
	} {
		r := removal(true)
		change(&r)
		if want := name == "" || name == "a move"; validRequest(r) != want {
			t.Errorf("%q: valid %v, want %v", name, !want, want)
		}
	}
}
