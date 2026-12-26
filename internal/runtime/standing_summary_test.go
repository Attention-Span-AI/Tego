// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestARunWithNothingStandingStillWritesItsSummary: the summary of a run that holds no answer says so, and it is that line the
// next run reads, so an earlier run's answer cannot stand in for the nothing.
func TestARunWithNothingStandingStillWritesItsSummary(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{})
	first.ask(openReq("/srv/in/a.md"), true, true)
	first.end(g)
	second := g.mustRemember(rememberOpts{})
	if n, err := second.r.askBroker.Standing(), error(nil); err != nil || len(n) != 1 {
		t.Fatalf("the carried answer is not held: %v", n)
	}
	// The person takes it back: the run ends holding nothing, and its run_end says so.
	for _, a := range second.r.askBroker.Standing() {
		if _, err := forgetForTest(second, a.Entry.AskID); err != nil {
			t.Fatal(err)
		}
	}
	second.end(g)
	evs := second.lines()
	var p record.RunEndPayload
	if err := evs[len(evs)-1].DecodePayload(&p); err != nil || p.Standing == nil || len(p.Standing.Entries) != 0 {
		t.Fatalf("run_end.standing = %+v (%v), want a summary with no entries", p.Standing, err)
	}
	if !strings.Contains(string(evs[len(evs)-1].Payload), `"entries":[]`) {
		t.Fatalf("the member does not say its entries are none: %.300s", evs[len(evs)-1].Payload)
	}
}

// sibling is a run of the agent that keeps no answers (as one started without ask.remember is), started and ended now.
func (g *windowRig) sibling() {
	g.t.Helper()
	g.n++
	id := fmt.Sprintf("r-3f9c2a1b-0dnnqhl2q68%02d-k7m2zz", g.n)
	w, err := ledger.Open(filepath.Join(g.root, id), record.RunRef{ID: id, Agent: "retriever"}, ledger.WithAnchor(ledger.NewFileChainAnchor(g.anchor)),
		ledger.WithClock(g.clk), ledger.WithFreshRunDir())
	if err != nil {
		g.t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Tier: "landlock", Command: []string{"agent"}, Cwd: "/p", ContractSource: g.source,
		RecordMinor: record.MinorAskResolverPath}); err != nil {
		g.t.Fatal(err)
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		g.t.Fatal(err)
	}
}

// TestASummaryNamesTheRunItStartedAfter: the first run says it was first, the next names the first and its head, and a run
// of the agent that ended while a run lived, which the run could not have seen at its start, makes the following start carry
// nothing: the order of the lines is then not proved to be the order of the ends.
func TestASummaryNamesTheRunItStartedAfter(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{})
	first.ask(openReq("/srv/in/a.md"), true, true)
	if s := first.r.standingSummary(); s == nil || !s.AfterFirst || s.AfterRun != "" || s.AfterHead != "" {
		t.Fatalf("the first run's summary = %+v, want after_first", s)
	}
	first.end(g)
	second := g.mustRemember(rememberOpts{})
	s := second.r.standingSummary()
	if s == nil || s.AfterFirst || s.AfterRun != string(first.r.id) || len(s.AfterHead) != 64 {
		t.Fatalf("the second run's summary = %+v, want it after %s", s, first.r.id)
	}
	g.sibling() // ends while the second run lives
	second.end(g)
	third := g.mustRemember(rememberOpts{})
	if d := third.use(openReq("/srv/in/a.md")); d.Approved || strings.HasPrefix(d.By, "standing:") {
		t.Fatalf("an answer carried across a run of the agent that ended while the run before lived: %+v", d)
	}
	if not := third.gaps(record.GapStandingNotCarried); len(not) != 1 || !strings.Contains(not[0].Standing.Detail, "lies in chain.log between") {
		t.Fatalf("the not-carried gap = %+v, want the broken order named", not)
	}
}

// TestAForgetIsDurableBeforeTheAnswerStopsStanding: the line that takes an answer back is synced before the answer is
// removed, and a sync that fails leaves the answer standing; and only a run that keeps answers syncs its first line.
func TestAForgetIsDurableBeforeTheAnswerStopsStanding(t *testing.T) {
	g := newWindowRig(t)
	run := g.mustRemember(rememberOpts{})
	d := run.ask(openReq("/srv/in/a.md"), true, true)
	var synced atomic.Int32 // the broker's goroutine syncs; the test reads after the reply
	old := syncLedger
	t.Cleanup(func() { syncLedger = old })
	syncLedger = func(w *ledger.Writer) error { synced.Add(1); return fmt.Errorf("the disk refused") }
	if n, err := forgetForTest(run, d.AskID); err == nil || n != 0 || synced.Load() != 1 {
		t.Fatalf("forget with a refused sync: %d, %v, %d syncs; want the error, nothing removed and one sync", n, err, synced.Load())
	}
	if got := run.r.askBroker.Standing(); len(got) != 1 {
		t.Fatalf("%d answers stand after a forget that could not be made durable, want the one", len(got))
	}
}

func TestOnlyARunThatKeepsAnswersSyncsItsFirstLine(t *testing.T) {
	for _, c := range []struct {
		name string
		st   *standingRun
		want bool
	}{
		{"no key", nil, false},
		{"the key", &standingRun{}, true},
		{"the key, off", &standingRun{off: standingOffRoot}, false},
	} {
		if got := (&runner{standing: c.st}).keepsAnswers(); got != c.want {
			t.Errorf("%s: keepsAnswers = %v, want %v", c.name, got, c.want)
		}
	}
}
