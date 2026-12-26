// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/runtime/limits"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// windowClock is the budget watcher's clock, advanced by hand.
type windowClock struct{ mono atomic.Uint64 }

func (c *windowClock) Now() time.Time { return time.Unix(0, int64(c.mono.Load())).UTC() }
func (c *windowClock) MonoNS() uint64 { return c.mono.Load() }

// limitLineSink is the sink a real budget watcher hands its limit line to. Its Emit is where the line reaches the record,
// so it is the place a test stands to force the window between "the line is recorded" and everything the watcher does
// after it: onLimitLine runs there, on the goroutine that tripped the budget.
type limitLineSink struct {
	onLimitLine func()
	lines       atomic.Int64
}

func (s *limitLineSink) Emit(ev *record.Event) {
	if ev.Kind != record.KindLimit {
		return
	}
	s.lines.Add(1)
	if s.onLimitLine != nil {
		s.onLimitLine()
	}
}

// windowResult is what one forced window left behind.
type windowResult struct {
	status   int
	body     string
	upstream int64
	// nets are the refused limit lines the listener had delivered to its sink when the limit line was handed over.
	nets []*record.Event
}

// forceTheWindow holds one request for a person's approval, trips a real budget watcher built on lim (drive feeds it), and
// releases the request from inside the Emit of the watcher's limit line: after the limit line has reached the record and
// before trip does anything else. The request then goes through the second gate check, in forward(), with nothing but what trip
// did before the line to say whether the door is shut. It returns the answer the client got, what reached the upstream and the
// refusal lines the listener had delivered by the time the limit line returned.
func forceTheWindow(t *testing.T, lim agent.ResolvedLimits, prices *limits.PriceTable, drive func(w *limits.Watcher, clk *windowClock)) windowResult {
	t.Helper()
	var upstream atomic.Int64
	asked, release := make(chan struct{}), make(chan struct{})
	clk := &windowClock{}
	sink := &limitLineSink{}
	var w *limits.Watcher
	gate := func() (string, record.Reason, bool) {
		b, closed := w.Closed()
		if !closed {
			return "", "", false
		}
		return "limits." + b.Which, b.Reason(), true
	}
	l, recorded := askHarnessGated(t, 64, askBudget(t), gate, func(context.Context, ask.Request) (ask.Decision, error) {
		close(asked)
		<-release
		return ask.Decision{Approved: true}, nil
	}, func(http.ResponseWriter, *http.Request) { upstream.Add(1) })
	w = limits.NewWatcher(lim, prices, nil, cgroup.Cgroup{}, clk, sink)
	clk.mono.Store(1_000)
	w.Observe(&record.Event{Kind: record.KindRunStart, Source: record.SourceSupervisor, MonoNS: 1_000})

	type answer struct {
		status int
		body   string
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Post(l.BaseURL()+"/allowed", "text/plain", strings.NewReader("complete"))
		if err != nil {
			done <- answer{err: err}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		done <- answer{status: resp.StatusCode, body: string(b)}
	}()
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the request was never held for approval")
	}

	var res windowResult
	var got answer
	sink.onLimitLine = func() {
		// The limit line is in the record. Release the held request and let it reach whichever decision it reaches, then
		// read what the listener has queued: a refusal it wrote is queued before its answer, and delivered waits for it.
		close(release)
		select {
		case got = <-done:
		case <-time.After(10 * time.Second):
			t.Error("the released request got no answer")
			return
		}
		delivered(l)
		for _, e := range recorded.of(record.KindNet) {
			if e.Verdict == record.VerdictRefused && strings.HasPrefix(e.Rule, "limits.") {
				res.nets = append(res.nets, e)
			}
		}
	}
	drive(w, clk)
	if sink.lines.Load() != 1 {
		t.Fatalf("%d limit lines were handed to the record, want 1", sink.lines.Load())
	}
	if got.err != nil {
		t.Fatalf("the held request failed: %v", got.err)
	}
	res.status, res.body, res.upstream = got.status, got.body, upstream.Load()
	return res
}

// TestARequestReleasedWhenTheLimitLineIsRecordedIsRefusedNotSent forces the window the gate had to close: a request held for
// an approval is released at the instant the limit line reaches the record, before the watcher does anything else. With the
// gate closed after the line (the order this replaced) the request passed the second check and was sent to the model
// although the limit was already recorded; the gate closes first, so it is refused here and the upstream receives nothing.
// The refusal is queued before the limit line returns: in the record it stands just before the line.
func TestARequestReleasedWhenTheLimitLineIsRecordedIsRefusedNotSent(t *testing.T) {
	res := forceTheWindow(t, agent.ResolvedLimits{Set: agent.BudgetRepeats, Repeats: 2}, nil, func(w *limits.Watcher, _ *windowClock) {
		w.Observe(decisionLine(2_000))
		w.Observe(decisionLine(2_001))
	})
	if res.upstream != 0 {
		t.Fatalf("%d requests reached the upstream: a request released after the limit line was recorded was sent to the model", res.upstream)
	}
	if res.status != http.StatusForbidden || !strings.Contains(res.body, "limits.repeats") {
		t.Fatalf("the released request got %d %q, want 403 naming limits.repeats", res.status, res.body)
	}
	if len(res.nets) != 1 {
		t.Fatalf("%d limit refusal lines delivered when the limit line returned, want the held request's one: a refusal may stand just before the limit line", len(res.nets))
	}
}

// TestARefusalInTheWindowNamesTheBudgetThatTripped: the refusal a request released in the window gets carries the rule and the
// reason of the budget that closed the gate, for every budget that closes it, and never an empty one: the gate answers closed
// together with the rule and reason (one pointer to the breach), so a read that sees it closed sees which budget it was.
func TestARefusalInTheWindowNamesTheBudgetThatTripped(t *testing.T) {
	prices := &limits.PriceTable{Version: limits.PriceVersion, Models: map[string]limits.ModelPrice{"m": {InputPerMTok: 3, OutputPerMTok: 15}}}
	for _, c := range []struct {
		which  string
		reason record.Reason
		lim    agent.ResolvedLimits
		drive  func(w *limits.Watcher, clk *windowClock)
	}{
		{record.LimitRepeats, record.ReasonLimitRepeats, agent.ResolvedLimits{Set: agent.BudgetRepeats, Repeats: 2}, func(w *limits.Watcher, _ *windowClock) {
			w.Observe(decisionLine(2_000))
			w.Observe(decisionLine(2_001))
		}},
		{record.LimitTokens, record.ReasonLimitTokens, agent.ResolvedLimits{Set: agent.BudgetTokens, Tokens: 100}, func(w *limits.Watcher, _ *windowClock) {
			w.Observe(responseLine(2_000, 60, 60))
		}},
		{record.LimitCostUSD, record.ReasonLimitCost, agent.ResolvedLimits{Set: agent.BudgetCostUSD, CostUSD: 0.0001}, func(w *limits.Watcher, _ *windowClock) {
			w.Observe(responseLine(2_000, 600, 600))
		}},
		{record.LimitWall, record.ReasonLimitWall, agent.ResolvedLimits{Set: agent.BudgetWall, Wall: 5_000_000_000}, func(w *limits.Watcher, clk *windowClock) {
			clk.mono.Store(1_000 + 6_000_000_000)
			if _, err := w.Tick(context.Background()); err != nil {
				t.Error(err)
			}
		}},
		{record.LimitStallAfter, record.ReasonLimitStall, agent.ResolvedLimits{Set: agent.BudgetStallAfter, StallAfter: 5_000_000_000}, func(w *limits.Watcher, clk *windowClock) {
			clk.mono.Store(1_000 + 6_000_000_000)
			if _, err := w.Tick(context.Background()); err != nil {
				t.Error(err)
			}
		}},
	} {
		t.Run(c.which, func(t *testing.T) {
			res := forceTheWindow(t, c.lim, prices, c.drive)
			rule := "limits." + c.which
			if res.upstream != 0 || res.status != http.StatusForbidden || !strings.Contains(res.body, rule) {
				t.Fatalf("released in the window: %d %q with %d at the upstream, want 403 naming %s and none sent", res.status, res.body, res.upstream, rule)
			}
			if len(res.nets) != 1 {
				t.Fatalf("%d refusal lines, want 1", len(res.nets))
			}
			if e := res.nets[0]; e.Rule != rule || e.Reason != c.reason || e.Verdict != record.VerdictRefused || e.Authority != record.AuthorityRule {
				t.Fatalf("refusal line rule %q reason %q verdict %q authority %q, want %s / %s / refused / rule", e.Rule, e.Reason, e.Verdict, e.Authority, rule, c.reason)
			}
		})
	}
}

// decisionLine is one decision event of a tool call the run keeps repeating.
func decisionLine(mono uint64) *record.Event {
	ev := &record.Event{Kind: record.KindDecision, Source: record.SourceForwarder, MonoNS: mono}
	if err := ev.SetPayload(record.DecisionPayload{Step: 1, Tool: "read_file", InputHash: "h"}); err != nil {
		panic(err)
	}
	return ev
}

// responseLine is one ssl_response event with a usage object of in and out tokens.
func responseLine(mono uint64, in, out int) *record.Event {
	ev := &record.Event{Kind: record.KindSSLResponse, Source: record.SourceForwarder, MonoNS: mono}
	if err := ev.SetPayload(record.SSLResponsePayload{Model: "m", Status: 200, ParserVersion: "1", Usage: &record.Usage{Input: in, Output: out}}); err != nil {
		panic(err)
	}
	return ev
}
