// SPDX-License-Identifier: AGPL-3.0-only

package limits

import (
	"bytes"
	"context"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// stepLog records what a breach does and, at each step, what the gate and the limit line looked like: the order trip
// promises, seen from inside the steps themselves.
type stepLog struct {
	mu    sync.Mutex
	w     *Watcher
	steps []string
	// closedAtLimitLine and limitLineAtKill hold what the limit event's own Emit and the kill saw.
	closedAtLimitLine, closedAtKill bool
}

func (l *stepLog) note(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.steps = append(l.steps, s)
}

// Emit is the sink: the limit event is the record's, and the gate must already be closed when it is handed over.
func (l *stepLog) Emit(ev *record.Event) {
	if ev.Kind != record.KindLimit {
		return
	}
	_, closed := l.w.Closed()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closedAtLimitLine = closed
	l.steps = append(l.steps, "limit line")
}

func (l *stepLog) Kill(cgroup.Cgroup) error {
	_, closed := l.w.Closed()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closedAtKill = closed
	l.steps = append(l.steps, "kill")
	return nil
}

// TestTheGateClosesBeforeTheLimitLineIsRecorded: Closed is false while the run is under every ceiling and true from the
// breach that ends it, and the order inside the breach is the facade told (a refusal could otherwise end the agent before the
// run's reason was the limit), then the gate closed, then the limit line handed over, then the kill: so no request is
// admitted once the limit line is in the record, and the kill finds the gate closed. The facade's slow work (the log
// line) comes after the kill, and finds the gate closed too.
func TestTheGateClosesBeforeTheLimitLineIsRecorded(t *testing.T) {
	for _, c := range []struct {
		name  string
		lim   agent.ResolvedLimits
		drive func(w *Watcher)
		which string
	}{
		{"repeats", agent.ResolvedLimits{Set: agent.BudgetRepeats, Repeats: 3}, func(w *Watcher) {
			for i := range 3 {
				w.Observe(decision(uint64(2_000+i), 1, "read_file", "h"))
			}
		}, record.LimitRepeats},
		{"tokens", agent.ResolvedLimits{Set: agent.BudgetTokens, Tokens: 100}, func(w *Watcher) {
			w.Observe(response(2_000, "claude-sonnet-4-5-20250929", 60, 60, 0, 0))
		}, record.LimitTokens},
		{"cost_usd", agent.ResolvedLimits{Set: agent.BudgetCostUSD, CostUSD: 0.0001}, func(w *Watcher) {
			w.Observe(response(2_000, "claude-sonnet-4-5-20250929", 600, 600, 0, 0))
		}, record.LimitCostUSD},
	} {
		t.Run(c.name, func(t *testing.T) {
			log, clk := &stepLog{}, &fakeClock{}
			var closedAtBreach, closedAfterTrip bool
			w := NewWatcher(c.lim, testTable(), log, cgroup.Cgroup{Path: "/sys/fs/cgroup/test"}, clk, log,
				WithOnBreach(func(Breach) {
					_, closedAtBreach = log.w.Closed()
					log.note("facade told")
				}),
				WithAfterTrip(func(Breach) {
					_, closedAfterTrip = log.w.Closed()
					log.note("after trip")
				}))
			log.w = w
			w.Observe(runStart(1_000))
			if _, closed := w.Closed(); closed {
				t.Fatal("the gate is closed before any ceiling was crossed")
			}
			c.drive(w)
			b, closed := w.Closed()
			if !closed || b.Which != c.which {
				t.Fatalf("Closed() = %+v, %v after the %s breach", b, closed, c.which)
			}
			if got, want := strings.Join(log.steps, ", "), "facade told, limit line, kill, after trip"; got != want {
				t.Fatalf("the breach did %q, want %q", got, want)
			}
			if closedAtBreach {
				t.Error("the gate was already closed when the facade was told: a refusal could end the agent before the run's reason is the limit")
			}
			if !log.closedAtLimitLine {
				t.Error("the gate was still open when the limit line was handed to the record: a request released in that instant would be sent after the line")
			}
			if !log.closedAtKill {
				t.Error("the gate was open when the kill was written")
			}
			if !closedAfterTrip {
				t.Error("the gate was open when the facade's slow work ran")
			}
		})
	}
}

// TestAGateReadAtAnyInstantOfABreachSeesTheWholeBreach: the rule and the reason a refusal records come from the one
// pointer that closes the gate, so a reader that sees it closed sees which budget closed it, for every budget that closes it,
// with the reader running beside the trip and, in the window the gate was built for, from inside the limit line's own Emit.
func TestAGateReadAtAnyInstantOfABreachSeesTheWholeBreach(t *testing.T) {
	for _, c := range []struct {
		name   string
		lim    agent.ResolvedLimits
		reason record.Reason
		drive  func(w *Watcher, clk *fakeClock)
	}{
		{record.LimitRepeats, agent.ResolvedLimits{Set: agent.BudgetRepeats, Repeats: 2}, record.ReasonLimitRepeats, func(w *Watcher, _ *fakeClock) {
			w.Observe(decision(2_000, 1, "t", "h"))
			w.Observe(decision(2_001, 2, "t", "h"))
		}},
		{record.LimitTokens, agent.ResolvedLimits{Set: agent.BudgetTokens, Tokens: 100}, record.ReasonLimitTokens, func(w *Watcher, _ *fakeClock) {
			w.Observe(response(2_000, "claude-sonnet-4-5-20250929", 60, 60, 0, 0))
		}},
		{record.LimitCostUSD, agent.ResolvedLimits{Set: agent.BudgetCostUSD, CostUSD: 0.0001}, record.ReasonLimitCost, func(w *Watcher, _ *fakeClock) {
			w.Observe(response(2_000, "claude-sonnet-4-5-20250929", 600, 600, 0, 0))
		}},
		{record.LimitWall, agent.ResolvedLimits{Set: agent.BudgetWall, Wall: 5_000_000_000}, record.ReasonLimitWall, func(w *Watcher, clk *fakeClock) {
			clk.set(1_000 + 6_000_000_000)
			_, _ = w.Tick(context.Background())
		}},
		{record.LimitStallAfter, agent.ResolvedLimits{Set: agent.BudgetStallAfter, StallAfter: 5_000_000_000}, record.ReasonLimitStall, func(w *Watcher, clk *fakeClock) {
			clk.set(1_000 + 6_000_000_000)
			_, _ = w.Tick(context.Background())
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			clk := &fakeClock{}
			which := "limits." + c.name
			var w *Watcher
			var seenInWindow Breach
			var closedInWindow bool
			sink := emitFunc(func(ev *record.Event) {
				if ev.Kind == record.KindLimit {
					seenInWindow, closedInWindow = w.Closed()
				}
			})
			w = NewWatcher(c.lim, testTable(), &fakeKiller{}, cgroup.Cgroup{Path: "/sys/fs/cgroup/test"}, clk, sink)
			w.Observe(runStart(1_000))

			stop, done := make(chan struct{}), make(chan struct{})
			var half atomic.Int64
			go func() {
				defer close(done)
				for {
					select {
					case <-stop:
						return
					default:
					}
					if b, closed := w.Closed(); closed && ("limits."+b.Which != which || b.Reason() != c.reason) {
						half.Add(1)
					}
				}
			}()
			c.drive(w, clk)
			close(stop)
			<-done
			if n := half.Load(); n != 0 {
				t.Fatalf("a reader beside the trip saw the gate closed %d times without the whole breach (want rule %s, reason %s)", n, which, c.reason)
			}
			if !closedInWindow || "limits."+seenInWindow.Which != which || seenInWindow.Reason() != c.reason {
				t.Fatalf("at the limit line's own Emit the gate read %+v closed=%v, want closed with rule %s and reason %s", seenInWindow, closedInWindow, which, c.reason)
			}
		})
	}
}

// emitFunc is a Sink that is a function.
type emitFunc func(*record.Event)

func (f emitFunc) Emit(ev *record.Event) { f(ev) }

// TestTheGateStaysClosedWhenTheLimitLineCannotBeRecorded: a breach whose limit line cannot be written (here a value that is
// not JSON, so its payload cannot be made) still closes the gate and still kills the run: the door fails closed. The record
// then holds no limit line, the facade was told the run's reason, and the failure is logged, never swallowed.
func TestTheGateStaysClosedWhenTheLimitLineCannotBeRecorded(t *testing.T) {
	var logged bytes.Buffer
	sink, killer := &fakeSink{}, &fakeKiller{}
	var told int
	w := NewWatcher(agent.ResolvedLimits{Set: agent.BudgetRepeats, Repeats: 3}, nil, killer, cgroup.Cgroup{Path: "/sys/fs/cgroup/test"},
		&fakeClock{}, sink, WithLogger(slog.New(slog.NewTextHandler(&logged, nil))), WithOnBreach(func(Breach) { told++ }))
	if err := w.trip(Breach{Which: record.LimitRepeats, Value: math.NaN(), Ceiling: 3}); err != nil {
		t.Fatalf("trip: %v", err)
	}
	if b, closed := w.Closed(); !closed || b.Which != record.LimitRepeats || b.Reason() != record.ReasonLimitRepeats {
		t.Fatalf("Closed() = %+v, %v after a limit line that could not be made", b, closed)
	}
	if n := len(sink.kinds(record.KindLimit)); n != 0 {
		t.Fatalf("%d limit lines recorded for a payload that cannot be made", n)
	}
	if killer.kills.Load() != 1 || told != 1 {
		t.Fatalf("kills %d, facade told %d times, want the run ended once and its reason set once", killer.kills.Load(), told)
	}
	if !strings.Contains(logged.String(), "limit payload") {
		t.Fatalf("the failure was not logged: %q", logged.String())
	}
}

// TestWallAndStallCloseTheGateAtTheTick: the two ceilings only the clock crosses close it too.
func TestWallAndStallCloseTheGateAtTheTick(t *testing.T) {
	for _, c := range []struct {
		name, which string
		lim         agent.ResolvedLimits
	}{
		{"wall", record.LimitWall, agent.ResolvedLimits{Set: agent.BudgetWall, Wall: 5_000_000_000}},
		{"stall_after", record.LimitStallAfter, agent.ResolvedLimits{Set: agent.BudgetStallAfter, StallAfter: 5_000_000_000}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, _, _, clk, _ := newTestWatcher(t, c.lim, nil)
			w.Observe(runStart(1_000))
			clk.set(1_000 + 4_000_000_000)
			if _, err := w.Tick(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, closed := w.Closed(); closed {
				t.Fatal("the gate closed under the ceiling")
			}
			clk.set(1_000 + 6_000_000_000)
			if _, err := w.Tick(t.Context()); err != nil {
				t.Fatal(err)
			}
			if b, closed := w.Closed(); !closed || b.Which != c.which {
				t.Fatalf("Closed() = %+v, %v after the %s breach", b, closed, c.which)
			}
		})
	}
}

// TestALedgerCeilingDoesNotCloseTheGate: ledger_bytes spends nothing and its limit line has no reason code, so a
// refusal line would carry none and only add to a ledger already at its ceiling; the run is ended as before.
func TestALedgerCeilingDoesNotCloseTheGate(t *testing.T) {
	sink, killer, clk := &fakeSink{}, &fakeKiller{}, &fakeClock{}
	w := NewWatcher(agent.ResolvedLimits{}, nil, killer, cgroup.Cgroup{Path: "/sys/fs/cgroup/test"}, clk, sink,
		WithLedgerCeiling(100, func() int64 { return 500 }))
	w.Observe(runStart(1_000))
	w.Observe(decision(2_000, 1, "t", "h"))
	if _, tripped := w.Tripped(); !tripped || killer.kills.Load() != 1 {
		t.Fatalf("the ledger ceiling did not end the run: tripped %v, %d kills", tripped, killer.kills.Load())
	}
	if _, closed := w.Closed(); closed {
		t.Fatal("a ledger_bytes breach closed the admission gate")
	}
}

// TestAnUnboundedRunNeverClosesTheGate: no ceiling, no gate, however much the run does.
func TestAnUnboundedRunNeverClosesTheGate(t *testing.T) {
	w, _, _, _, _ := newTestWatcher(t, agent.ResolvedLimits{}, testTable())
	w.Observe(runStart(1_000))
	for i := range 50 {
		w.Observe(decision(uint64(2_000+i), 1, "read_file", "h"))
		w.Observe(response(uint64(2_000+i), "claude-sonnet-4-5-20250929", 600, 600, 0, 0))
	}
	if _, closed := w.Closed(); closed {
		t.Fatal("a run with no budget closed the gate")
	}
}
