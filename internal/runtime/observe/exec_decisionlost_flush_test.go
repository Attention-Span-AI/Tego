// SPDX-License-Identifier: AGPL-3.0-only

package observe

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/internal/runtime/supervisor"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"golang.org/x/sys/unix"
)

// liveLost is a lost counter the test raises by hand and that counts its own readings.
type liveLost struct{ n, reads atomic.Uint64 }

func (l *liveLost) Lost() (uint64, error) { l.reads.Add(1); return l.n.Load(), nil }

func realMono() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

// TestALossCountedAtAPeriodicReadingMarksWhatItOverlapped (the flush logic itself, with the real clock and a flush interval of
// 20 ms through Options.FlushInterval: no scripted readings): the ring loses 3 records between two readings the drain makes on its
// own, with no result in flight to read the counter. A start that began before the loss and failed after it is marked. A start that
// began after the reading that counted the loss is not, though the run has lost records. Each wait is on an event: the drain's own
// reading that counted the loss, and one more that began after it.
func TestALossCountedAtAPeriodicReadingMarksWhatItOverlapped(t *testing.T) {
	f := newFixture(t)
	ring := newFakeRing()
	lost := &liveLost{}
	var mu sync.Mutex
	began := map[uint64]uint64{} // result time -> the attempt's first evidence
	r, err := New(Options{Rules: f.rules, Reader: ring, Proc: f.procFS, ExecResults: true, Lost: lost,
		FlushInterval: 20 * time.Millisecond, ReadInterval: 5 * time.Millisecond,
		ContinuedExec: func(_, _ int, _, at uint64) (supervisor.ExecNaming, bool) {
			mu.Lock()
			defer mu.Unlock()
			a, ok := began[at]
			return outcomeNaming(a), ok
		}})
	if err != nil {
		t.Fatal(err)
	}
	sink := &fakeSink{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Start(ctx, source.RunRef{ID: "r-host-1", Agent: "retriever"}, sink); err != nil {
		t.Fatal(err)
	}
	push := func(attemptAt uint64) {
		fail := realMono()
		mu.Lock()
		began[fail] = attemptAt
		mu.Unlock()
		ring.mu.Lock()
		ring.samples = append(ring.samples, execResultSample(execOutcomeHeader(fail), -13))
		ring.mu.Unlock()
	}
	first := realMono() // the first attempt begins, then the ring loses records
	lost.n.Store(3)
	waitFor(t, func() bool { return gapCount(r.Gaps())[GapRingbufFull] == 3 }, "no periodic reading counted the loss")
	seen := lost.reads.Load()
	push(first)
	waitFor(t, func() bool { return len(sink.byKind(record.KindExec)) == 1 }, "the first result was not recorded")
	waitFor(t, func() bool { return lost.reads.Load() >= seen+2 }, "no reading began after the one that counted the loss")
	second := realMono() // begins after every window of the loss has closed
	push(second)
	waitFor(t, func() bool { return len(sink.byKind(record.KindExec)) == 2 }, "the second result was not recorded")
	if err := r.Stop(); err != nil {
		t.Fatal(err)
	}
	evs := sink.byKind(record.KindExec)
	p0, p1 := payload[execOutcomePayload](t, evs[0]), payload[execOutcomePayload](t, evs[1])
	if !slices.Equal(p0.DecisionLost, []string{record.DecisionLostRingbufFull}) {
		t.Errorf("a start that began before the loss and failed after it: decision_lost = %v, want [ringbuf-full]", p0.DecisionLost)
	}
	if p1.DecisionLost != nil {
		t.Errorf("a start that began after the reading that counted the loss: decision_lost = %v, want none", p1.DecisionLost)
	}
}

// TestEveryStartInsideALossWindowIsMarked (the record-only check of the spec, as a property of the writer): with no window joined
// and every window bounded, a start whose result time lies inside a ringbuf-full window carries the mark, and one that lies in no
// window does not. The counter rises at readings 2 and 5 of six starts, each reading taken at its start's own result.
func TestEveryStartInsideALossWindowIsMarked(t *testing.T) {
	rs := []reading{{1, 0}}
	var results []uint64
	start := map[uint64]uint64{}
	n := uint64(0)
	for k := 1; k <= 6; k++ {
		fail := uint64(100 * k)
		if k == 2 || k == 5 {
			n += 4
		}
		rs = append(rs, reading{fail + 1, n}) // read just after the result, as the recorder does
		results = append(results, fail)
		start[fail] = fail - 5
	}
	got, r := failedExecs(t, scripted(rs...), start, -13, results)
	ws := windowsOf(r, GapRingbufFull)
	if len(ws) != 2 {
		t.Fatalf("windows %+v, want 2", ws)
	}
	for k, p := range got {
		fail := float64(results[k])
		inside := false
		for _, w := range ws {
			inside = inside || (float64(w.FromMonoNS) <= fail && fail <= float64(w.ToMonoNS))
		}
		if marked := slices.Contains(p.DecisionLost, record.DecisionLostRingbufFull); marked != inside {
			t.Errorf("start %d (result at %v): marked %v, inside a window %v; windows %+v", k+1, fail, marked, inside, ws)
		}
	}
}
