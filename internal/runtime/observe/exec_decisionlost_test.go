// SPDX-License-Identifier: AGPL-3.0-only

package observe

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/runtime/supervisor"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// reading is one reading of the lost counter: the instant it was taken (CLOCK_MONOTONIC, the clock of every sample's
// header) and the counter's value.
type reading struct{ at, n uint64 }

// scriptLost is the run's lost counter and the clock together: reading k gives rs[k].n, and the two clock reads that bracket
// it (readLost) both give rs[k].at, so the window of a loss the reading k sees is (the previous reading's instant, rs[k].at].
// The first reading is the baseline; the last repeats. Every Mono call must be one of readLost's, so a test with another
// source of clock reads (a sample that cannot be decoded) uses a clock of its own.
type scriptLost struct {
	mu    sync.Mutex
	rs    []reading
	reads int
	ticks int
}

func scripted(rs ...reading) *scriptLost { return &scriptLost{rs: rs} }

func (s *scriptLost) Lost() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := min(s.reads, len(s.rs)-1)
	s.reads++
	return s.rs[k].n, nil
}

func (s *scriptLost) Mono() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := min(s.ticks/2, len(s.rs)-1)
	s.ticks++
	return s.rs[k].at
}

// namedAt is a ContinuedExec that joins each result to an attempt that began at start[the result's own time], and to
// none when the time is not listed (an attempt whose metadata is missing).
func namedAt(start map[uint64]uint64) func(int, int, uint64, uint64) (supervisor.ExecNaming, bool) {
	return func(_, _ int, _, at uint64) (supervisor.ExecNaming, bool) {
		from, ok := start[at]
		return outcomeNaming(from), ok
	}
}

// failedExecs runs the results of exec attempts (each a sample at its own time with the errno ret) through a recorder whose
// counter is lost, in the order given; the attempt of each began at start[its time]. It returns the lines in order.
func failedExecs(t *testing.T, lost *scriptLost, start map[uint64]uint64, ret int64, at []uint64, before ...[]byte) ([]execOutcomePayload, *Recorder) {
	t.Helper()
	f := newFixture(t)
	samples := slices.Clone(before)
	for _, a := range at {
		samples = append(samples, execResultSample(execOutcomeHeader(a), ret))
	}
	r, sink := runRecorder(t, f, Options{ExecResults: true, Lost: lost, Mono: lost.Mono, FlushInterval: time.Hour,
		ContinuedExec: namedAt(start)}, samples...)
	var out []execOutcomePayload
	for _, ev := range sink.byKind(record.KindExec) {
		out = append(out, payload[execOutcomePayload](t, ev))
	}
	if len(out) != len(at) {
		t.Fatalf("%d exec lines, want %d", len(out), len(at))
	}
	return out, r
}

// windowsOf is the windows the gap why reports.
func windowsOf(r *Recorder, why string) []record.LostWindow {
	for _, g := range r.Gaps() {
		if g.Why == why && g.Windows != nil {
			return *g.Windows
		}
	}
	return nil
}

// lostExecResult runs one failed exec whose attempt began at 10 and failed at 30 through a run whose counter was read at 1
// (the baseline) and, when the line was written, at 40, and returns its line, payload and the recorder.
func lostExecResult(t *testing.T, ret int64, lost []uint64, before ...[]byte) (*record.Event, execOutcomePayload, *Recorder) {
	t.Helper()
	f := newFixture(t)
	rs := []reading{{1, lost[0]}}
	for _, n := range lost[1:] {
		rs = append(rs, reading{40, n})
	}
	l := scripted(rs...)
	r, sink := runRecorder(t, f, Options{ExecResults: true, Lost: l, Mono: l.Mono, FlushInterval: time.Hour,
		ContinuedExec: namedAt(map[uint64]uint64{30: 10})},
		append(before, execResultSample(execOutcomeHeader(30), ret))...)
	ev, p := oneExecOutcome(t, sink)
	return ev, p, r
}

// TestExecResultNamesTheGapThatLostItsDecision (public issue 65): a failed exec with EACCES and no decision record, in a
// run whose ring lost records while the attempt was under way, is an observed line that says its decision may be among
// them; it is no refusal. The lost counter is read when the line is written, so the ring's drop that came with this very
// exec is counted, and the gap line says when: between the baseline reading (1) and that one (40).
func TestExecResultNamesTheGapThatLostItsDecision(t *testing.T) {
	ev, p, r := lostExecResult(t, -13, []uint64{0, 4})
	if ev.Verdict != record.VerdictObserved || ev.Rule != RuleUnmatched || ev.Reason != "" || p.SyscallRet != -13 ||
		p.Mechanism != "" || p.PlaneReason != "" || p.ArgvFrom != "attempt" {
		t.Fatalf("the line is no longer the exec's own result: %+v / %+v", ev, p)
	}
	if !slices.Equal(p.DecisionLost, []string{record.DecisionLostRingbufFull}) || p.DecisionUnread != nil {
		t.Fatalf("decision_lost = %v, decision_unread = %v, want [ringbuf-full] and none", p.DecisionLost, p.DecisionUnread)
	}
	if n := gapCount(r.Gaps())[GapRingbufFull]; n != 4 {
		t.Fatalf("the gap the line names counts %d records, want the 4 the ring lost", n)
	}
	if got, want := windowsOf(r, GapRingbufFull), []record.LostWindow{{FromMonoNS: 1, ToMonoNS: 40, Count: 4}}; !slices.Equal(got, want) {
		t.Fatalf("the gap's windows are %+v, want %+v", got, want)
	}
	if err := ev.ValidateAt(record.MinorAttemptMarks); err != nil {
		t.Fatalf("the line does not validate at revision 42: %v", err)
	}
}

// A run that lost nothing says nothing: its EACCES is another module's or the file's own mode, and the line stays as it was.
func TestExecResultWithNoLossIsNotMarked(t *testing.T) {
	ev, p, _ := lostExecResult(t, -13, []uint64{0})
	if p.DecisionLost != nil || p.DecisionUnread != nil || ev.Verdict != record.VerdictObserved || p.SyscallRet != -13 {
		t.Fatalf("a run that lost no record marked its EACCES line: %+v / %+v", ev, p)
	}
}

// Only EACCES is what the plane refuses with: another errno of a run that lost records names nothing.
func TestExecResultOfAnotherErrnoIsNotMarked(t *testing.T) {
	for _, ret := range []int64{-8, -26, -2, -1} {
		_, p, _ := lostExecResult(t, ret, []uint64{0, 4})
		if p.DecisionLost != nil || p.DecisionUnread != nil {
			t.Errorf("syscall_ret %d carries decision_lost %v / decision_unread %v", ret, p.DecisionLost, p.DecisionUnread)
		}
	}
}

// A decision record that survived is the decision: the line is the refusal, and a loss elsewhere in the run marks nothing.
func TestExecResultWithItsDecisionIsNotMarked(t *testing.T) {
	f := newFixture(t)
	f.rules, _ = planeTable(f)
	h := execOutcomeHeader(20)
	h.Reason = uint8(bpf.ReasonExecNotAllowed)
	n := outcomeNaming(10)
	l := scripted(reading{1, 0}, reading{40, 9})
	_, sink := runRecorder(t, f, Options{ExecResults: true, Lost: l, Mono: l.Mono, FlushInterval: time.Hour,
		ContinuedExec: func(int, int, uint64, uint64) (supervisor.ExecNaming, bool) { return n, true }},
		planeExecSample(h, uint32(bpf.PlaneRuleNone), "/refused/tool"), execResultSample(execOutcomeHeader(30), -13))
	ev, p := oneExecOutcome(t, sink)
	if ev.Verdict != record.VerdictRefused || p.DecisionLost != nil || p.DecisionUnread != nil {
		t.Fatalf("a refusal that was read carries decision_lost: %+v / %+v", ev, p)
	}
}

// A loss well before the attempt marks nothing (public issue 65, the limit this removes): the ring lost 4 records, and the
// counter, read when the first start failed, put them before time 7. A later start (began at 10, failed at 30) is no
// attempt they could have held, whatever its errno's cause, and its line has no field; the first (began 2, failed 6) is.
// The run-wide rule marked both.
func TestExecResultAfterAnEarlierLossIsNotMarked(t *testing.T) {
	l := scripted(reading{1, 0}, reading{7, 4}, reading{40, 4})
	got, r := failedExecs(t, l, map[uint64]uint64{6: 2, 30: 10}, -13, []uint64{6, 30})
	if !slices.Equal(got[0].DecisionLost, []string{record.DecisionLostRingbufFull}) {
		t.Fatalf("the start the loss could have held (2 to 6): decision_lost = %v, want [ringbuf-full]", got[0].DecisionLost)
	}
	if got[1].DecisionLost != nil || got[1].DecisionUnread != nil {
		t.Fatalf("a start 10 to 30, after the loss (1 to 7): decision_lost = %v, decision_unread = %v, want none", got[1].DecisionLost, got[1].DecisionUnread)
	}
	if w := windowsOf(r, GapRingbufFull); !slices.Equal(w, []record.LostWindow{{FromMonoNS: 1, ToMonoNS: 7, Count: 4}}) {
		t.Fatalf("the gap's windows are %+v", w)
	}
}

// A loss that overlaps the attempt marks it, and the counter's quiet readings narrow the window: readings at 1, 20, 28
// and 40 with the 4 records counted by the third place them in (20, 28], inside the attempt 10 to 30.
func TestExecResultWhoseTimeHeldTheLossIsMarked(t *testing.T) {
	l := scripted(reading{1, 0}, reading{20, 0}, reading{28, 4}, reading{40, 4})
	got, r := failedExecs(t, l, map[uint64]uint64{22: 10, 30: 10}, -13, []uint64{22, 30})
	// the first result's own reading (20) saw nothing; the second's (28) saw 4: that start is the one it could have held
	if got[0].DecisionLost != nil {
		t.Fatalf("a start that failed at 22, before the loss was counted (20 to 28): decision_lost = %v", got[0].DecisionLost)
	}
	if !slices.Equal(got[1].DecisionLost, []string{record.DecisionLostRingbufFull}) {
		t.Fatalf("a start 10 to 30 that the loss (20 to 28) fell in: decision_lost = %v, want [ringbuf-full]", got[1].DecisionLost)
	}
	if w := windowsOf(r, GapRingbufFull); !slices.Equal(w, []record.LostWindow{{FromMonoNS: 20, ToMonoNS: 28, Count: 4}}) {
		t.Fatalf("the gap's windows are %+v", w)
	}
}

// A loss whose counter could not be read at the start has a window with no start (it may have happened any time before the
// reading that saw it): it counts for every attempt that failed before that reading ended, which is today's wide behaviour for
// that loss and never narrower than the truth.
func TestExecResultWithALossOfNoKnownStartIsMarked(t *testing.T) {
	f := newFixture(t)
	l := &deadLost{scriptLost: scripted(reading{1, 0}, reading{40, 4})}
	r, sink := runRecorder(t, f, Options{ExecResults: true, Lost: l, Mono: l.Mono, FlushInterval: time.Hour,
		ContinuedExec: namedAt(map[uint64]uint64{30: 10})}, execResultSample(execOutcomeHeader(30), -13))
	_, p := oneExecOutcome(t, sink)
	if !slices.Equal(p.DecisionLost, []string{record.DecisionLostRingbufFull}) {
		t.Fatalf("a loss with no start, counted at 40, and a start 10 to 30: decision_lost = %v", p.DecisionLost)
	}
	w := windowsOf(r, GapRingbufFull)
	if len(w) != 1 || w[0].FromMonoNS != 0 || w[0].Count != 4 {
		t.Fatalf("the gap's windows are %+v, want one with no start and 4 records", w)
	}
}

// deadLost is a counter whose baseline reading failed, as at a run whose map could not be read when the recorder opened.
type deadLost struct {
	*scriptLost
	failed bool
}

func (d *deadLost) Lost() (uint64, error) {
	if !d.failed {
		d.failed = true
		_, _ = d.scriptLost.Lost()
		return 0, errors.New("no counter")
	}
	return d.scriptLost.Lost()
}

// A loss no later than the attempt began does not mark it, and one that begins after it failed does not either, whatever the
// windows' other end: the window must meet the attempt's time.
func TestLostWindowAgainstAnAttempt(t *testing.T) {
	const pid, start = 50, 900
	for _, c := range []struct {
		name string
		w    record.LostWindow
		want bool
	}{
		{"before the attempt", record.LostWindow{FromMonoNS: 1, ToMonoNS: 9, Count: 1}, false},
		{"ends as the attempt begins", record.LostWindow{FromMonoNS: 1, ToMonoNS: 10, Count: 1}, true},
		{"inside the attempt", record.LostWindow{FromMonoNS: 12, ToMonoNS: 13, Count: 1}, true},
		{"spans the attempt", record.LostWindow{FromMonoNS: 1, ToMonoNS: 90, Count: 1}, true},
		{"begins as the attempt fails", record.LostWindow{FromMonoNS: 30, ToMonoNS: 40, Count: 1}, true},
		{"after the attempt", record.LostWindow{FromMonoNS: 31, ToMonoNS: 40, Count: 1}, false},
		{"no start, ends before", record.LostWindow{ToMonoNS: 9, Count: 1}, false},
		{"no start, ends inside", record.LostWindow{ToMonoNS: 12, Count: 1}, true},
		{"no end, begins before the failure", record.LostWindow{FromMonoNS: 20, Count: 1}, true},
		{"no end, begins after the failure", record.LostWindow{FromMonoNS: 31, Count: 1}, false},
		{"no bounds", record.LostWindow{Count: 1}, true},
		{"this process's fragment", record.LostWindow{FromMonoNS: 12, ToMonoNS: 12, Count: 1, PID: pid, StartNS: start}, true},
		{"another process's fragment", record.LostWindow{FromMonoNS: 12, ToMonoNS: 12, Count: 1, PID: pid + 1, StartNS: start}, false},
		{"a reused pid's fragment", record.LostWindow{FromMonoNS: 12, ToMonoNS: 12, Count: 1, PID: pid, StartNS: start + 1}, false},
	} {
		if got := couldHold(c.w, pid, start, 10, 30); got != c.want {
			t.Errorf("%s: couldHold = %v, want %v", c.name, got, c.want)
		}
	}
	if !couldHold(record.LostWindow{FromMonoNS: 1, ToMonoNS: 9, Count: 1}, pid, start, 0, 30) {
		t.Error("an attempt that began at an unknown time (0) can have begun before any loss")
	}
}

// An attempt whose metadata did not join began at an unknown time: every loss that began before it failed could hold it, and
// one that began after it failed could not. Its line is the same shape with no argv_from.
func TestExecResultWithNoAttemptMetadataIsMarkedByItsFailureTime(t *testing.T) {
	l := scripted(reading{1, 0}, reading{7, 4}, reading{40, 4})
	got, r := failedExecs(t, l, nil, -13, []uint64{30})
	if !slices.Equal(got[0].DecisionLost, []string{record.DecisionLostRingbufFull}) || got[0].ArgvFrom != "" {
		t.Fatalf("an unjoined start after a loss: decision_lost = %v, argv_from = %q", got[0].DecisionLost, got[0].ArgvFrom)
	}
	if gapCount(r.Gaps())[GapExecMetadataMissing] != 1 {
		t.Fatalf("the unjoined start is not stated as a gap: %v", r.Gaps())
	}
	// a start that failed at 30, handled after a loss whose window (40, 50] began later, is not one that loss could hold; one
	// that failed at 47, inside the window, is
	l = scripted(reading{1, 0}, reading{40, 0}, reading{50, 4})
	got, _ = failedExecs(t, l, nil, -13, []uint64{45, 47, 30})
	if got[0].DecisionLost != nil || !slices.Equal(got[1].DecisionLost, []string{record.DecisionLostRingbufFull}) || got[2].DecisionLost != nil {
		t.Fatalf("unjoined starts at 45, 47 and 30 with a loss in (40, 50]: decision_lost = %v, %v, %v", got[0].DecisionLost,
			got[1].DecisionLost, got[2].DecisionLost)
	}
}

// exec-fragment-overflow is the recorder's own loss of decision fragments. It places the loss at the dropped fragment's
// moment and in its process: a fragment of this process, made during the attempt, is a decision this attempt may have lost.
func TestExecResultNamesFragmentOverflowOfItsOwnProcess(t *testing.T) {
	// the fragment of this attempt (12), then enough of other processes' to push it out of the ring before the result
	mine := execOutcomeHeader(12)
	mine.Reason = uint8(bpf.ReasonExecNotAllowed)
	fill := append([][]byte{planeExecSample(mine, uint32(bpf.PlaneRuleNone), "/refused/tool")}, fragmentsOf(func(i int) sample {
		return sample{PID: uint32(1000 + i), TID: uint32(1000 + i), Start: execOutcomeHeader(0).Start, MonoNS: uint64(100 + i)}
	})...)
	l := scripted(reading{1, 0})
	got, r := failedExecs(t, l, map[uint64]uint64{30: 10}, -13, []uint64{30}, fill...)
	if gapCount(r.Gaps())[GapExecFragmentOverflow] == 0 {
		t.Fatalf("the fixture did not overflow the fragment ring: %v", r.Gaps())
	}
	if !slices.Equal(got[0].DecisionLost, []string{record.DecisionLostFragmentOverflow}) {
		t.Fatalf("decision_lost = %v, want [exec-fragment-overflow]", got[0].DecisionLost)
	}
	w := windowsOf(r, GapExecFragmentOverflow)
	if len(w) < 2 || w[0].PID != 50 || w[0].StartNS != 900*proc.NanosPerTick || w[0].FromMonoNS != 12 || w[0].ToMonoNS != 12 {
		t.Fatalf("the gap's windows %+v do not name the dropped fragment's process and moment first", w)
	}
	// and both gaps named, sorted, when the ring lost records too
	l = scripted(reading{1, 0}, reading{40, 2})
	got, _ = failedExecs(t, l, map[uint64]uint64{30: 10}, -13, []uint64{30}, fill...)
	if !slices.Equal(got[0].DecisionLost, []string{record.DecisionLostFragmentOverflow, record.DecisionLostRingbufFull}) {
		t.Fatalf("decision_lost = %v, want both, sorted", got[0].DecisionLost)
	}
}

// A fragment of another process that the recorder dropped could not have been this attempt's decision: the start has no field.
func TestExecResultWithOnlyAnotherProcessesFragmentsLostIsNotMarked(t *testing.T) {
	fill := fragmentsOf(func(i int) sample {
		return sample{PID: uint32(1000 + i), TID: uint32(1000 + i), Start: execOutcomeHeader(0).Start, MonoNS: uint64(12 + i%3)}
	})
	l := scripted(reading{1, 0})
	got, r := failedExecs(t, l, map[uint64]uint64{30: 10}, -13, []uint64{30}, fill...)
	if gapCount(r.Gaps())[GapExecFragmentOverflow] == 0 {
		t.Fatalf("the fixture did not overflow the fragment ring: %v", r.Gaps())
	}
	if got[0].DecisionLost != nil {
		t.Fatalf("decision_lost = %v for a loss of other processes' fragments", got[0].DecisionLost)
	}
}

// fragmentsOf is execFragmentLimit+1 decision fragments, made by the headers h gives, so the ring drops the first.
func fragmentsOf(h func(i int) sample) [][]byte {
	var fill [][]byte
	for i := 0; i <= execFragmentLimit; i++ {
		s := h(i)
		s.Reason = uint8(bpf.ReasonExecNotAllowed)
		fill = append(fill, planeExecSample(s, uint32(bpf.PlaneRuleNone), "/elsewhere"))
	}
	return fill
}

// A sample of the ring that cannot be decoded has no time of its own: the line of a start that failed after it was read
// carries decision_unread (a sibling of decision_lost, so that no reader of the closed set of decision_lost refuses it),
// and one that began after the sample was read does not. Its window has no start and ends where the sample was read.
func TestExecResultNamesASampleThatCouldNotBeDecoded(t *testing.T) {
	f := newFixture(t)
	garbage := []byte{1, 2, 3}
	r, sink := runRecorder(t, f, Options{ExecResults: true, Mono: func() uint64 { return 20 }, FlushInterval: time.Hour,
		ContinuedExec: namedAt(map[uint64]uint64{30: 10, 60: 50})},
		garbage, execResultSample(execOutcomeHeader(30), -13), execResultSample(execOutcomeHeader(60), -13))
	evs := sink.byKind(record.KindExec)
	if len(evs) != 2 {
		t.Fatalf("%d exec lines, want 2", len(evs))
	}
	p0, p1 := payload[execOutcomePayload](t, evs[0]), payload[execOutcomePayload](t, evs[1])
	if !slices.Equal(p0.DecisionUnread, []string{record.DecisionUnreadMalformed}) || p0.DecisionLost != nil {
		t.Fatalf("a start 10 to 30 after a sample read at 20 that could not be decoded: decision_unread = %v, decision_lost = %v", p0.DecisionUnread, p0.DecisionLost)
	}
	if p1.DecisionUnread != nil || p1.DecisionLost != nil {
		t.Fatalf("a start 50 to 60, begun after the sample was read: decision_unread = %v, decision_lost = %v", p1.DecisionUnread, p1.DecisionLost)
	}
	if w := windowsOf(r, GapMalformedRecord); !slices.Equal(w, []record.LostWindow{{ToMonoNS: 20, Count: 1}}) {
		t.Fatalf("the gap's windows are %+v", w)
	}
	if err := evs[0].ValidateAt(record.MinorAttemptMarks); err != nil {
		t.Fatalf("the line does not validate at revision 42: %v", err)
	}
}

// The malformed-record gap is raised by more than an undecodable sample (a plane sample whose reason no hook gives, an
// out-of-range result): only the sample that could not be decoded is a loss a decision may be among, so the others have
// no window, and a run that had only those marks nothing.
func TestMalformedRecordOfAnotherKindMarksNothing(t *testing.T) {
	l := scripted(reading{1, 0})
	got, r := failedExecs(t, l, map[uint64]uint64{30: 10}, -13, []uint64{30}, execResultSample(execOutcomeHeader(20), 7))
	if gapCount(r.Gaps())[GapMalformedRecord] == 0 {
		t.Fatalf("the fixture raised no malformed-record gap: %v", r.Gaps())
	}
	if got[0].DecisionUnread != nil || got[0].DecisionLost != nil {
		t.Fatalf("a malformed result of another start marked this one: %v %v", got[0].DecisionUnread, got[0].DecisionLost)
	}
}

// Past record.MaxLostWindows the log joins the two nearest windows: it never drops a loss and never narrows one, and its
// windows stay sorted, so the gap line a long run writes is valid.
func TestLossLogJoinsTheNearestPastTheBound(t *testing.T) {
	var l lossLog
	total := 0
	for i := 0; i < 3*record.MaxLostWindows; i++ {
		at := uint64(1000 * (i + 1))
		if i == 5 { // two windows that touch: the nearest pair
			l.add(lostWindow{FromMonoNS: 6000, ToMonoNS: 6500, Count: 1})
			total++
		}
		l.add(lostWindow{FromMonoNS: at, ToMonoNS: at + 10, Count: 2})
		total += 2
	}
	if len(l.ws) != record.MaxLostWindows {
		t.Fatalf("%d windows, want the bound %d", len(l.ws), record.MaxLostWindows)
	}
	sum := 0
	for i, w := range l.ws {
		sum += w.Count
		if i > 0 && w.FromMonoNS < l.ws[i-1].FromMonoNS {
			t.Fatalf("window %d starts before window %d: %+v", i, i-1, l.ws)
		}
	}
	if sum != total {
		t.Fatalf("the windows hold %d records, want %d: a loss was dropped", sum, total)
	}
	// every instant the first windows covered is still covered
	if !couldHold(l.ws[0], 1, 1, 1000, 1010) {
		t.Fatalf("the first window %+v no longer covers where it began", l.ws[0])
	}
}

// The names the field may carry are the recorder's own gap names.
func TestDecisionLostNamesAreTheRecordersGaps(t *testing.T) {
	if record.DecisionLostRingbufFull != GapRingbufFull || record.DecisionLostFragmentOverflow != GapExecFragmentOverflow ||
		len(record.DecisionLostWhys) != 2 || record.DecisionUnreadMalformed != GapMalformedRecord || len(record.DecisionUnreadWhys) != 1 {
		t.Fatal("record.DecisionLostWhys or DecisionUnreadWhys names a gap this recorder does not write")
	}
}

// A command rule that admitted the exec names its facts on the kernel's line too (ADR 0048 (8)): the rule and the copy of
// argv its decision read. An admitted exec can fail with EACCES with no decision record (a pin's refusal whose sample the ring
// lost, another module, the file's mode), so the line carries both the gate's facts and decision_lost, and the writer takes
// it at revision 42. Before the validator admitted the gate's own copied_syscall mark, the writer refused this line and the
// run ended with a ledger error.
func TestExecResultOfAnAdmittedCommandNamesTheGatesFactsAndTheLoss(t *testing.T) {
	f := newFixture(t)
	n := outcomeNaming(10)
	n.CommandRule, n.CommandList, n.CommandMatch = "git status", "allow", "prefix"
	n.ArgvFacts, n.ArgvRead = record.ArgvFactsCopied, 2
	l := scripted(reading{1, 0}, reading{40, 4})
	_, sink := runRecorder(t, f, Options{ExecResults: true, Lost: l, Mono: l.Mono, FlushInterval: time.Hour,
		ContinuedExec: func(int, int, uint64, uint64) (supervisor.ExecNaming, bool) { return n, true }},
		execResultSample(execOutcomeHeader(30), -13))
	ev, p := oneExecOutcome(t, sink)
	if p.ArgvFacts != record.ArgvFactsCopied || p.CommandRule != "git status" ||
		!slices.Equal(p.DecisionLost, []string{record.DecisionLostRingbufFull}) {
		t.Fatalf("the line lost the gate's facts or the loss: %+v", p)
	}
	line, err := ev.MarshalLineAt(record.MinorAttemptMarks)
	if err != nil {
		t.Fatalf("the writer refuses the line the recorder wrote: %v", err)
	}
	if !strings.Contains(string(line), `"decision_lost":["ringbuf-full"]`) || !strings.Contains(string(line), `"argv_facts":"copied_syscall"`) {
		t.Fatalf("the written line lacks a field: %s", line)
	}
}

// An image open the kernel gave no return for (RetOK false) can be the plane's refusal of the image, so it is a lost decision of its
// own process, placed at its own moment: the start of that process that failed after it carries
// decision_unread, and one of another process does not.
func TestExecResultNamesAnImageOpenThatHadNoReturn(t *testing.T) {
	l := scripted(reading{1, 0})
	mine := execOutcomeHeader(12) // RetOK false
	got, r := failedExecs(t, l, map[uint64]uint64{30: 10}, -13, []uint64{30}, execOpenSample(mine, "/bin/tool"))
	if !slices.Equal(got[0].DecisionUnread, []string{record.DecisionUnreadMalformed}) || got[0].DecisionLost != nil {
		t.Fatalf("decision_unread = %v, decision_lost = %v, want [malformed-record] and none", got[0].DecisionUnread, got[0].DecisionLost)
	}
	w := windowsOf(r, GapMalformedRecord)
	if len(w) != 1 || w[0].PID != 50 || w[0].StartNS != 900*proc.NanosPerTick || w[0].FromMonoNS != 12 || w[0].ToMonoNS != 12 || w[0].Count != 1 {
		t.Fatalf("the gap's windows are %+v, want one at 12 in process 50", w)
	}
	other := sample{PID: 77, TID: 77, Start: mine.Start, MonoNS: 12}
	got, _ = failedExecs(t, scripted(reading{1, 0}), map[uint64]uint64{30: 10}, -13, []uint64{30}, execOpenSample(other, "/bin/tool"))
	if got[0].DecisionUnread != nil {
		t.Fatalf("another process's open with no return marked this start: %v", got[0].DecisionUnread)
	}
}
