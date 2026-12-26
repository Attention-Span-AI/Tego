// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/reason"
)

// fakeRefusalTime stands in for the clock and the timer of the reason file's writer, so the window is counted and
// never waited for: a scheduled write runs only when the test fires it.
type fakeRefusalTime struct {
	mu      sync.Mutex
	now     time.Time
	pending []fakeTimer
}

type fakeTimer struct {
	at time.Time
	d  time.Duration
	f  func()
}

func newFakeRefusalTime(w *Writer) *fakeRefusalTime {
	f := &fakeRefusalTime{now: time.Unix(1_000_000, 0)}
	w.refusal.mu.Lock()
	w.refusal.clock = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
	w.refusal.timer = func(d time.Duration, fn func()) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.pending = append(f.pending, fakeTimer{f.now.Add(d), d, fn})
	}
	w.refusal.mu.Unlock()
	return f
}

// advance moves the clock by d and runs every scheduled write that is due, in order.
func (f *fakeRefusalTime) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
	f.fire()
}

func (f *fakeRefusalTime) fire() {
	for {
		f.mu.Lock()
		var run func()
		for i, p := range f.pending {
			if !p.at.After(f.now) {
				run = p.f
				f.pending = append(f.pending[:i], f.pending[i+1:]...)
				break
			}
		}
		f.mu.Unlock()
		if run == nil {
			return
		}
		run()
	}
}

func (f *fakeRefusalTime) delays() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []time.Duration
	for _, p := range f.pending {
		out = append(out, p.d)
	}
	return out
}

func fileWrites(w *Writer) int {
	w.refusal.fileMu.Lock()
	defer w.refusal.fileMu.Unlock()
	return w.refusal.writes
}

// TestALoneRefusalIsWrittenWithoutTheWindow: the first refusal after a quiet period is written at once: the write is
// scheduled with no delay and runs with the clock where it was, and the file lists the refusal.
func TestALoneRefusalIsWrittenWithoutTheWindow(t *testing.T) {
	w, dir, _ := openTestWriter(t)
	startRun(t, w, 0)
	clk := newFakeRefusalTime(w)
	if err := w.Append(refusedEvent("/t/one")); err != nil {
		t.Fatal(err)
	}
	if d := clk.delays(); len(d) != 1 || d[0] != 0 {
		t.Fatalf("the write was scheduled with delays %v, want one of 0", d)
	}
	clk.fire() // the clock has not moved
	if n := fileWrites(w); n != 1 {
		t.Fatalf("%d writes with the clock not advanced, want 1", n)
	}
	waitReason(t, dir, func(f *reason.File) bool { return f.Refusals == 1 })
}

// TestAPairInQuickSuccessionIsWrittenTwiceAtOnce: a refused open and then its refused unlink, with the first write
// done between them, are both written without the window: two writes, the clock never advanced. (A third and a
// fourth are too, and the fifth waits: TestABurstOfRefusalsIsWrittenOneByOneAtOnce.)
func TestAPairInQuickSuccessionIsWrittenTwiceAtOnce(t *testing.T) {
	w, dir, _ := openTestWriter(t)
	startRun(t, w, 0)
	clk := newFakeRefusalTime(w)
	for i, target := range []string{"/t/open", "/t/unlink"} {
		if err := w.Append(refusedEvent(target)); err != nil {
			t.Fatal(err)
		}
		clk.advance(time.Microsecond) // the machine's time between the two calls
		if n := fileWrites(w); n != i+1 {
			t.Fatalf("after refusal %d: %d writes, want %d", i+1, n, i+1)
		}
	}
	waitReason(t, dir, func(f *reason.File) bool { return f.Refusals == 2 })
}

// TestAPairBeforeTheFirstWriteRunsIsOneWrite: when the write is still scheduled as the second refusal arrives, that
// one write lists both.
func TestAPairBeforeTheFirstWriteRunsIsOneWrite(t *testing.T) {
	w, dir, _ := openTestWriter(t)
	startRun(t, w, 0)
	clk := newFakeRefusalTime(w)
	for _, target := range []string{"/t/open", "/t/unlink"} {
		if err := w.Append(refusedEvent(target)); err != nil {
			t.Fatal(err)
		}
	}
	clk.fire()
	if n := fileWrites(w); n != 1 {
		t.Errorf("%d writes, want 1", n)
	}
	waitReason(t, dir, func(f *reason.File) bool { return f.Refusals == 2 })
}

// TestAFloodCostsAboutOneWritePerWindow: 10000 refusals spread over one simulated second write the file at most
// refusalBurst times at once, then once per window, and once more for the tail: never one write per refusal.
func TestAFloodCostsAboutOneWritePerWindow(t *testing.T) {
	w, _, _ := openTestWriter(t)
	startRun(t, w, 0)
	clk := newFakeRefusalTime(w)
	const n = 10000
	step := time.Second / n
	for i := range n {
		if err := w.Append(refusedEvent(fmt.Sprintf("/t/%d", i))); err != nil {
			t.Fatal(err)
		}
		clk.advance(step)
	}
	limit := refusalBurst + int(time.Second/refusalWindow) + 1
	if writes := fileWrites(w); writes > limit {
		t.Errorf("%d refusals in one second wrote the file %d times, want at most %d", n, writes, limit)
	}
	t.Logf("%d refusals, %d writes", n, fileWrites(w))
}

// burstSize is the decision the tests below hold the writer to (refusalBurst's value), not the constant itself: a
// writer with a smaller bucket must fail them.
const burstSize = 4

// writeTimes runs posts of the given targets, the clock advancing gap between them, and returns the clock's offset
// from its start at each write the file got.
func writeTimes(t *testing.T, w *Writer, clk *fakeRefusalTime, targets []string, gap time.Duration) []time.Duration {
	t.Helper()
	start := clk.now
	var at []time.Duration
	seen := fileWrites(w)
	for _, target := range targets {
		if err := w.Append(refusedEvent(target)); err != nil {
			t.Fatal(err)
		}
		clk.advance(gap)
		for n := fileWrites(w); seen < n; seen++ {
			at = append(at, clk.now.Sub(start))
		}
	}
	return at
}

func targets(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

// TestABurstOfRefusalsIsWrittenOneByOneAtOnce: a call that draws more than a pair (here four refusals, the first after
// a quiet period, each written before the next arrives) finds every one listed at once: one write each, the clock
// never moving past a microsecond. The fifth waits for the window, counted from the last write.
func TestABurstOfRefusalsIsWrittenOneByOneAtOnce(t *testing.T) {
	w, dir, _ := openTestWriter(t)
	startRun(t, w, 0)
	clk := newFakeRefusalTime(w)
	for i := range burstSize {
		if err := w.Append(refusedEvent(fmt.Sprintf("/t/%d", i))); err != nil {
			t.Fatal(err)
		}
		clk.advance(time.Microsecond)
		if n := fileWrites(w); n != i+1 {
			t.Fatalf("after refusal %d: %d writes, want %d", i+1, n, i+1)
		}
		waitReason(t, dir, func(f *reason.File) bool { return f.Refusals == uint64(i+1) })
	}
	if err := w.Append(refusedEvent("/t/late")); err != nil {
		t.Fatal(err)
	}
	if d := clk.delays(); len(d) != 1 || d[0] <= 0 || d[0] > refusalWindow {
		t.Fatalf("the refusal after the burst waits %v, want within (0, one window]", d)
	}
	clk.advance(time.Microsecond)
	if n := fileWrites(w); n != burstSize {
		t.Errorf("%d writes before the window ended, want %d", n, burstSize)
	}
	clk.advance(refusalWindow)
	if n := fileWrites(w); n != burstSize+1 {
		t.Errorf("%d writes after the window, want %d", n, burstSize+1)
	}
}

// TestAFloodInsideOneWindowWritesAtMostBurstPlusOne: 5000 refusals while the clock stands still (the writes run
// between posts) make refusalBurst writes at once; the window's end makes one more, which lists the newest. Never one
// per refusal.
func TestAFloodInsideOneWindowWritesAtMostBurstPlusOne(t *testing.T) {
	w, dir, _ := openTestWriter(t)
	startRun(t, w, 0)
	clk := newFakeRefusalTime(w)
	const n = 5000
	for i := range n {
		if err := w.Append(refusedEvent(fmt.Sprintf("/t/%d", i))); err != nil {
			t.Fatal(err)
		}
		clk.fire() // the clock has not moved: only the writes scheduled at once run
	}
	if got := fileWrites(w); got != burstSize {
		t.Fatalf("%d writes inside one window, want %d", got, burstSize)
	}
	clk.advance(refusalWindow)
	if got := fileWrites(w); got != burstSize+1 {
		t.Fatalf("%d writes with the window ended, want %d", got, burstSize+1)
	}
	f, _ := waitReason(t, dir, func(f *reason.File) bool { return f.Refusals == n })
	if got := f.Recent[len(f.Recent)-1].Target; got != fmt.Sprintf("/t/%d", n-1) {
		t.Errorf("the file ends at %s, want the newest refusal", got)
	}
}

// TestTheBurstRefillsAfterAQuietWindowOnly: after the bucket is spent, a post one tick short of a window since the
// last write waits for the window's end; a post a whole window after it (nothing pending) finds the bucket full and
// is written at once, and so are the next burstSize-1.
func TestTheBurstRefillsAfterAQuietWindowOnly(t *testing.T) {
	w, _, _ := openTestWriter(t)
	startRun(t, w, 0)
	clk := newFakeRefusalTime(w)
	writeTimes(t, w, clk, targets("/t/a", burstSize), 0) // spends the bucket, the clock unmoved
	if n := fileWrites(w); n != burstSize {
		t.Fatalf("%d writes for the first burst, want %d", n, burstSize)
	}
	clk.advance(refusalWindow - time.Microsecond)
	if err := w.Append(refusedEvent("/t/short")); err != nil {
		t.Fatal(err)
	}
	if d := clk.delays(); len(d) != 1 || d[0] != time.Microsecond {
		t.Fatalf("a post a microsecond short of a window waits %v, want 1µs (the rest of the window)", d)
	}
	clk.advance(time.Microsecond) // the held write runs; the window counts from it
	if n := fileWrites(w); n != burstSize+1 {
		t.Fatalf("%d writes after the held one, want %d", n, burstSize+1)
	}
	clk.advance(refusalWindow) // a whole window with nothing pending
	before := fileWrites(w)
	writeTimes(t, w, clk, targets("/t/b", burstSize), 0)
	if n := fileWrites(w) - before; n != burstSize {
		t.Errorf("%d writes at once after a quiet window, want %d", n, burstSize)
	}
	if err := w.Append(refusedEvent("/t/after")); err != nil {
		t.Fatal(err)
	}
	if d := clk.delays(); len(d) != 1 || d[0] <= 0 {
		t.Errorf("the refusal after the refilled burst waits %v, want a delay", d)
	}
}

// TestNoWindowHoldsMoreThanBurstPlusOneWrites: refusals at several rhythms, in bursts and singly, with gaps from
// microseconds to several windows, on the fake clock: in every closed span of one window there are at most
// refusalBurst+1 writes. This is the flood guard's bound, stated as a count and checked over the writes' times.
func TestNoWindowHoldsMoreThanBurstPlusOneWrites(t *testing.T) {
	for _, gap := range []time.Duration{0, time.Microsecond, 500 * time.Microsecond, 2 * time.Millisecond,
		refusalWindow - time.Microsecond, refusalWindow, refusalWindow + time.Microsecond, 3 * refusalWindow} {
		t.Run(gap.String(), func(t *testing.T) {
			w, _, _ := openTestWriter(t)
			startRun(t, w, 0)
			clk := newFakeRefusalTime(w)
			at := writeTimes(t, w, clk, targets("/t/", 600), gap)
			for i := range at {
				in := 0
				for _, x := range at[i:] {
					if x-at[i] <= refusalWindow {
						in++
					}
				}
				if in > burstSize+1 {
					t.Fatalf("gap %v: %d writes within one window from %v, want at most %d", gap, in, at[i], burstSize+1)
				}
			}
			if len(at) == 0 {
				t.Fatal("no write at all")
			}
		})
	}
}

// TestTheFileListsRefusalsInThePostsOrder: the writes at once and the held one list the refusals in the order they
// were posted, the newest last, with no gap and no repeat.
func TestTheFileListsRefusalsInThePostsOrder(t *testing.T) {
	w, dir, _ := openTestWriter(t)
	startRun(t, w, 0)
	clk := newFakeRefusalTime(w)
	want := targets("/t/", burstSize+3)
	writeTimes(t, w, clk, want, time.Microsecond)
	clk.advance(refusalWindow)
	f, _ := waitReason(t, dir, func(f *reason.File) bool { return f.Refusals == uint64(len(want)) })
	if len(f.Recent) != len(want) {
		t.Fatalf("%d entries, want %d", len(f.Recent), len(want))
	}
	for i, e := range f.Recent {
		if e.Target != want[i] {
			t.Errorf("entry %d is %s, want %s", i, e.Target, want[i])
		}
	}
}
