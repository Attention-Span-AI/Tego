// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"errors"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/runtime/supervisor"
)

// drainFixture puts a supervised run's pause on fakes: the freezer, and the supervisor's drain, which answers drain
// and calls the ask check once as the real one does. Everything either does is appended to events, in order.
type drainFixture struct {
	f      *fakeFreezer
	events []string
	// drainErr is what the drain answers (nil: drained); askDuringDrain makes the ask check fail it with errAskWaiting.
	drainErr       error
	askDuringDrain bool
	resumes        int
	b              *liveBlocks
	// drainTook is how long the fake drain takes on the fake clock; freezeAfter, when set, is how long after the
	// freeze write the freezer confirms it (a wait shorter than that is not confirmed); waits are the waits asked.
	drainTook, freezeAfter time.Duration
	waits                  []time.Duration
}

func newDrainFixture(t *testing.T, f *fakeFreezer) *drainFixture {
	t.Helper()
	f.install(t)
	d := &drainFixture{f: f, b: &liveBlocks{}}
	oldQ, oldF, oldW := pauseQuiesce, freezeCgroup, waitFrozen
	t.Cleanup(func() { pauseQuiesce, freezeCgroup, waitFrozen = oldQ, oldF, oldW })
	pauseQuiesce = func(_ context.Context, _ *runner, stop func() error) (func(), error) {
		d.events = append(d.events, "drain")
		f.clock = f.clock.Add(d.drainTook)
		if d.askDuringDrain {
			f.asking = true
		}
		if err := stop(); err != nil {
			return nil, err
		}
		if d.drainErr != nil {
			return nil, d.drainErr
		}
		return func() { d.resumes++; d.events = append(d.events, "resume") }, nil
	}
	freezeCgroup = func(cg cgroup.Cgroup, on bool) error {
		d.events = append(d.events, map[bool]string{true: "freeze", false: "thaw"}[on])
		return oldF(cg, on)
	}
	waitFrozen = func(ctx context.Context, cg cgroup.Cgroup, on bool, wait time.Duration) error {
		d.events = append(d.events, map[bool]string{true: "wait-frozen", false: "wait-thawed"}[on])
		if on {
			d.waits = append(d.waits, wait)
		}
		if on && d.freezeAfter > 0 {
			if wait < d.freezeAfter {
				f.clock = f.clock.Add(wait)
				return cgroup.ErrNotFrozen
			}
			f.clock = f.clock.Add(d.freezeAfter)
			return nil
		}
		return oldW(ctx, cg, on, wait)
	}
	return d
}

func (d *drainFixture) pause(t *testing.T) *runner {
	t.Helper()
	r := pauseRunner(t)
	setPause(t, r.dir, string(r.id), true, "cli")
	r.pollLiveBlocks(context.Background(), d.b)
	return r
}

// TestDrainThenOneFreeze: a supervised run is drained, frozen with one write and one confirmation, and receives
// again only after the confirmation; no pause-failed line.
func TestDrainThenOneFreeze(t *testing.T) {
	d := newDrainFixture(t, &fakeFreezer{})
	r := d.pause(t)
	if want := []string{"drain", "freeze", "wait-frozen", "resume"}; !slices.Equal(d.events, want) {
		t.Fatalf("events %v, want %v", d.events, want)
	}
	if !d.f.frozen || !r.held() {
		t.Fatalf("frozen %v, held %v", d.f.frozen, r.held())
	}
	if got := controlLines(t, r); !slices.Equal(got, []string{"run-paused pause cli"}) {
		t.Fatalf("lines %q, want run-paused alone", got)
	}
}

// TestASlowFreezeGetsTheRestOfTheBudget: the one freeze write is confirmed until freezeBudget after the pause began,
// not for a fixed 300 ms. A freeze the kernel confirms 600 ms after the write, behind a 5 ms drain, is a pause that
// took; a drain that used 690 ms still leaves the freeze freezeConfirm, and one that ended later gives it no less.
func TestASlowFreezeGetsTheRestOfTheBudget(t *testing.T) {
	for _, tc := range []struct {
		name        string
		drainTook   time.Duration
		freezeAfter time.Duration
		wantWait    time.Duration
		wantFrozen  bool
	}{
		{"a 5 ms drain, confirmation after 600 ms", 5 * time.Millisecond, 600 * time.Millisecond, freezeBudget - 5*time.Millisecond, true},
		{"a 5 ms drain, confirmation after 990 ms", 5 * time.Millisecond, 990 * time.Millisecond, freezeBudget - 5*time.Millisecond, true},
		{"a 5 ms drain, confirmation after 996 ms is late", 5 * time.Millisecond, 996 * time.Millisecond, freezeBudget - 5*time.Millisecond, false},
		{"a 690 ms drain still leaves the freeze 300 ms", 690 * time.Millisecond, 300 * time.Millisecond, freezeConfirm + 10*time.Millisecond, true},
		{"a drain past the budget gives the least", 950 * time.Millisecond, 300 * time.Millisecond, freezeConfirm, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDrainFixture(t, &fakeFreezer{})
			d.drainTook, d.freezeAfter = tc.drainTook, tc.freezeAfter
			r := d.pause(t)
			if len(d.waits) != 1 || d.waits[0] != tc.wantWait {
				t.Fatalf("the freeze waited %v, want exactly one wait of %v", d.waits, tc.wantWait)
			}
			if d.f.frozen != tc.wantFrozen || r.held() != tc.wantFrozen {
				t.Fatalf("frozen %v, held %v, want %v", d.f.frozen, r.held(), tc.wantFrozen)
			}
			if n := len(d.f.writes); n < 1 || d.f.writes[0] != true || (tc.wantFrozen && n != 1) {
				t.Fatalf("freezer writes %v: want one freeze write", d.f.writes)
			}
			if !tc.wantFrozen && !slices.Equal(d.events, []string{"drain", "freeze", "wait-frozen", "thaw", "resume"}) {
				t.Fatalf("events %v, want the thaw before the resume", d.events)
			}
		})
	}
}

// TestDrainTimeoutFreezesNothing: a drain that cannot finish is a failed pause with no freeze write at all: nothing
// is frozen while a request is in flight. It is recorded once, tried again after the back-off, and takes then.
func TestDrainTimeoutFreezesNothing(t *testing.T) {
	d := newDrainFixture(t, &fakeFreezer{})
	d.drainErr = supervisor.ErrDrainTimeout
	r := d.pause(t)
	if len(d.f.writes) != 0 || d.f.frozen || r.held() {
		t.Fatalf("a drain that timed out: writes %v, frozen %v, held %v", d.f.writes, d.f.frozen, r.held())
	}
	r.pollLiveBlocks(context.Background(), d.b) // inside the back-off: nothing is tried
	if want := []string{"drain"}; !slices.Equal(d.events, want) {
		t.Fatalf("events %v, want one drain and no freeze or attempt loop", d.events)
	}
	d.drainErr = nil
	d.f.later()
	r.pollLiveBlocks(context.Background(), d.b)
	if !d.f.frozen || !r.held() {
		t.Fatalf("the retry: frozen %v, held %v", d.f.frozen, r.held())
	}
	if got := controlLines(t, r); !slices.Equal(got, []string{"pause-failed pause cli", "run-paused pause cli"}) {
		t.Fatalf("lines %q, want pause-failed once, then run-paused", got)
	}
}

// TestAskWaitingDuringTheDrainIsAskWaiting: an ask that starts waiting while the drain waits ends the drain as
// errAskWaiting: pause-failed once, no freeze, no back-off, and the pause is put in force once the ask is answered.
func TestAskWaitingDuringTheDrainIsAskWaiting(t *testing.T) {
	d := newDrainFixture(t, &fakeFreezer{})
	d.askDuringDrain = true
	r := d.pause(t)
	if len(d.f.writes) != 0 || r.held() {
		t.Fatalf("writes %v, held %v while an ask waits", d.f.writes, r.held())
	}
	if !r.pause.retryAt.IsZero() {
		t.Error("a pause deferred by an ask set a back-off")
	}
	d.askDuringDrain = false
	d.f.asking = false // the person answered
	r.retryPause(context.Background())
	if !d.f.frozen {
		t.Fatal("the pause was not put in force once the ask was answered")
	}
	if got := controlLines(t, r); !slices.Equal(got, []string{"pause-failed pause cli", "run-paused pause cli"}) {
		t.Fatalf("lines %q", got)
	}
}

// TestUnconfirmedDrainedFreezeThawsThenResumes: a freeze not confirmed after a clean drain is thawed, and only then
// does the supervisor receive again; the drain is not repeated and no attempt loop follows.
func TestUnconfirmedDrainedFreezeThawsThenResumes(t *testing.T) {
	d := newDrainFixture(t, &fakeFreezer{waitErr: map[bool]error{true: cgroup.ErrNotFrozen}})
	r := d.pause(t)
	if want := []string{"drain", "freeze", "wait-frozen", "thaw", "resume"}; !slices.Equal(d.events, want) {
		t.Fatalf("events %v, want %v", d.events, want)
	}
	if d.f.frozen || r.held() {
		t.Fatalf("frozen %v, held %v after an unconfirmed freeze", d.f.frozen, r.held())
	}
	if got := controlLines(t, r); !slices.Equal(got, []string{"pause-failed pause cli"}) {
		t.Fatalf("lines %q", got)
	}
}

// TestResumeOnEveryPath: the supervisor receives again whichever way the freeze ends, a failed write, a failed thaw
// (the run stays held: it may be frozen) and a panic in the write included.
func TestResumeOnEveryPath(t *testing.T) {
	t.Run("the freeze write fails", func(t *testing.T) {
		d := newDrainFixture(t, &fakeFreezer{failNext: map[bool]error{true: syscall.EACCES}})
		r := d.pause(t)
		if d.resumes != 1 || r.held() {
			t.Errorf("resumes %d, held %v", d.resumes, r.held())
		}
	})
	t.Run("the thaw after an unconfirmed freeze fails", func(t *testing.T) {
		d := newDrainFixture(t, &fakeFreezer{waitErr: map[bool]error{true: cgroup.ErrNotFrozen}, failNext: map[bool]error{false: syscall.EIO}})
		r := d.pause(t)
		if d.resumes != 1 {
			t.Errorf("resumes %d", d.resumes)
		}
		if !r.held() {
			t.Error("the run is not held although its thaw failed: it may be frozen")
		}
	})
	t.Run("the freeze write panics", func(t *testing.T) {
		d := newDrainFixture(t, &fakeFreezer{})
		inner := freezeCgroup
		freezeCgroup = func(cg cgroup.Cgroup, on bool) error {
			if on {
				panic("a bug in the freeze write")
			}
			return inner(cg, on)
		}
		func() {
			defer func() { _ = recover() }()
			d.pause(t)
		}()
		if d.resumes != 1 {
			t.Errorf("resumes %d after a panic in the freeze write", d.resumes)
		}
	})
}

// TestNoSupervisorKeepsTodaysAttempts: a run with no supervisor (an adopted scope) has nothing to drain, and its
// freeze is the attempt loop, whichever way it ends.
func TestNoSupervisorKeepsTodaysAttempts(t *testing.T) {
	f := &fakeFreezer{notFrozen: 1}
	f.install(t)
	r := pauseRunner(t) // sup is nil
	if _, err := pauseQuiesce(context.Background(), r, func() error { return nil }); !errors.Is(err, errNoSupervisor) {
		t.Fatalf("drain of a run with no supervisor = %v, want errNoSupervisor", err)
	}
	setPause(t, r.dir, string(r.id), true, "cli")
	r.pollLiveBlocks(context.Background(), &liveBlocks{})
	if want := []bool{true, false, true}; !slices.Equal(f.writes, want) || !f.frozen {
		t.Fatalf("writes %v, frozen %v, want one unconfirmed attempt thawed and a second that holds", f.writes, f.frozen)
	}
}

// TestAThawLeftUndoneIsWrittenFirstByTheNextAttempt: a freeze not confirmed whose thaw write failed leaves the cgroup
// frozen with the supervisor receiving again. The next pause attempt writes the thaw before its drain (which would
// otherwise time out on a held read waiting for the frozen deputy), clears held only when that write took, and goes
// on to drain and freeze as any attempt; and a thaw that fails again is the attempt's own pause failure, with nothing
// else tried.
func TestAThawLeftUndoneIsWrittenFirstByTheNextAttempt(t *testing.T) {
	f := &fakeFreezer{waitErr: map[bool]error{true: cgroup.ErrNotFrozen}, failNext: map[bool]error{false: syscall.EIO}}
	d := newDrainFixture(t, f)
	r := d.pause(t)
	if !r.held() || !f.frozen {
		t.Fatalf("setup: held %v frozen %v writes %v", r.held(), f.frozen, f.writes)
	}
	d.events = nil
	// The retry's thaw fails again: only the thaw is tried, no drain, and held stays.
	f.later()
	r.retryPause(context.Background())
	if want := []string{"thaw"}; !slices.Equal(d.events, want) || !r.held() || !f.frozen {
		t.Fatalf("a thaw that failed again: events %v (want %v), held %v, frozen %v", d.events, want, r.held(), f.frozen)
	}
	// The thaw takes now; the attempt then drains, and its drain times out: the run is running, not partly frozen.
	delete(f.failNext, false)
	d.drainErr = supervisor.ErrDrainTimeout
	d.events = nil
	f.later()
	r.retryPause(context.Background())
	if want := []string{"thaw", "wait-thawed", "drain"}; !slices.Equal(d.events, want) {
		t.Fatalf("events %v, want the thaw first: %v", d.events, want)
	}
	if f.frozen || r.held() {
		t.Fatalf("after the retry: frozen %v, held %v; the thaw written first must leave the run running", f.frozen, r.held())
	}
}

// TestAFailedThawIsRewrittenAtTheNextPollNotAfterTheBackoff: the back-off spaces freezes; a thaw that failed leaves the
// agent frozen, so the next poll writes it again while the back-off is still running, and tries no drain or freeze
// before the back-off has passed.
func TestAFailedThawIsRewrittenAtTheNextPollNotAfterTheBackoff(t *testing.T) {
	f := &fakeFreezer{waitErr: map[bool]error{true: cgroup.ErrNotFrozen}, failNext: map[bool]error{false: syscall.EIO}}
	d := newDrainFixture(t, f)
	r := d.pause(t)
	if !r.held() || !f.frozen {
		t.Fatalf("setup: held %v frozen %v writes %v", r.held(), f.frozen, f.writes)
	}
	r.pause.mu.Lock()
	inBackoff := pauseNow().Before(r.pause.retryAt)
	r.pause.mu.Unlock()
	if !inBackoff {
		t.Fatal("setup: the failed pause's back-off is not running")
	}
	delete(f.failNext, false)
	d.events = nil
	r.retryPause(context.Background())
	if want := []string{"thaw", "wait-thawed"}; !slices.Equal(d.events, want) || f.frozen || r.held() {
		t.Fatalf("events %v (want %v), frozen %v, held %v: the thaw must be written at once and nothing else tried", d.events, want, f.frozen, r.held())
	}
}

// TestAPauseBeforeTheLoopExistsIsPauseFailed: a pause the live-block goroutine reads before startNotifyLoop has stored
// the supervisor, on a run that will have one, is pause-failed ("still starting") with nothing written to the freezer,
// and is tried again once the loop is stored; it is not the freeze of a run with no supervisor. Under -race the
// store runs beside the pause's reads.
func TestAPauseBeforeTheLoopExistsIsPauseFailed(t *testing.T) {
	f := &fakeFreezer{}
	f.install(t)
	r := pauseRunner(t)
	r.supComing.Store(true) // startNotifyLoop's mark, made before the live-block goroutine begins
	b := &liveBlocks{}
	setPause(t, r.dir, string(r.id), true, "cli")
	r.pollLiveBlocks(context.Background(), b)
	if len(f.writes) != 0 || r.held() {
		t.Fatalf("a pause before the loop exists wrote %v (held %v): nothing may be frozen", f.writes, r.held())
	}
	// The loop is stored on another goroutine while the poll goes on reading it.
	stored := make(chan struct{})
	go func() {
		r.pauseSup.Store(&supervisor.Loop{}) // a loop that is not running: its drain says so, and the pause fails again
		close(stored)
	}()
	for range 3 {
		f.later()
		r.retryPause(context.Background())
	}
	<-stored
	if len(f.writes) != 0 {
		t.Fatalf("writes %v: a loop that is not running must not be frozen over", f.writes)
	}
	if got := controlLines(t, r); !slices.Equal(got, []string{"pause-failed pause cli"}) {
		t.Fatalf("lines %q, want pause-failed once", got)
	}
}

// TestPauseBackoffDoublesToItsCeiling: the wait after each failed pause starts at pauseRetryFirst and doubles to
// pauseRetryMax.
func TestPauseBackoffDoublesToItsCeiling(t *testing.T) {
	var got []time.Duration
	var backoff time.Duration
	for range 3 {
		backoff = nextPauseBackoff(backoff)
		got = append(got, backoff)
	}
	if want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}; !slices.Equal(got, want) {
		t.Errorf("the first three back-offs are %v, want %v", got, want)
	}
	if got := nextPauseBackoff(10 * pauseRetryMax); got != pauseRetryMax {
		t.Errorf("a back-off past the ceiling is %v, want %v", got, pauseRetryMax)
	}
}
