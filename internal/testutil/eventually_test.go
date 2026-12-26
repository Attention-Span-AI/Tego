// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestEventuallyPassesWhenTheConditionTurnsTrueLate: a condition that becomes true only after the first polls (and, in
// the second case, only after a real delay on another goroutine) ends the wait with no failure.
func TestEventuallyPassesWhenTheConditionTurnsTrueLate(t *testing.T) {
	polls := 0
	Eventually(t, func() bool { polls++; return polls >= 25 }, "the 25th poll")
	if polls != 25 {
		t.Fatalf("polled %d times, want the wait to end at the first true (25)", polls)
	}

	var ready atomic.Bool
	timer := time.AfterFunc(150*time.Millisecond, func() { ready.Store(true) })
	defer timer.Stop()
	Eventually(t, ready.Load, "the flag set from another goroutine")
	EventuallyErr(t, func() error {
		if !ready.Load() {
			return errors.New("flag not set")
		}
		return nil
	}, "the flag again")
}

// TestEventuallyFailureNamesTheEventAndTheLastState: a condition that never turns true fails with what the wait was for
// and the last state the condition reported, at the deadline less awaitMargin and not before.
func TestEventuallyFailureNamesTheEventAndTheLastState(t *testing.T) {
	n := 0
	begun := time.Now()
	msg := eventually(func() error { n++; return fmt.Errorf("seen %d lines", n) }, "the run's last line is written",
		begun.Add(awaitMargin+50*time.Millisecond))
	for _, want := range []string{"the run's last line is written", "not true before the test's deadline", fmt.Sprintf("last state: seen %d lines", n)} {
		if !strings.Contains(msg, want) {
			t.Errorf("failure %q lacks %q", msg, want)
		}
	}
	if took := time.Since(begun); took < 50*time.Millisecond || took > awaitMargin/2 {
		t.Errorf("gave up after %v, want about 50ms (the deadline less the margin)", took)
	}
	if msg := eventually(func() error { return nil }, "x", time.Now()); msg != "" {
		t.Errorf("a condition that is true failed: %q", msg)
	}
}

// TestEventuallyWithNoDeadlineWaitsForTheEvent: a test with no deadline (go test -timeout 0) is never failed by a wait:
// a condition that turns true late ends it.
func TestEventuallyWithNoDeadlineWaitsForTheEvent(t *testing.T) {
	var ready atomic.Bool
	timer := time.AfterFunc(150*time.Millisecond, func() { ready.Store(true) })
	defer timer.Stop()
	msg := eventually(func() error {
		if !ready.Load() {
			return errConditionFalse
		}
		return nil
	}, "the flag", time.Time{})
	if msg != "" {
		t.Errorf("a wait with no deadline failed: %q", msg)
	}
}

// TestEventuallyErrFailureCarriesTheLastError: the error the condition returned last is the failure's last state, and
// its text is read only for the failure.
func TestEventuallyErrFailureCarriesTheLastError(t *testing.T) {
	f := &fakeT{TB: t, deadline: time.Now().Add(awaitMargin + 20*time.Millisecond)}
	eventuallyWithin(f, func() error { return errors.New("2 of 3 children exited") }, "every child exited")
	if !strings.Contains(f.msg, "every child exited") || !strings.Contains(f.msg, "last state: 2 of 3 children exited") {
		t.Errorf("failure %q", f.msg)
	}
	var read atomic.Int32
	g := &fakeT{TB: t, deadline: time.Now().Add(time.Hour)}
	polls := 0
	eventuallyWithin(g, func() error {
		polls++
		if polls == 5 {
			return nil
		}
		return lazyState{&read}
	}, "the fifth poll")
	if g.msg != "" || read.Load() != 0 {
		t.Errorf("a wait that was met failed (%q) or read its state %d times", g.msg, read.Load())
	}
}

// lazyState counts how often its text is read.
type lazyState struct{ reads *atomic.Int32 }

func (l lazyState) Error() string { l.reads.Add(1); return "state" }

// TestNeverFailsAtTheFirstSightAndPassesAQuietWindow: a condition that turns true inside the window fails with what
// happened, and one that stays false for the whole window passes after about the window (a lower bound the helper
// itself keeps: it returns only once the window has passed).
func TestNeverFailsAtTheFirstSightAndPassesAQuietWindow(t *testing.T) {
	n := 0
	msg := never(func() bool { n++; return n >= 3 }, time.Second, "a report is made")
	if !strings.Contains(msg, "a report is made") || !strings.Contains(msg, "it happened") || n != 3 {
		t.Errorf("failure %q after %d polls, want it at the third", msg, n)
	}
	begun := time.Now()
	if msg := never(func() bool { return false }, 30*time.Millisecond, "nothing"); msg != "" {
		t.Errorf("a quiet window failed: %q", msg)
	}
	if took := time.Since(begun); took < 30*time.Millisecond {
		t.Errorf("a window of 30ms returned after %v", took)
	}
	Never(t, func() bool { return false }, 5*time.Millisecond, "nothing at all")
}

// fakeT is a test that records what a wait did to it instead of failing, with the deadline it is given (none when
// zero).
type fakeT struct {
	testing.TB
	deadline time.Time
	helped   int
	msg      string
}

func (f *fakeT) Helper()                     { f.helped++ }
func (f *fakeT) Fatal(args ...any)           { f.msg = fmt.Sprint(args...) }
func (f *fakeT) Deadline() (time.Time, bool) { return f.deadline, !f.deadline.IsZero() }

// TestAFailedWaitMarksItsFramesAndFailsOnce: the function that fails the test is a helper (testing reports the line of
// the test that called the wait, not a line of this package), and a wait that is met does not fail it.
func TestAFailedWaitMarksItsFramesAndFailsOnce(t *testing.T) {
	f := &fakeT{TB: t, deadline: time.Now().Add(awaitMargin + 10*time.Millisecond)}
	eventuallyWithin(f, func() error { return errors.New("state") }, "the event")
	if f.helped == 0 || f.msg == "" {
		t.Errorf("helper calls %d, failure %q: want the frame marked and one failure", f.helped, f.msg)
	}
	g := &fakeT{TB: t, deadline: time.Now().Add(time.Hour)}
	eventuallyWithin(g, func() error { return nil }, "the event")
	if g.msg != "" {
		t.Errorf("a wait that was met failed the test: %q", g.msg)
	}
}

// TestAwaitWaitsForAnEventLateAndFailsNearTheDeadline: an event that comes late (after a delay no ceiling of the
// tree's is promised to cover) is received, and one that never comes fails with its name once the deadline is
// within awaitMargin, not before.
func TestAwaitWaitsForAnEventLateAndFailsNearTheDeadline(t *testing.T) {
	late := make(chan int, 1)
	timer := time.AfterFunc(150*time.Millisecond, func() { late <- 7 })
	defer timer.Stop()
	if got, msg := await(late, "a late value", time.Now().Add(awaitMargin+time.Minute)); got != 7 || msg != "" {
		t.Errorf("await = %d, %q: want 7 and no failure", got, msg)
	}
	ready := make(chan int, 1)
	ready <- 9
	if got := Await(t, ready, "a value already there"); got != 9 {
		t.Errorf("Await = %d, want 9", got)
	}
}

// TestAwaitFailureNamesTheEvent: with the deadline inside the margin the wait fails at once, with the event's name.
func TestAwaitFailureNamesTheEvent(t *testing.T) {
	silent := make(chan struct{})
	begun := time.Now()
	_, msg := await(silent, "the worker stops", time.Now().Add(awaitMargin+20*time.Millisecond))
	if !strings.Contains(msg, "the worker stops") || !strings.Contains(msg, "deadline") {
		t.Errorf("failure %q does not name the event and the deadline", msg)
	}
	if took := time.Since(begun); took < 20*time.Millisecond || took > awaitMargin/2 {
		t.Errorf("gave up after %v, want about 20ms (the deadline less the margin)", took)
	}
	done := make(chan string, 1)
	done <- "x"
	if got, msg := await(done, "done", time.Time{}); got != "x" || msg != "" {
		t.Errorf("a ready event with no deadline: %q, %q", got, msg)
	}
}

// TestBinaryBudgetIsTheBinarysTimeout: the budget a TestMain can take is the -test.timeout of this binary.
func TestBinaryBudgetIsTheBinarysTimeout(t *testing.T) {
	got := BinaryBudget()
	if d, ok := t.Deadline(); ok {
		if got < time.Until(d) || got > time.Until(d)+time.Hour {
			t.Errorf("BinaryBudget = %v with %v to the deadline, want the whole timeout", got, time.Until(d))
		}
		return
	}
	if got != noDeadlineBudget {
		t.Errorf("BinaryBudget with no timeout = %v, want %v", got, noDeadlineBudget)
	}
}
