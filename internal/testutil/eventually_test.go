// SPDX-License-Identifier: Apache-2.0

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

// TestEventuallyFailureNamesTheEventTheLastStateAndTheCeiling: a condition that never turns true fails with what the
// wait was for, the last state the condition reported, and the ceiling it waited for.
func TestEventuallyFailureNamesTheEventTheLastStateAndTheCeiling(t *testing.T) {
	n := 0
	msg := eventually(func() (bool, string) { n++; return false, fmt.Sprintf("seen %d lines", n) }, "the run's last line is written", 50*time.Millisecond)
	for _, want := range []string{"the run's last line is written", "not true within 50ms", "last state: seen ", WaitFactorEnv} {
		if !strings.Contains(msg, want) {
			t.Errorf("failure %q lacks %q", msg, want)
		}
	}
	if !strings.Contains(msg, fmt.Sprintf("last state: seen %d lines", n)) {
		t.Errorf("failure %q does not carry the last state (%d polls)", msg, n)
	}
	if msg := eventually(func() (bool, string) { return true, "" }, "x", time.Millisecond); msg != "" {
		t.Errorf("a condition that is true failed: %q", msg)
	}
}

// TestEventuallyErrFailureCarriesTheLastError: the error the condition returned last is the failure's last state.
func TestEventuallyErrFailureCarriesTheLastError(t *testing.T) {
	f := &fakeT{TB: t}
	eventuallyWithin(f, func() (bool, string) { return false, errors.New("2 of 3 children exited").Error() }, "every child exited", 20*time.Millisecond)
	if !strings.Contains(f.msg, "every child exited") || !strings.Contains(f.msg, "last state: 2 of 3 children exited") {
		t.Errorf("failure %q", f.msg)
	}
}

// TestWaitCeilingHonoursTheFactors: 10 s in a plain build, three times that in a race build, both multiplied by the
// environment's factor, and never less than 10 s whatever the variable holds.
func TestWaitCeilingHonoursTheFactors(t *testing.T) {
	for _, c := range []struct {
		race   bool
		factor string
		want   time.Duration
	}{
		{false, "", 10 * time.Second},
		{true, "", 30 * time.Second},
		{false, "2", 20 * time.Second},
		{true, "2", 60 * time.Second},
		{false, "1.5", 15 * time.Second},
		{false, "0.1", 10 * time.Second},
		{false, "-4", 10 * time.Second},
		{false, "0", 10 * time.Second},
		{true, "soon", 30 * time.Second},
		{false, "1e9", 10 * time.Second}, // out of range: ignored, not a wait of years
	} {
		if got := waitCeiling(c.race, c.factor); got != c.want {
			t.Errorf("waitCeiling(race=%v, %q) = %v, want %v", c.race, c.factor, got, c.want)
		}
	}
	t.Setenv(WaitFactorEnv, "4")
	want := 40 * time.Second
	if raceBuild {
		want = 120 * time.Second
	}
	if got := WaitCeiling(); got != want {
		t.Errorf("WaitCeiling with %s=4 = %v, want %v", WaitFactorEnv, got, want)
	}
	t.Setenv(WaitFactorEnv, "")
	if got := WaitCeiling(); got < BaseWaitCeiling {
		t.Errorf("WaitCeiling = %v, under the %v floor", got, BaseWaitCeiling)
	}
}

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

// fakeT is a test that records what a wait did to it instead of failing.
type fakeT struct {
	testing.TB
	helped int
	msg    string
}

func (f *fakeT) Helper()           { f.helped++ }
func (f *fakeT) Fatal(args ...any) { f.msg = fmt.Sprint(args...) }

// TestAFailedWaitMarksItsFramesAndFailsOnce: the function that fails the test is a helper (testing reports the line of
// the test that called the wait, not a line of this package), and a wait that is met does not fail it.
func TestAFailedWaitMarksItsFramesAndFailsOnce(t *testing.T) {
	f := &fakeT{TB: t}
	eventuallyWithin(f, func() (bool, string) { return false, "state" }, "the event", 10*time.Millisecond)
	if f.helped == 0 || f.msg == "" {
		t.Errorf("helper calls %d, failure %q: want the frame marked and one failure", f.helped, f.msg)
	}
	g := &fakeT{TB: t}
	eventuallyWithin(g, func() (bool, string) { return true, "" }, "the event", 10*time.Millisecond)
	if g.msg != "" {
		t.Errorf("a wait that was met failed the test: %q", g.msg)
	}
}
