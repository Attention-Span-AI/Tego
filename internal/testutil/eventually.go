// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"
)

// WaitFactorEnv is the environment variable that stretches every wait ceiling of the tree's tests: a number, 1 or
// more (a smaller or unreadable value is 1), multiplied into WaitCeiling. A runner or a box that is known to be slow
// sets it once (TEGO_TEST_WAIT_FACTOR=3) and no test file changes.
const WaitFactorEnv = "TEGO_TEST_WAIT_FACTOR"

// BaseWaitCeiling is the ceiling of a wait in a plain build on an unloaded machine, and the least WaitCeiling ever is:
// a wait for an event does not have to be short, because it ends the moment the event happens. A passing run never
// pays the ceiling; only a failing one does, so a high ceiling costs nothing and a low one fails tests at random on
// a loaded runner.
const BaseWaitCeiling = 10 * time.Second

// RaceWaitFactor is how many times longer the race detector's build waits: it slows the code under test several
// times, and the goroutine that answers is slowed with it.
const RaceWaitFactor = 3

// WaitCeiling is the one ceiling for every wait for an event in the tree's tests: BaseWaitCeiling, times
// RaceWaitFactor in a race build, times the number in WaitFactorEnv. It is never under BaseWaitCeiling.
func WaitCeiling() time.Duration { return waitCeiling(raceBuild, os.Getenv(WaitFactorEnv)) }

// waitCeiling is WaitCeiling for a build (race or not) and the text of the factor variable.
func waitCeiling(race bool, factor string) time.Duration {
	d := BaseWaitCeiling
	if race {
		d *= RaceWaitFactor
	}
	if f, err := strconv.ParseFloat(factor, 64); err == nil && f > 1 && f < 1000 {
		d = time.Duration(float64(d) * f)
	}
	return d
}

// Eventually waits until cond is true, polling it from the calling goroutine, and fails the test (t.Fatalf, so call it
// from the test's own goroutine) when WaitCeiling has passed without it. what names the event in the failure message,
// as a noun phrase: "the run's last event is written", "the child has exited". A wait ends the moment cond is true, so
// a late condition costs only its own delay.
//
// The helper never judges how long a wait took, and has no option to: a test that asserts a duration is asserting a
// promise of the product (a documented deadline) and measures it itself. cond is called again after each pause, which
// starts at one millisecond and grows to a tenth of a second, and must not block for long or make changes a second
// call would repeat.
func Eventually(t testing.TB, cond func() bool, what string) {
	t.Helper()
	eventuallyWithin(t, func() (bool, string) { return cond(), "the condition was false" }, what, WaitCeiling())
}

// EventuallyErr is Eventually for a condition that can say what is missing: it is met when cond returns nil, and the
// failure message carries the last error cond returned (the last state the test saw), so a wait that ends at the
// ceiling says what it was still waiting for.
func EventuallyErr(t testing.TB, cond func() error, what string) {
	t.Helper()
	eventuallyWithin(t, func() (bool, string) {
		if err := cond(); err != nil {
			return false, err.Error()
		}
		return true, ""
	}, what, WaitCeiling())
}

// Never fails the test when cond is true at any poll during window, and returns once window has passed with it false.
// It is for the claim "this does not happen" (a report that must not be made, a line that must not be written), which
// no event can end: window is the caller's, a real wait on the wall clock, so keep it as short as the claim needs. A
// quiet window alone proves nothing about a system that is stuck: first wait for the event that proves the thing could
// have happened (the exchange's last line is written), and only then let Never watch for what must stay absent.
func Never(t testing.TB, cond func() bool, window time.Duration, what string) {
	t.Helper()
	if msg := never(cond, window, what); msg != "" {
		t.Fatal(msg)
	}
}

const (
	firstPause = time.Millisecond
	maxPause   = 100 * time.Millisecond
)

// eventuallyWithin fails t with the wait's message when cond is not true within ceiling. It is a helper of its caller's,
// which is a helper of the test's, so the failure is reported at the test's own line.
func eventuallyWithin(t testing.TB, cond func() (bool, string), what string, ceiling time.Duration) {
	t.Helper()
	if msg := eventually(cond, what, ceiling); msg != "" {
		t.Fatal(msg)
	}
}

// eventually polls cond (true, or false with the state it saw) until it is true or the ceiling has passed, and returns
// "" when it was true, else the failure's message. The public functions fail the test with it themselves, so the
// failure is reported at their caller's line.
func eventually(cond func() (bool, string), what string, ceiling time.Duration) string {
	deadline := time.Now().Add(ceiling)
	pause := firstPause
	polls := 0
	for {
		ok, state := cond()
		polls++
		if ok {
			return ""
		}
		left := time.Until(deadline)
		if left <= 0 {
			return fmt.Sprintf("%s: not true within %v (%d polls; set %s to stretch the ceiling on a slow machine); last state: %s",
				what, ceiling, polls, WaitFactorEnv, state)
		}
		pauseFor(min(pause, left))
		pause = min(pause*2, maxPause)
	}
}

// never polls cond until window has passed and returns the message of the first time it is true, else "".
func never(cond func() bool, window time.Duration, what string) string {
	deadline := time.Now().Add(window)
	pause := firstPause
	for {
		if cond() {
			return fmt.Sprintf("%s: it happened (seen within the %v window)", what, window)
		}
		left := time.Until(deadline)
		if left <= 0 {
			return ""
		}
		pauseFor(min(pause, left))
		pause = min(pause*2, maxPause)
	}
}

// pauseFor waits d on a timer. (Not time.Sleep: the tree counts the sleeps of its tests, and this one is the wait
// they are being moved onto.)
func pauseFor(d time.Duration) {
	tm := time.NewTimer(d)
	<-tm.C
}
