// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// Eventually waits until cond is true, polling it from the calling goroutine, and fails the test (t.Fatalf, so call it
// from the test's own goroutine) shortly before the test's deadline when it has not become true. what names the event
// in the failure message, as a noun phrase: "the run's last event is written", "the child has exited". A wait ends the
// moment cond is true, so a late condition costs only its own delay; with no deadline (go test -timeout 0) it waits
// for ever.
//
// The helper never judges how long a wait took, and has no option to: a test that asserts a duration is asserting a
// promise of the product (a documented deadline) and measures it itself. cond is called again after each pause, which
// starts at one millisecond and grows to a tenth of a second, and must not block for long or make changes a second
// call would repeat.
func Eventually(t testing.TB, cond func() bool, what string) {
	t.Helper()
	eventuallyWithin(t, func() error {
		if cond() {
			return nil
		}
		return errConditionFalse
	}, what)
}

// errConditionFalse is the last state of an Eventually whose condition says nothing more.
var errConditionFalse = errors.New("the condition was false")

// EventuallyErr is Eventually for a condition that can say what is missing: it is met when cond returns nil, and the
// failure message carries the last error cond returned (the last state the test saw), so a wait that ends at the
// test's deadline says what it was still waiting for. The error's text is read only when the wait fails.
func EventuallyErr(t testing.TB, cond func() error, what string) {
	t.Helper()
	eventuallyWithin(t, cond, what)
}

// Never fails the test when cond is true at any poll during window, and returns once window has passed with it false.
// It is for the claim "this does not happen" (a report that must not be made, a line that must not be written), which
// no event can end: window is the caller's, a real wait on the wall clock, never scaled, so keep it as short as the
// claim needs. A quiet window alone proves nothing about a system that is stuck: first wait for the event that proves
// the thing could have happened (the exchange's last line is written), and only then let Never watch for what must
// stay absent.
func Never(t testing.TB, cond func() bool, window time.Duration, what string) {
	t.Helper()
	if msg := never(cond, window, what); msg != "" {
		t.Fatal(msg)
	}
}

// awaitMargin is how long before the test's own deadline a wait gives up, so that the test fails with its message
// instead of being killed by the deadline's panic.
const awaitMargin = time.Second

// Await receives the next value of ch and returns it. It is for an event whose latency is not what the test checks
// (an answer, a worker's exit, a shutdown): it waits as long as the test may run, and fails the test with what the
// wait was for shortly before the test's deadline, so a real hang still ends in a message. A test of a promised
// duration measures it itself; Await has no bound of its own and no option to give it one. Without a deadline
// (go test -timeout 0) it waits for the event.
func Await[T any](t testing.TB, ch <-chan T, what string) T {
	t.Helper()
	v, msg := await(ch, what, testDeadline(t))
	if msg != "" {
		t.Fatal(msg)
	}
	return v
}

// await receives from ch until awaitMargin before deadline (a zero deadline is none) and returns the value, or the
// zero value and the failure's message.
func await[T any](ch <-chan T, what string, deadline time.Time) (v T, msg string) {
	if deadline.IsZero() {
		return <-ch, ""
	}
	tm := time.NewTimer(time.Until(deadline) - awaitMargin)
	defer tm.Stop()
	select {
	case v = <-ch:
		return v, ""
	case <-tm.C:
		return v, fmt.Sprintf("%s: did not happen before the test's deadline", what)
	}
}

const (
	firstPause = time.Millisecond
	maxPause   = 100 * time.Millisecond
)

// eventuallyWithin fails t with the wait's message when cond has not returned nil by awaitMargin before the test's
// deadline. It is a helper of its caller's, which is a helper of the test's, so the failure is reported at the test's
// own line.
func eventuallyWithin(t testing.TB, cond func() error, what string) {
	t.Helper()
	if msg := eventually(cond, what, testDeadline(t)); msg != "" {
		t.Fatal(msg)
	}
}

// eventually polls cond (nil when the event has happened, else the state it saw) until it is nil or awaitMargin
// before deadline (a zero deadline is none: it polls for ever), and returns "" when it was met, else the failure's
// message. The public functions fail the test with it themselves, so the failure is reported at their caller's line.
func eventually(cond func() error, what string, deadline time.Time) string {
	pause := firstPause
	polls := 0
	for {
		state := cond()
		polls++
		if state == nil {
			return ""
		}
		left := time.Duration(1<<63 - 1)
		if !deadline.IsZero() {
			left = time.Until(deadline) - awaitMargin
			if left <= 0 {
				return fmt.Sprintf("%s: not true before the test's deadline (%d polls); last state: %s", what, polls, state)
			}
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
