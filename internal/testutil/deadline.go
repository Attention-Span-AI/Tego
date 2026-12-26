// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"context"
	"flag"
	"testing"
	"time"
)

// noDeadlineBudget is the budget of a test that has no deadline (go test -timeout 0): long enough that nothing ends
// before the event, short enough to fit every timer and context.
const noDeadlineBudget = 24 * time.Hour

// testDeadline is the test's own deadline, or the zero time when it has none.
func testDeadline(t testing.TB) time.Time {
	d, ok := t.(interface{ Deadline() (time.Time, bool) })
	if !ok {
		return time.Time{}
	}
	deadline, _ := d.Deadline()
	return deadline
}

// TimeLeft is how long the test may still run, less awaitMargin: the budget a test hands to code that takes a timeout
// (a client's, a hold's, a check's allowance) when the test is not checking that timeout. The work then ends at the
// event or at the test's deadline, never at a number picked for a machine. With no deadline it is a day.
func TimeLeft(t testing.TB) time.Duration {
	deadline := testDeadline(t)
	if deadline.IsZero() {
		return noDeadlineBudget
	}
	return max(time.Until(deadline)-awaitMargin, time.Millisecond)
}

// BinaryBudget is the test binary's own timeout (-test.timeout), a day when it has none: the budget of code that a
// whole test binary shares, set where there is no test to ask (a TestMain). It reads the flag as parsed: a TestMain
// calls flag.Parse first (only a test file may, tools/checkexits I6); before that it answers a day.
func BinaryBudget() time.Duration {
	f := flag.Lookup("test.timeout")
	if f == nil {
		return noDeadlineBudget
	}
	d, err := time.ParseDuration(f.Value.String())
	if err != nil || d <= 0 {
		return noDeadlineBudget
	}
	return d
}

// Context is a context that ends with the test and, when the test has a deadline, awaitMargin before it, so a call
// that waits on it returns with an error while the test can still report it. It is for code that takes a context
// and is not under test for how long it takes.
func Context(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), TimeLeft(t))
	t.Cleanup(cancel)
	return ctx
}
