// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"testing"
	"time"
)

// deadlineT is a test with a chosen deadline (or none).
type deadlineT struct {
	testing.TB
	deadline time.Time
	has      bool
}

func (d deadlineT) Deadline() (time.Time, bool) { return d.deadline, d.has }

// TestTimeLeftEndsAMarginBeforeTheDeadline: the budget is what the test may still run less awaitMargin, a day with no
// deadline, and never zero.
func TestTimeLeftEndsAMarginBeforeTheDeadline(t *testing.T) {
	got := TimeLeft(deadlineT{TB: t, deadline: time.Now().Add(time.Hour), has: true})
	if got > time.Hour-awaitMargin || got < time.Hour-awaitMargin-time.Minute {
		t.Errorf("TimeLeft with an hour to go = %v, want an hour less %v", got, awaitMargin)
	}
	if got := TimeLeft(deadlineT{TB: t}); got != noDeadlineBudget {
		t.Errorf("TimeLeft with no deadline = %v, want %v", got, noDeadlineBudget)
	}
	if got := TimeLeft(deadlineT{TB: t, deadline: time.Now(), has: true}); got <= 0 {
		t.Errorf("TimeLeft past the deadline = %v, want a positive budget", got)
	}
}

// TestContextEndsBeforeTheTestsDeadline: a context made for a test about to hit its deadline is already ending, and
// one with time to go is live until the test ends.
func TestContextEndsBeforeTheTestsDeadline(t *testing.T) {
	soon := Context(deadlineT{TB: t, deadline: time.Now().Add(awaitMargin + 20*time.Millisecond), has: true})
	select {
	case <-soon.Done():
	case <-time.After(awaitMargin):
		t.Fatal("a context for a test within awaitMargin of its deadline did not end")
	}
	if ctx := Context(t); ctx.Err() != nil {
		t.Errorf("a context with time to go has ended: %v", ctx.Err())
	}
}
