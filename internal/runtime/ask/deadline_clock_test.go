// SPDX-License-Identifier: AGPL-3.0-only

package ask

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// deadlineClock is the clock of a broker's held-request deadlines, driven by the test: a timer fires only when advance
// moves the clock past it, so what a test says about a timeout never depends on how fast the machine runs.
type deadlineClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*deadlineTimer
}

type deadlineTimer struct {
	at   time.Time
	ch   chan time.Time
	done bool // fired or stopped
}

func newDeadlineClock() *deadlineClock {
	return &deadlineClock{now: time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)}
}

// use makes o read its deadlines on this clock.
func (c *deadlineClock) use(o *Options) { o.mono, o.after = c.read, c.start }

func (c *deadlineClock) read() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *deadlineClock) start(d time.Duration) (<-chan time.Time, func() bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &deadlineTimer{at: c.now.Add(d), ch: make(chan time.Time, 1)}
	c.timers = append(c.timers, t)
	return t.ch, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.done
		t.done = true
		return was
	}
}

// advance moves the clock by d and fires every timer it has passed.
func (c *deadlineClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, t := range c.timers {
		if !t.done && !t.at.After(c.now) {
			t.done = true
			t.ch <- c.now
		}
	}
}

// running is how many timers have started and neither fired nor been stopped: the requests held now.
func (c *deadlineClock) running() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.done {
			n++
		}
	}
	return n
}

// waitRunning returns once n requests are held with a deadline running; a deadline is started only after the request is
// published, so the test can then fire it knowing the request is there.
func (c *deadlineClock) waitRunning(t *testing.T, n int) {
	t.Helper()
	testutil.EventuallyErr(t, func() error {
		if got := c.running(); got != n {
			return fmt.Errorf("%d deadlines running, want %d", got, n)
		}
		return nil
	}, "the held requests have their deadlines")
}

// timesOut asks b, waits until the request is held, lets its deadline pass and returns the decision. It is for a broker
// with nothing else held.
func (c *deadlineClock) timesOut(t *testing.T, b *Broker, req Request) Decision {
	t.Helper()
	ch := requestAsync(b, req)
	c.waitRunning(t, 1)
	c.advance(time.Hour)
	return testutil.Await(t, ch, "the request's decision")
}

// neverFires is the deadline of a test that only needs its held requests to stay held: no wait ends it, whatever the load.
func neverFires(time.Duration) (<-chan time.Time, func() bool) {
	return nil, func() bool { return false }
}
