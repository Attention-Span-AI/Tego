// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// A person's pause freezes the agent's cgroup, and a freeze that lands while the loop holds a received notification
// wakes the thread that waits for its answer: the call is taken back and restarts after the thaw, and a call already
// carried out can run again. Quiesce is the loop's part of the pause: it stops receiving and waits until every
// notification already received is answered. A notification not yet received waits in the kernel interruptibly, so the
// freezer takes its task and the call restarts after the thaw (ADR 0161; the open deputy is in a leaf the freeze does
// not reach).
var (
	// ErrNotRunning is a Quiesce of a loop that is not running, or whose run is ending.
	ErrNotRunning = errors.New("supervisor: the loop is not running")
	// ErrQuiesced is a second Quiesce before the first one's resume.
	ErrQuiesced = errors.New("supervisor: receiving is already stopped")
	// ErrDrainTimeout is a Quiesce whose context ended with notifications still unanswered.
	ErrDrainTimeout = errors.New("supervisor: received notifications are still unanswered")
)

// Quiesce stops the loop receiving and waits until every notification it has received is answered, then returns
// the function that starts receiving again. From the moment Quiesce takes the gate until resume runs, no RECV is
// made (receive takes the gate and RECV as one step), so the answers it waits for are the last ones.
//
// stop, when not nil, is asked each time the wait wakes and when ctx ends: a non-nil result reopens the gate and is
// returned. The runtime passes its ask check: a pause waits at most the drain bound (its ctx), an ask that starts waiting during
// the drain is noticed at that bound, and the pause then fails rather than wait for a person.
//
// An error reopens the gate and returns a nil resume. resume may be called more than once; only the first call
// counts. The caller keeps the gate closed until its freeze is confirmed or thawed.
func (l *Loop) Quiesce(ctx context.Context, stop func() error) (resume func(), err error) {
	l.gateMu.Lock()
	runDone := l.runDone
	if runDone == nil || isClosed(runDone) {
		l.gateMu.Unlock()
		return nil, ErrNotRunning
	}
	if l.reopen != nil {
		l.gateMu.Unlock()
		return nil, ErrQuiesced
	}
	reopen := make(chan struct{})
	l.reopen = reopen
	l.draining.Store(true)
	l.gateMu.Unlock()

	var resumed atomic.Bool
	resume = func() {
		if !resumed.CompareAndSwap(false, true) {
			return
		}
		l.gateMu.Lock()
		l.reopen = nil
		l.draining.Store(false)
		l.gateMu.Unlock()
		close(reopen)
	}
	for {
		// The run's end first: a notification a detached relay settles as the workers stop leaves the count at 0 while
		// its task is still trapped, and a drain that looks clean for that reason is not a success.
		if isClosed(runDone) {
			resume()
			return nil, ErrNotRunning
		}
		if l.inflight.Load() == 0 {
			return resume, nil
		}
		if stop != nil {
			if err := stop(); err != nil {
				resume()
				return nil, err
			}
		}
		select {
		case <-l.drainEv:
		case <-ctx.Done():
			if isClosed(runDone) {
				resume()
				return nil, ErrNotRunning
			}
			if l.inflight.Load() == 0 {
				return resume, nil
			}
			if stop != nil {
				if err := stop(); err != nil {
					resume()
					return nil, err
				}
			}
			resume()
			return nil, fmt.Errorf("%w: %d in flight%s", ErrDrainTimeout, l.inflight.Load(), l.oldestInFlight())
		case <-runDone:
			resume()
			return nil, ErrNotRunning
		}
	}
}

// isClosed reports whether ch is closed, without blocking.
func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// parkWhileGated waits for the gate to reopen or ctx to end, and reports whether it did wait. A worker calls it
// before it polls, so a closed gate costs no poll and no RECV.
func (l *Loop) parkWhileGated(ctx context.Context) bool {
	l.gateMu.Lock()
	reopen := l.reopen
	l.gateMu.Unlock()
	if reopen == nil {
		return false
	}
	select {
	case <-reopen:
	case <-ctx.Done():
	}
	return true
}

// recvCounted is the one RECV of the loop, made under the gate: a closed gate means no RECV (ok false). A received
// notification is counted in flight before the gate is released, so Quiesce never sees a notification it did not
// wait for.
func (l *Loop) recvCounted(raw *sysNotif) (ok bool, err error) {
	l.gateMu.Lock()
	defer l.gateMu.Unlock()
	if l.reopen != nil {
		return false, nil
	}
	if err := l.k.Recv(raw); err != nil {
		return false, err
	}
	l.inflight.Add(1)
	return true, nil
}

// settle lowers the in-flight count once for n, at the point its task is released (the answering ioctl returned) or
// the notification is marked gone or detached. It is idempotent, and finish calls it last of all, so a path that
// missed it still counts down. A notification that was never received through receive is not counted.
func (l *Loop) settle(n *notif) {
	if !atomic.CompareAndSwapUint32(&n.counted, 1, 0) {
		return
	}
	l.flightDel(n)
	l.inflight.Add(-1)
	if l.draining.Load() {
		select {
		case l.drainEv <- struct{}{}:
		default:
		}
	}
}

// The stages of a received notification's handler that can wait for something outside this loop's own CPU, as a drain
// that timed out names them: stageDeciding is everything else (reading the task, deciding).
const (
	stageDeciding uint32 = iota
	stageDeputy          // the open deputy's reply
	stageOrder           // the thread's previous notification's lines
	stageSend            // the answering ioctl
	stageLookup          // a lookup of the names allowed on the refused port (lookAgain)
)

var stageWords = [...]string{stageDeciding: "deciding", stageDeputy: "waiting for the deputy's reply", stageOrder: "waiting for the thread's previous line", stageSend: "answering", stageLookup: "waiting for a name lookup"}

// at records that n's handler is at stage s now. It costs two atomic stores and a clock read, on the stages that wait
// and nowhere else.
func (l *Loop) at(n *notif, s uint32) {
	atomic.StoreInt64(&n.stageAt, int64(time.Since(n.recvAt)))
	atomic.StoreUint32(&n.stage, s)
}

// flightAdd and flightDel keep the set of received, unanswered notifications for the one thing it is read for: the
// words of a drain that timed out. The set is small (at most the workers and the relays parked on a syscall).
func (l *Loop) flightAdd(n *notif) {
	l.flightMu.Lock()
	if l.flight == nil {
		l.flight = make(map[*notif]struct{})
	}
	l.flight[n] = struct{}{}
	l.flightMu.Unlock()
}

func (l *Loop) flightDel(n *notif) {
	l.flightMu.Lock()
	delete(l.flight, n)
	l.flightMu.Unlock()
}

// oldestInFlight says which unanswered notification has waited longest ("; oldest: openat of thread 123 for 1.2s"),
// or "" when none is left. It reads only what newNotif set.
func (l *Loop) oldestInFlight() string {
	l.flightMu.Lock()
	defer l.flightMu.Unlock()
	var oldest *notif
	for n := range l.flight {
		if oldest == nil || n.recvAt.Before(oldest.recvAt) {
			oldest = n
		}
	}
	if oldest == nil {
		return ""
	}
	name := fmt.Sprintf("syscall %d", oldest.nr)
	if e, ok := l.dispatch[dispatchKey{arch: oldest.arch, nr: oldest.nr}]; ok {
		name = e.name
	}
	age := time.Since(oldest.recvAt)
	stage := atomic.LoadUint32(&oldest.stage)
	if int(stage) >= len(stageWords) {
		stage = stageDeciding
	}
	since := age - time.Duration(atomic.LoadInt64(&oldest.stageAt))
	return fmt.Sprintf("; oldest: %s of thread %d for %s, %s for %s", name, oldest.pid, age.Round(time.Millisecond), stageWords[stage], since.Round(time.Millisecond))
}
