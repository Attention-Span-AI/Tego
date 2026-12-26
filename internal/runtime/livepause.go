// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A person's pause and resume of a running run (record.MinorLiveControl). They ride the run's live-block overlay
// (liveblock.OpPause, OpResume): `tego pause`, `tego resume` and the dashboard's Pause write it, and the launcher,
// which polls it (watchLiveBlocks), applies each change in serial order by freezing or thawing the agent's leaf of the
// run's scope (cgroup.freeze of agent/ under run-<id>.scope: never anything above it and never the open deputy's leaf)
// and writes one gap what=enforce line per change:
// run-paused or run-resumed once cgroup.events confirms it, pause-failed or resume-failed when it cannot. Every
// change the launcher applies has its line, a pause put in force from the overlay's own paused flag included (its
// change no longer listed). A failed change is tried again until the overlay asks otherwise, and its failure line is
// written once.
//
// A freeze that lands while the supervisor holds a received request wakes the thread that waits for the answer: the call
// is taken back and restarts after the thaw, and a call the supervisor had already carried out can run a second time.
// (The open deputy, which the answer of a held open waits for, is in a leaf the freeze does not reach: ADR 0161.) So a
// pause first stops the supervisor receiving and waits until every request it has received is answered (Loop.Quiesce),
// and only then freezes: a request not yet received waits in the kernel where the freezer can take its thread, and the
// call restarts after the thaw. The supervisor stays closed until the freeze is confirmed or thawed; if the thaw write itself
// fails it reopens anyway (a gate closed for ever is an agent that hangs for ever), with the freeze still written, and
// the next attempt writes the thaw before anything else (errThawUndone). Nothing is frozen
// while a request is in flight: if the drain cannot finish within drainBudget the pause fails (pause-failed) and is
// tried again with the back-off below. An agent can therefore keep a pause from taking for as long as it holds one
// call (a FIFO open with no writer, a connect to a host that drops packets, a request waiting for a person); the
// pause takes when the call ends, and `tego stop` still ends the run (ADR 0161). A request that waits for a person
// is not waited for: no pause is tried while one waits (errAskWaiting), it is recorded pause-failed, and put in force
// once the ask is answered. One that starts waiting during a drain is noticed at the drain bound (700 ms) at the
// latest, and until then the agent's other checked calls wait. The dashboard offers no Pause while a request waits.
//
// A run with no supervisor (an adopted scope) has no request to drain: its freeze is a few short attempts
// (freezeAttempt), thawed between them, as before.
//
// A freeze not confirmed is always thawed, so a pause-failed run is running, never half frozen; and a failed pause is
// tried again with a growing back-off (pauseRetryFirst to pauseRetryMax), so the agent runs nearly all the time
// rather than being frozen and thawed at the poll's pace.
//
// While a freeze is in force the budget watcher counts the run as held (limits.WithHeld), so stall_after does not end
// a paused run; wall time keeps counting. A stop thaws the run first (thawOnStop): a frozen agent cannot handle the
// SIGTERM that starts stop_grace, so it would sit out the whole grace and end killed. A run that ends while paused
// is thawed as its workers stop, so no frozen scope outlives it; the processes a kill ends die frozen or not, since a
// fatal signal ends a frozen task.

// The freezer this file drives; tests replace them, since a fake scope's cgroup.events never changes on its own.
var (
	freezeCgroup = cgroup.Freeze
	waitFrozen   = cgroup.WaitFrozenWithin
	// pauseAskWaiting is whether an ask holds a thread of the run for a person (runner.askWaiting); pauseNow the
	// clock of the retry back-off.
	pauseAskWaiting = (*runner).askWaiting
	pauseNow        = time.Now
	// pauseQuiesce drains the run's supervisor under drainBudget (supervisor.Loop.Quiesce) and returns the function
	// that lets it receive again; stop is its ask check. A run with no supervisor answers errNoSupervisor.
	pauseQuiesce = func(ctx context.Context, r *runner, stop func() error) (func(), error) {
		loop := r.pauseSup.Load()
		if loop == nil {
			if r.supComing.Load() {
				return nil, errSupervisorStarting
			}
			return nil, errNoSupervisor
		}
		ctx, cancel := context.WithTimeout(ctx, drainBudget)
		defer cancel()
		return loop.Quiesce(ctx, stop)
	}
)

// The shape of one freeze and of its retries.
const (
	// freezeAttempt is how long one attempt waits for cgroup.events to say frozen: a freeze takes milliseconds
	// (8.6 ms on a looping agent, under 100 ms on a busy one), so one that has not completed by then is
	// held by an in-flight notification, and a thaw and a fresh attempt does better than waiting.
	freezeAttempt = 100 * time.Millisecond
	// freezeGap is the thaw between two attempts: long enough for a call the freeze interrupted to restart and be received.
	freezeGap = 20 * time.Millisecond
	// freezeBudget bounds one freeze: `tego pause` waits two seconds for the line, and the poll is half a second.
	// A supervised run spends it as a drain (at most drainBudget, milliseconds as a rule) and then the wait for its
	// one freeze write to be confirmed, which takes what is left of it; one with no supervisor as attempts.
	freezeBudget = time.Second
	// drainBudget is how long a pause waits for the received requests to be answered, and freezeConfirm the least
	// it then waits for the one freeze write to be confirmed, however late the drain ended. Nothing is frozen unless
	// the drain finished.
	drainBudget   = 700 * time.Millisecond
	freezeConfirm = 300 * time.Millisecond
	// pauseRetryFirst and pauseRetryMax bound the back-off between two tries of a pause that failed.
	pauseRetryFirst = 2 * time.Second
	pauseRetryMax   = liveblock.PauseRetryMax
)

// markPauseReader tells writers that this launcher reads a pause: it makes the run directory's
// liveblock.ControlName once the live-block poll runs, and only for a run with a cgroup of its own to freeze. `tego
// pause` and the dashboard ask a pause only of a run that has the mark (liveblock.TakesControl), so none is written to
// an older launcher, which would refuse the whole overlay once it listed one and leave every later live block waiting.
// A mark that cannot be made is logged: the run then offers no Pause, and nothing else changes.
func (r *runner) markPauseReader() {
	if r.dir == "" || r.cg.Path == "" {
		return
	}
	if err := liveblock.MarkControl(r.dir); err != nil {
		r.log.Warn("live controls: the run's pause mark could not be made, so it cannot be paused", "err", err)
	}
}

// errNoCgroup is a pause asked of a run that has no cgroup of its own to freeze.
var errNoCgroup = errors.New("the run has no cgroup of its own to freeze")

// errAskWaiting is a pause asked while an ask holds one of the run's threads for a person: that thread cannot be
// frozen until the ask is answered, so no freeze is tried until then.
var errAskWaiting = errors.New("a request of the agent waits for a person's answer, and its thread cannot be frozen until it is answered")

// errThawUndone is a pause attempted while the thaw of an earlier attempt is still undone, and written again without
// taking: the run may still be frozen, so nothing else of the attempt is tried.
var errThawUndone = errors.New("the thaw an earlier attempt could not make is still undone")

// errSupervisorStarting is a pause that lands while the run's supervisor is being made, before the agent has run a line
// (startNotifyLoop makes the loop, and the child stage's first execve waits for it): it is a failed pause tried again
// by the back-off, never the freeze of a run with no supervisor.
var errSupervisorStarting = errors.New("the run is still starting")

// errNoSupervisor is the drain of a run that has no supervisor: nothing of the agent's is held by the launcher.
var errNoSupervisor = errors.New("the run has no supervisor to drain")

// pauseState is the run's pause as the launcher put it in force.
type pauseState struct {
	// held is set while the run may be frozen: from a freeze write until a thaw is written (or confirmed, for a
	// resume). The budget watcher's held hook reads it (runner.held), so no stall is counted while the agent cannot
	// run. A freeze write that fails changed nothing, so it clears it.
	held atomic.Bool

	mu sync.Mutex
	// applied is the state last put in force (true: frozen); want is the overlay's Paused as last read, and last the
	// pause or resume that asked it.
	applied, want bool
	last          liveblock.Change
	// recorded is set once the failure line of last was written, so a change tried again is recorded once.
	recorded bool
	// retryAt is when a failed pause is tried again, and backoff the wait that set it (0 before the first failure).
	retryAt time.Time
	backoff time.Duration
	// stopping is set once a stop thawed the run: no freeze is applied after it.
	stopping bool
}

// held is the budget watcher's held hook (limits.WithHeld): an ask awaiting its person, a pause, or a request of the
// agent's that Tego itself holds while it connects to the model (RequestHolder).
func (r *runner) held() bool { return r.askWaiting() || r.pause.held.Load() || r.holdingRequest() }

// holdingRequest reports that a capture source holds an agent's request inside Tego.
func (r *runner) holdingRequest() bool {
	for _, s := range r.captureSources() {
		if h, ok := s.(RequestHolder); ok && h.HoldingRequest() {
			return true
		}
	}
	return false
}

// applyControl applies one pause or resume from the overlay and records it.
func (r *runner) applyControl(ctx context.Context, c liveblock.Change) {
	p := &r.pause
	p.mu.Lock()
	defer p.mu.Unlock()
	p.setWant(c.Op == liveblock.OpPause, c)
	r.applyLocked(ctx)
}

// wantPaused puts the overlay's own Paused in force once its changes were applied. When the change that set it is no
// longer listed (lost), it is still applied, and recorded under the overlay's serial with no one named.
func (r *runner) wantPaused(ctx context.Context, paused bool, serial uint64) {
	p := &r.pause
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.want == paused {
		return // applied, or failed and tried again later (retryPause)
	}
	op := map[bool]string{true: liveblock.OpPause, false: liveblock.OpResume}[paused]
	p.setWant(paused, liveblock.Change{Serial: serial, Op: op})
	r.applyLocked(ctx)
}

// setWant records a new pause or resume to apply: its failure is recorded afresh and tried at once. Called with mu.
func (p *pauseState) setWant(on bool, c liveblock.Change) {
	p.want, p.last = on, c
	p.recorded, p.retryAt, p.backoff = false, time.Time{}, 0
}

// retryPause tries again a pause or a resume the launcher has not managed to put in force: a pause once no ask waits
// and its back-off has passed, a resume (or a thaw left undone) on every poll.
func (r *runner) retryPause(ctx context.Context) {
	p := &r.pause
	p.mu.Lock()
	defer p.mu.Unlock()
	// A thaw that failed is written again on every poll, ahead of the pause's back-off: the back-off spaces freezes, and
	// the agent must not stay frozen for it (the poll's own pace bounds the writes).
	if p.want && !p.applied && p.held.Load() {
		if err := r.thawLeftUndone(ctx); err != nil {
			r.log.Warn("live controls: the thaw left undone by an earlier attempt could not be written; tried again later", "err", err)
			return
		}
	}
	switch {
	case p.want == p.applied && (p.want || !p.held.Load()):
		return // in force, and no thaw left undone
	case p.want && (pauseAskWaiting(r) || pauseNow().Before(p.retryAt)):
		return
	}
	r.applyLocked(ctx)
}

// applyLocked brings the cgroup to p.want and writes the line of p.last. Called with p.mu held.
func (r *runner) applyLocked(ctx context.Context) {
	p := &r.pause
	on := p.want
	if on && p.stopping {
		return // the run is being stopped: it stays thawed so it can end
	}
	var err error
	if on || p.applied || p.held.Load() {
		err = r.setFrozen(ctx, on)
	} // else a resume of a run never frozen: there is nothing to thaw, and run-resumed says it was not frozen
	if err == nil {
		p.applied, p.recorded, p.retryAt, p.backoff = on, false, time.Time{}, 0
		if p.last.Serial != 0 {
			why := map[bool]string{true: record.GapRunPaused, false: record.GapRunResumed}[on]
			r.emitControlGap(why, p.last)
		}
		return
	}
	if on && !errors.Is(err, errAskWaiting) {
		p.backoff = nextPauseBackoff(p.backoff)
		p.retryAt = pauseNow().Add(p.backoff)
	}
	r.log.Warn("live controls: the run's pause could not be changed; tried again later", "pause", on, "err", err)
	if p.last.Serial != 0 && !p.recorded {
		p.recorded = true
		why := map[bool]string{true: record.GapPauseFailed, false: record.GapResumeFailed}[on]
		r.emitControlGap(why, p.last)
	}
}

// freezeTarget is the cgroup a pause freezes: the agent's leaf of a launched run, so the open deputy beside it is never
// frozen, and the scope itself where the run has no leaves (an adopted scope).
func (r *runner) freezeTarget() cgroup.Cgroup { return r.cg.AgentTree() }

// nextPauseBackoff is the wait after a failed pause that follows one of prev (0 after none): pauseRetryFirst, doubling to
// pauseRetryMax. A test that waits for the launcher's own retries sums this series, not a fixed time.
func nextPauseBackoff(prev time.Duration) time.Duration {
	return min(max(2*prev, pauseRetryFirst), pauseRetryMax)
}

// setFrozen freezes (on) or thaws the run's cgroup and waits for cgroup.events to confirm it. A freeze first drains
// the supervisor (freezeDrained); a run with no supervisor tries a few short attempts (freezeAttempts). None is tried
// while an ask waits, and a freeze not confirmed is thawed, so a failed pause leaves the run running and never half
// frozen. A thaw that fails leaves the run held.
func (r *runner) setFrozen(ctx context.Context, on bool) error {
	if r.cg.Path == "" {
		return errNoCgroup
	}
	if !on {
		err := freezeCgroup(r.freezeTarget(), false)
		if err == nil {
			err = waitFrozen(ctx, r.freezeTarget(), false, cgroup.FreezeWait)
		}
		if err == nil {
			r.pause.held.Store(false)
		}
		return err
	}
	// A thaw an earlier attempt could not write leaves cgroup.freeze=1 with the supervisor receiving again: it is
	// written again before anything else of this attempt, and held is cleared only when that write takes. (A run
	// that is paused on purpose, p.applied, is held too, and is not thawed by a second pause.)
	if r.pause.held.Load() && !r.pause.applied {
		if err := r.thawLeftUndone(ctx); err != nil {
			return err
		}
	}
	if pauseAskWaiting(r) {
		return errAskWaiting
	}
	start := pauseNow()
	resume, err := pauseQuiesce(ctx, r, func() error {
		if pauseAskWaiting(r) {
			return errAskWaiting
		}
		return nil
	})
	switch {
	case errors.Is(err, errNoSupervisor):
		return r.freezeAttempts(ctx)
	case err != nil:
		return fmt.Errorf("the pause did not freeze: %w", err)
	}
	return r.freezeDrained(ctx, resume, start)
}

// thawLeftUndone writes the thaw an earlier attempt could not write and clears held once the thaw is confirmed. Called
// with p.mu held, for a pause that is not in force.
func (r *runner) thawLeftUndone(ctx context.Context) error {
	if err := freezeCgroup(r.freezeTarget(), false); err != nil {
		return fmt.Errorf("%w: %w", errThawUndone, err)
	}
	if err := waitFrozen(ctx, r.freezeTarget(), false, cgroup.FreezeWait); err != nil {
		return fmt.Errorf("%w: %w", errThawUndone, err)
	}
	r.pause.held.Store(false)
	return nil
}

// freezeDrained writes the one freeze of a run whose supervisor has stopped receiving with nothing in flight, and
// waits for it to be confirmed until freezeBudget after the pause began (start), and never less than freezeConfirm: a
// drain takes milliseconds, so a slow freeze on a busy machine gets nearly the whole budget. The supervisor receives
// again (resume) on every path, a panic included, and only after the freeze is confirmed or thawed: a request
// received while the freeze is being written is the one that could run again after the thaw.
func (r *runner) freezeDrained(ctx context.Context, resume func(), start time.Time) error {
	defer resume()
	r.pause.held.Store(true)
	if err := freezeCgroup(r.freezeTarget(), true); err != nil {
		r.pause.held.Store(false) // the write failed, so nothing was frozen
		return err
	}
	err := waitFrozen(ctx, r.freezeTarget(), true, max(freezeConfirm, freezeBudget-pauseNow().Sub(start)))
	if err == nil {
		return nil
	}
	if terr := freezeCgroup(r.freezeTarget(), false); terr != nil {
		return fmt.Errorf("%w; the thaw after it failed too: %w", err, terr) // held stays: it may be frozen
	}
	r.pause.held.Store(false)
	return err
}

// freezeAttempts is a freeze of a run with no supervisor: a few short attempts within freezeBudget, each thawed again
// when it is not confirmed, so the freeze lands between two calls the agent's threads wait on.
func (r *runner) freezeAttempts(ctx context.Context) error {
	deadline := pauseNow().Add(freezeBudget)
	for {
		if pauseAskWaiting(r) {
			return errAskWaiting
		}
		r.pause.held.Store(true)
		if err := freezeCgroup(r.freezeTarget(), true); err != nil {
			r.pause.held.Store(false) // the write failed, so nothing was frozen
			return err
		}
		err := waitFrozen(ctx, r.freezeTarget(), true, freezeAttempt)
		if err == nil {
			return nil
		}
		if terr := freezeCgroup(r.freezeTarget(), false); terr != nil {
			return fmt.Errorf("%w; the thaw after it failed too: %w", err, terr) // held stays: it may be frozen
		}
		r.pause.held.Store(false)
		if !errors.Is(err, cgroup.ErrNotFrozen) || pauseNow().Add(freezeGap+freezeAttempt).After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(freezeGap):
		}
	}
}

// thawForStop thaws a paused run before a stop signal reaches it, and keeps it thawed from then on. It writes the
// run-resumed line of that thaw, by "tego stop": the agent runs again during stop_grace, so the record must not read
// paused until the run_end. It carries the serial of the pause it ends.
func (r *runner) thawForStop(ctx context.Context) {
	p := &r.pause
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopping = true
	if !p.held.Load() {
		return
	}
	if err := r.setFrozen(context.WithoutCancel(ctx), false); err != nil {
		r.log.Warn("live controls: thaw before the stop failed; stop_grace's kill still ends the run", "err", err)
		return
	}
	p.applied = false
	if p.last.Serial != 0 {
		r.emitControlGap(record.GapRunResumed, liveblock.Change{Op: liveblock.OpResume, By: stopResumeBy, Serial: p.last.Serial, At: pauseNow()})
	}
}

// stopResumeBy is the By of the run-resumed line a stop writes: no person asked for it.
const stopResumeBy = "tego stop"

// thawOnStop passes the run's signals on to the signal handler, thawing a paused run before each signal that starts
// stop_grace (identity.StartsStopGrace): the agent must be running to handle it. It runs in the run's group and ends
// with ctx or when in closes.
func (r *runner) thawOnStop(ctx context.Context, in <-chan os.Signal) <-chan os.Signal {
	out := make(chan os.Signal, cap(in))
	r.group.Go("pause-stop", func() error {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return nil
			case s, ok := <-in:
				if !ok {
					return nil
				}
				if sig, isSig := s.(syscall.Signal); isSig && identity.StartsStopGrace(sig) {
					r.thawForStop(ctx)
				}
				select {
				case out <- s:
				case <-ctx.Done():
					return nil
				}
			}
		}
	})
	return out
}

// emitControlGap queues one gap what=enforce line about a pause or a resume (record.MinorLiveControl).
func (r *runner) emitControlGap(why string, c liveblock.Change) {
	ev := &record.Event{Kind: record.KindGap, Source: record.SourceSupervisor}
	lc := &record.LiveControlChange{Op: c.Op, By: c.By, Serial: c.Serial, At: c.At}
	if err := ev.SetPayload(record.GapPayload{What: record.GapEnforce, Why: why, LiveControl: lc}); err != nil {
		return
	}
	if r.queue != nil {
		r.queue.Emit(ev)
	}
}
