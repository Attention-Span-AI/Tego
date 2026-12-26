// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"os"
	"os/signal"
	goruntime "runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/launch"
	"github.com/attention-span-ai/tego/internal/runtime/supervisor"
)

// stopPoll is the backstop of followStops: SIGCHLD is coalesced and can be taken by another subscriber, so the
// agent's state is also read on a timer (the reaper's interval).
const stopPoll = 250 * time.Millisecond

// stopSettle bounds the wait for this process's own SIGCONT after it raised its stop. A stop the kernel discards
// (an orphaned process group's SIGTSTP) is never followed by a SIGCONT; once it has passed, the agent is resumed
// as if tego had been continued. A stop that did happen freezes this timer with everything else, and a SIGCONT
// and the timer both ready on waking resume the agent the same way.
const stopSettle = time.Second

// goOnQuiet is how long goOn does not repeat its line: a person who holds Ctrl-Z down would fill the agent's screen.
const goOnQuiet = 2 * time.Second

// startStopFollower starts followStops for a run whose agent shares a terminal with tego (term non-nil), as a member
// of the run's group. A run without one (a pipe, a file, a detached service) is left as it was.
func (r *runner) startStopFollower(ctx context.Context, term *sharedTerminal) {
	if term == nil || r.child == nil {
		return
	}
	r.group.Go("jobstop", func() error { r.followStops(ctx, term); return nil })
}

// followStops is the run's job control, what sudo and script do for the command they run. An agent that
// stops itself (Claude Code's Ctrl-Z is kill(own pid, SIGTSTP)) stops alone: the shell waits for its job, which
// is tego, so without this it never gets the terminal back, and the next Ctrl-C there reaches the stopped run.
// When the agent's main process stops, answerStop stops tego the same way so the shell sees its job stopped, and
// resumes the agent once tego is continued (fg or bg).
//
// It is terminal plumbing and nothing else: it records nothing and starts no stop_grace. A launcher that ignores SIGTSTP
// never follows. Tier 2's must not stop, because its fanotify listener answers for the host (HoldJobControl, E40): it lets
// the agent go on instead (goOn). One started with SIGTSTP ignored asked not to stop, and leaves the agent as it is.
func (r *runner) followStops(ctx context.Context, term *sharedTerminal) {
	held := launch.HoldsJobControl()
	if !held && signal.Ignored(syscall.SIGTSTP) {
		return
	}
	chld := make(chan os.Signal, 1)
	signal.Notify(chld, syscall.SIGCHLD)
	defer signal.Stop(chld)
	cont := make(chan os.Signal, 1)
	signal.Notify(cont, syscall.SIGCONT)
	defer signal.Stop(cont)
	tick := time.NewTicker(stopPoll)
	defer tick.Stop()
	var told time.Time // when goOn last wrote its line
	for {
		sig, err := r.child.TakeStop()
		if err != nil {
			return // the agent has exited (or its pidfd is closed): nothing is left to follow
		}
		switch {
		case sig == 0:
		case held:
			told = r.goOn(term, sig, told)
		default:
			r.answerStop(ctx, term, sig, cont)
		}
		select {
		case <-ctx.Done():
			return
		case <-chld:
		case <-tick.C:
		}
	}
}

// answerStop follows one stop of the agent by sig. Only a run in the foreground of its terminal (tego's process
// group in front, or the agent's own) follows: a background run, and a terminal that is not tego's controlling
// one, are left as they were. It puts back the modes saved before the agent ran (the shell takes over a terminal
// in the state the stopped job leaves it), keeps the agent's for later, and stops this process with sig (SIGSTOP
// if it ignores sig). Continued, and in front again, it gives the terminal back to the agent's process group if
// that was in front at the stop, puts the agent's modes back, and continues the agent's group (resume); continued in
// the background (bg) it only continues the agent's group, without touching the terminal.
func (r *runner) answerStop(ctx context.Context, term *sharedTerminal, sig syscall.Signal, cont <-chan os.Signal) {
	hold := r.holdGroupSignals()
	defer hold.Release()
	if launch.StillStopped(r.child.PID) { // not continued while this waited for the hold
		answerJobStop(ctx, term, r.child.PID, sig, cont, func(agent int, stopped time.Time) { r.resume(agent, stopped, hold) })
	}
}

// holdGroupSignals holds the supervisor's signals to process groups (HoldGroupSignals), nil without a supervisor. It is
// taken after a stop of the agent and kept until the agent goes on: the signal that stopped it may still be on its way to
// its other processes.
func (r *runner) holdGroupSignals() *supervisor.GroupHold {
	if r.sup == nil {
		return nil
	}
	return r.sup.HoldGroupSignals()
}

// resume continues the agent's process group, which this process knew stopped at the time given. All of tego's own group
// goes on, as at fg: it is the person's job. Any other group is one the agent chose, and may be another job of the same
// shell: there only the run's processes go on.
func (r *runner) resume(agent int, stopped time.Time, hold *supervisor.GroupHold) {
	err := error(syscall.ESRCH)
	if agent == unix.Getpgrp() {
		err = unix.Kill(-agent, syscall.SIGCONT)
	} else if hold != nil {
		err = hold.Continue(agent)
	}
	if err != nil {
		_ = r.child.Signal(syscall.SIGCONT)
	}
	hold.Resumed(agent, stopped)
}

// goOn continues an agent that Ctrl-Z stopped under a launcher that cannot stop with it: the shell would not get its
// terminal back, and the person would sit in front of a screen that takes no key. Other stops stay: SIGSTOP is somebody's
// own, and an agent in the background that uses the terminal would stop again at once. told is when the person last read
// why, and it returns the new time. The line goes out before the hold: a terminal whose output is stopped (Ctrl-S) keeps the
// write waiting, and every signal to a process group would wait with it.
func (r *runner) goOn(term *sharedTerminal, sig syscall.Signal, told time.Time) time.Time {
	agent, err := unix.Getpgid(r.child.PID)
	if err != nil || sig != syscall.SIGTSTP {
		return told
	}
	if front, err := term.foreground(); err != nil || front != unix.Getpgrp() && front != agent {
		return told
	}
	if term.out != nil && time.Since(told) >= goOnQuiet {
		_, _ = term.out.WriteString("\r\ntego: Ctrl-Z cannot pause a run at this level, so the agent goes on.\r\n")
		told = time.Now()
	}
	hold := r.holdGroupSignals()
	defer hold.Release()
	r.resume(agent, time.Now(), hold)
	return told
}

// JobControl lets a waiting CLI parent follow the launcher's stops with the same terminal protocol as a run.
// The direct child must remain unreaped throughout Follow, so its pid and process group cannot be reused.
type JobControl struct {
	term *sharedTerminal
	cont chan os.Signal
}

// NewJobControl captures the terminal before starting the launcher and subscribes before any stop can happen.
// Close must be called after waiting for that child.
func NewJobControl(s Stdio) *JobControl {
	j := &JobControl{term: saveTerminal(s), cont: make(chan os.Signal, 1)}
	signal.Notify(j.cont, syscall.SIGCONT)
	return j
}

// Close releases the continuation subscription.
func (j *JobControl) Close() { signal.Stop(j.cont) }

// Follow stops this parent with its still-stopped child, then restores the foreground group and continues the
// child on fg or bg. A saved stop can arrive after fg has already continued the whole job.
func (j *JobControl) Follow(ctx context.Context, pid int, sig syscall.Signal) {
	if !launch.StillStopped(pid) {
		return
	}
	answerJobStop(ctx, j.term, pid, sig, j.cont, func(launcher int, _ time.Time) {
		if err := unix.Kill(-launcher, syscall.SIGCONT); err != nil {
			_ = unix.Kill(pid, syscall.SIGCONT)
		}
	})
}

// answerJobStop is shared by the direct agent follower and the outer scope parent. Without a terminal, an outer
// parent still follows its child's stop so a supervisor observing the parent sees that the job is stopped. resume
// continues the stopped child's process group, which it is given with the time just before this process stopped itself.
func answerJobStop(ctx context.Context, term *sharedTerminal, pid int, sig syscall.Signal, cont <-chan os.Signal, resume func(group int, stopped time.Time)) {
	own := unix.Getpgrp()
	agent, err := unix.Getpgid(pid)
	if err != nil {
		return // gone between the stop and now
	}
	front := own
	if term != nil {
		front, err = term.foreground()
	}
	if err != nil || front != own && front != agent {
		return
	}
	var modes *unix.Termios
	changed := false
	if term != nil {
		modes, err = termiosOf(term.modes)
		_ = jobTerminalChange(term.modes, func(fd int) error {
			// An outer parent must see its child's group in front before following this stop. SIGTTOU is blocked
			// on this thread for the transfer from the stopped agent's group, without changing inherited dispositions.
			if front == agent && agent != own {
				if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPGRP, own); err != nil {
					return err
				}
			}
			if err == nil && modes != nil && *modes != term.saved {
				if err := unix.IoctlSetTermios(fd, unix.TCSETS, &term.saved); err != nil {
					return err
				}
				changed = true
			}
			return nil
		})
	}
	raise := sig
	if signal.Ignored(sig) {
		raise = syscall.SIGSTOP
	}
	for len(cont) > 0 {
		<-cont
	}
	stopped := time.Now()
	_ = unix.Kill(os.Getpid(), raise) // a discarded orphan-group stop is bounded by stopSettle
	settle := time.NewTimer(stopSettle)
	select {
	case <-cont:
	case <-settle.C:
	case <-ctx.Done():
	}
	settle.Stop()
	if term != nil {
		if back, err := term.foreground(); err == nil && back == own {
			_ = jobTerminalChange(term.modes, func(fd int) error {
				// Outer followers see the cooked modes the inner follower saved. Restoring an unchanged snapshot here
				// could overwrite the inner launcher's raw-mode restore when fg continues both processes at once.
				if changed {
					if err := unix.IoctlSetTermios(fd, unix.TCSETS, modes); err != nil {
						return err
					}
				}
				if front == agent && agent != own {
					return unix.IoctlSetPointerInt(fd, unix.TIOCSPGRP, agent)
				}
				return nil
			})
		}
	}
	resume(agent, stopped)
}

// jobTerminalChange permits a foreground transfer from the stopped child's group without a background
// SIGTTOU stopping this entire job halfway through restoration. Only this locked thread blocks the signal,
// for the ioctls, and its original mask is restored before returning. No ignore disposition reaches a child.
func jobTerminalChange(f *os.File, fn func(int) error) error {
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	var block, old unix.Sigset_t
	block.Val[0] = 1 << (uint(syscall.SIGTTOU) - 1)
	if err := unix.PthreadSigmask(unix.SIG_BLOCK, &block, &old); err != nil {
		return err
	}
	defer func() { _ = unix.PthreadSigmask(unix.SIG_SETMASK, &old, nil) }()
	return sys.FileDo(f, fn)
}

// foreground is the process group in front of the terminal, an error when it is not this process's controlling
// terminal (ENOTTY), which has no foreground to follow.
func (t *sharedTerminal) foreground() (int, error) {
	var pg int
	err := sys.FileDo(t.modes, func(fd int) error {
		var err error
		pg, err = unix.IoctlGetInt(fd, unix.TIOCGPGRP)
		return err
	})
	return pg, err
}
