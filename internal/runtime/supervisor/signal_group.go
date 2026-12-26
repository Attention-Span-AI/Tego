// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
)

const (
	maxSignal = 64 // _NSIG on both architectures
	// maxGroupReads bounds eachMember's reads of a run whose processes go on starting others.
	maxGroupReads = 8
	// holdLook and holdMax bound awaitHold: for a caller its own signal has not woken, and for one that is awake and waits
	// for a CPU.
	holdLook = 10 * time.Millisecond
	holdMax  = time.Second
)

var (
	errNoRunCgroup = errors.New("the run's cgroup is unknown")
	// errNotMember is a process that has ended or left the group since the list was read, errOutside one of the group that is
	// not in the run.
	errNotMember = errors.New("supervisor: the process is no longer in the group")
	errOutside   = errors.New("supervisor: the process is outside the run")
)

// groupKill is one kill of a process group below Landlock ABI 6. This loop sends the signal to the members in the run and to
// no other, which is what the kernel's scope does from ABI 6: it refuses each of the others, and the call succeeds when one
// member takes the signal. An agent shares its group with its launcher, so without this Codex and vim could not suspend
// themselves (kill(0, SIGTSTP)) nor a script end its children with kill 0. The call is never continued, so the group is read
// once. A group with no member in the run is refused like any other target; no other line is written, as for every signal
// that stays in the run.
//
// The caller's own process comes last, and its signal is pending when kill returns, as the kernel has it:
// WAIT_KILLABLE_RECV holds the signal back until the answer (awaitHold). Below 5.19 a signal takes the call's notification
// back and the kernel makes the call again, so there the answer goes before the first signal, and the caller's own process
// is first. The answer goes first too when the caller is no member: the signal its children's end sends it comes at a
// moment nobody knows, and could cross the answer.
type groupKill struct {
	l      *Loop
	n      *notif
	target sigTarget // its group, never the caller's -1
	sig    unix.Signal
	from   sender
	// answerFirst says that the answer goes out before the first signal, or that there is none to send (signal 0).
	answerFirst bool
	seen        map[int]bool // the members met, and the caller's own process: a signal reaches each once
	// took says that a member takes the signal, so the call succeeds; denied that the caller may not signal one.
	took, denied bool
}

// signalGroup answers a kill of a process group (groupKill).
func (l *Loop) signalGroup(n *notif, t sigTarget) {
	sig := unix.Signal(int32(n.args[1]))
	if sig < 0 || sig > maxSignal {
		l.respond(n, respContinue()) // nobody can get it, and which error that is, the kernel knows
		return
	}
	if sig != 0 { // a question reaches nobody
		l.backfill(n) // another signal may be on its way, and a large group takes a while
		l.groupSend.Lock()
		defer l.groupSend.Unlock()
	}
	if !l.valid(n) {
		return
	}
	k := &groupKill{l: l, n: n, target: t, sig: sig}
	err := k.readSender()
	own := -1
	if err == nil && k.from.group == k.target.group {
		if own, err = l.k.OpenPidFDProcess(k.from.process); err == nil {
			defer l.closeDup(own)
		}
	}
	if !l.valid(n) { // R2, for the pidfd too: a call that still waits says that the numbers were its caller's all along
		return
	}
	k.answerFirst = sig == 0 || own < 0 || !l.k.WaitKillable()
	if err != nil {
		l.log.Warn("supervisor: signal target unreadable, refused", "op", "kill", "err", err)
		l.refuseSignal(n, "kill", k.target)
		return
	}
	if stops(sig) && k.target.group == l.resumed.group && n.recvAt.Before(l.resumed.stopped) {
		l.respond(n, respResult(0, nil)) // it waited for the hold, and a SIGCONT takes the stops before it back
		return
	}
	k.run(own)
}

// stops reports whether sig stops a process.
func stops(sig unix.Signal) bool {
	return sig == unix.SIGSTOP || sig == unix.SIGTSTP || sig == unix.SIGTTIN || sig == unix.SIGTTOU
}

// readSender reads who sends the signal and, for kill(0), to which group. The caller brackets it with ID_VALID (R2).
func (k *groupKill) readSender() error {
	if k.l.table.Load().pol.Cgroup == "" {
		return errNoRunCgroup
	}
	st, err := k.l.k.Stat(k.n.pid)
	if err != nil {
		return err
	}
	if k.target.group == -1 {
		k.target.group = st.Pgrp
	}
	k.from = sender{process: k.l.tgidOf(k.n.pid), group: st.Pgrp, session: st.Session}
	k.seen = map[int]bool{k.from.process: true} // run signals it itself
	k.from.creds, err = k.l.k.Creds(k.n.pid)
	return err
}

// run sends the signal and answers the call. own is a pidfd of the caller's own process when that is a member, else -1.
func (k *groupKill) run(own int) {
	if own >= 0 && k.answerFirst {
		if !k.take() {
			return
		}
		k.l.sendSignal(own, k.from.process, k.sig)
	}
	err := k.l.eachMember(k.target.group, k.seen, k.member)
	if err != nil {
		k.l.log.Warn("supervisor: the run's processes could not be read for a signal", "group", k.target.group, "err", err)
	}
	others := false
	if err != nil || own < 0 && !k.took && !k.denied {
		others = k.rest()
	}
	if own >= 0 && !k.answerFirst {
		k.take()
		k.l.sendSignal(own, k.from.process, k.sig)
		k.l.awaitHold(k.n)
	}
	switch {
	case k.n.answered || k.n.gone:
	case k.took:
		k.l.respond(k.n, respResult(0, nil))
	case k.denied:
		k.l.respond(k.n, respErrno(unix.EPERM))
	case others:
		k.l.refuseSignal(k.n, "kill", k.target)
	default:
		k.l.respond(k.n, respErrno(unix.ESRCH))
	}
}

// take makes the call succeed and reports whether signals are sent.
func (k *groupKill) take() bool {
	if k.answerFirst && !k.took {
		k.l.respond(k.n, respResult(0, nil))
	}
	k.took = true
	return k.sig != 0 && !k.n.gone
}

// member signals process pid through fd if the caller may, and reports whether to go on with the next.
func (k *groupKill) member(pid, fd int) bool {
	may, err := k.maySignal(pid)
	switch {
	case errors.Is(err, unix.ESRCH):
		return true
	case err != nil:
		k.l.log.Warn("supervisor: a process did not get a signal to its group", "pid", pid, "err", err)
	}
	if !may {
		k.denied = true
		return true
	}
	if !k.take() {
		return false
	}
	k.l.sendSignal(fd, pid, k.sig)
	return true
}

// rest reads the group from the whole machine's processes when the run's own list names no member or cannot be read: the
// run's dead whom nobody has waited for are members to the kernel and take any signal. It reports whether the group has
// processes outside the run.
func (k *groupKill) rest() (others bool) {
	members, err := k.l.groupMembers(k.target.group)
	if err != nil {
		k.l.log.Warn("supervisor: signal target unreadable, refused", "op", "kill", "err", err)
		return true
	}
	for _, pid := range members {
		if k.seen[pid] {
			continue
		}
		fd, err := k.l.openMember(pid, k.target.group)
		if err != nil {
			others = others || !errors.Is(err, errNotMember) // the scan may be older than the member's end
			continue
		}
		on := k.member(pid, fd)
		k.l.closeDup(fd)
		if !on {
			break
		}
	}
	return others
}

// sender is what the kernel judges a signal's sender by, and the group kill(0) means.
type sender struct {
	process, group, session int
	creds                   sys.TaskCreds
}

// maySignal is the kernel's question whether the caller may send the signal to process pid (kill(2)). It is asked here
// because this loop's own right to send is another one: at the root tiers it may signal everybody.
func (k *groupKill) maySignal(pid int) (bool, error) {
	to, err := k.l.k.Creds(pid)
	if err != nil || k.from.creds.MaySignal(to) {
		return err == nil, err
	}
	if k.sig != unix.SIGCONT {
		return false, nil
	}
	st, err := k.l.k.Stat(pid)
	return err == nil && st.Session == k.from.session, err
}

// eachMember calls do with every process of group that is in the run and not in seen, and a pidfd of it, until do answers
// false. A member may start another process meanwhile, so the run is read again until two reads in a row find no new member:
// a process that is just being made is in the group a moment before it is in the cgroup's list. The run's cgroup holds the
// open deputy's too, which openMember leaves out.
func (l *Loop) eachMember(group int, seen map[int]bool, do func(pid, fd int) bool) error {
	run := l.table.Load().pol.Cgroup
	if run == "" {
		return errNoRunCgroup
	}
	quiet := 0
	for range maxGroupReads {
		pids, err := l.k.CgroupProcs(run)
		if err != nil {
			return err
		}
		found := false
		for _, pid := range pids {
			if seen[pid] {
				continue
			}
			if g, err := l.k.ProcPgrp(pid); err == nil && g != group {
				continue // most of a run; it may join the group before the next read
			}
			fd, err := l.openMember(pid, group)
			if err != nil {
				if !errors.Is(err, errNotMember) && !errors.Is(err, errOutside) {
					l.log.Warn("supervisor: a process did not get a signal to its group", "pid", pid, "err", err)
				}
				continue
			}
			seen[pid], found = true, true
			on := do(pid, fd)
			l.closeDup(fd)
			if !on {
				return nil
			}
		}
		if found {
			quiet = 0
		} else if quiet++; quiet == 2 {
			return nil
		}
	}
	l.log.Warn("supervisor: a process group started processes faster than a signal to it went out", "group", group)
	return nil
}

// openMember is a pidfd of process pid while it is in the run and in group. It is opened before either is read, so when
// another process has the pid by then, the pidfd names the one that is gone, which no signal reaches.
func (l *Loop) openMember(pid, group int) (int, error) {
	in, g := false, 0
	fd, err := l.k.OpenPidFDProcess(pid)
	if err == nil {
		if in, err = l.inRun(pid); err == nil {
			g, err = l.k.ProcPgrp(pid)
		}
		if err == nil && in && g == group {
			return fd, nil
		}
		l.closeDup(fd)
	}
	switch {
	case errors.Is(err, unix.ESRCH), err == nil && g != group:
		return -1, errNotMember
	case err == nil:
		return -1, errOutside
	}
	return -1, err
}

// sendSignal sends sig through a pidfd of process pid. One that has ended meanwhile was there when the call was made.
func (l *Loop) sendSignal(fd, pid int, sig unix.Signal) {
	if err := l.k.SignalPidFD(fd, sig); err != nil && !errors.Is(err, unix.ESRCH) {
		l.log.Warn("supervisor: a process did not get a signal to its group", "pid", pid, "signal", int(sig), "err", err)
	}
}

// awaitHold returns when the signal the caller sent itself can no longer end its wait for the answer. The kernel lets a
// signal end that wait first; the caller then waits again, this time for the answer or a fatal signal alone (state D).
// Kernels without cce436aa lose an answer that arrives in between and make the call again: the agent would stop a second
// time after fg. D is wanted twice in a row, since the caller may wait for the listener's lock on its way. A caller that
// sleeps on for holdLook is answered: another of its threads took the signal, or the process ignores it.
func (l *Loop) awaitHold(n *notif) {
	held := 0
	for start := time.Now(); held < 2; time.Sleep(50 * time.Microsecond) {
		st, err := l.k.Stat(n.pid)
		waited := time.Since(start)
		if err != nil || waited > holdMax || st.State == 'S' && waited >= holdLook {
			return
		}
		held++
		if st.State == 'S' || st.State == 'R' {
			held = 0
		}
	}
}

// GroupHold keeps the kills of process groups waiting (HoldGroupSignals).
type GroupHold struct{ l *Loop }

// HoldGroupSignals waits for a kill of a process group that is on its way (signalGroup) and lets no other begin before
// Release. A launcher that stops with its agent holds them until it has continued the agent: it is this loop's own process,
// so a kill it interrupted would stop part of the agent after the rest went on.
func (l *Loop) HoldGroupSignals() *GroupHold {
	l.groupSend.Lock()
	return &GroupHold{l}
}

// Resumed says that the launcher has continued group, the agent's, which it knew stopped at the time given. A stop of that
// group that this loop received earlier and that waits for the hold is over: a SIGCONT takes back the stops that were sent
// before it, and one delivered after fg would stop the agent a second time. A later one is sent. fg continues the agent and
// the launcher at once, so the agent may ask for its next stop before the launcher gets here.
func (h *GroupHold) Resumed(group int, stopped time.Time) {
	if h != nil {
		h.l.resumed.group, h.l.resumed.stopped = group, stopped
	}
}

// Release lets the kills of process groups go on. A run without a supervisor has no hold (nil) to release.
func (h *GroupHold) Release() {
	if h != nil {
		h.l.groupSend.Unlock()
	}
}

// Continue sends SIGCONT to the processes of group that are in the run. ESRCH says there is none.
func (h *GroupHold) Continue(group int) error {
	reached := false
	err := h.l.eachMember(group, map[int]bool{}, func(pid, fd int) bool {
		h.l.sendSignal(fd, pid, unix.SIGCONT)
		reached = true
		return true
	})
	if err == nil && !reached {
		err = fmt.Errorf("process group %d: %w", group, unix.ESRCH)
	}
	return err
}
