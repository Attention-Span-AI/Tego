// SPDX-License-Identifier: AGPL-3.0-only

package supervisor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The processes of the group tests: an agent in its launcher's process group, as below Landlock ABI 6.
const (
	gkAgent, gkChild, gkMoved, gkLate = 100, 101, 102, 104 // in the run; the moved one is in a group of its own
	gkLauncher, gkPipe                = 50, 51             // outside the run, in the same group
	gkGroup                           = 50
	gkRun                             = "/run-1.scope"
)

// groupKillFake is a run whose child starts another process of the group (gkLate) while its own signal is on the way.
func groupKillFake() *fakeKernel {
	f := newFake()
	f.cgroups = map[int]string{gkAgent: gkRun, gkChild: gkRun + "/sub", gkMoved: gkRun, gkLate: gkRun, gkLauncher: "/tego.scope", gkPipe: "/session.scope"}
	f.pgrps = map[int]int{gkAgent: gkGroup, gkChild: gkGroup, gkMoved: gkMoved, gkLauncher: gkGroup, gkPipe: gkGroup}
	f.taskCreds = sys.TaskCreds{RUID: 1000, SUID: 1000, EUID: 1000}
	f.onSignal = func(pid int) {
		if pid == gkChild {
			f.mu.Lock()
			f.pgrps[gkLate] = gkGroup
			f.mu.Unlock()
		}
	}
	return f
}

// groupKillLoop answers for that run; the notifications it makes are the agent's kill(target, sig).
func groupKillLoop(t *testing.T, f *fakeKernel) (*Loop, *testSink, func(target, sig int) *notif) {
	pol := testPolicy(nil, nil, nil)
	pol.Cgroup = gkRun
	l, sink := newTestLoop(t, f, pol)
	kill := int32(nrX86Kill)
	if nativeAuditArch() == auditArchARM {
		kill = nrARMKill
	}
	return l, sink, func(target, sig int) *notif {
		return notifFor(kill, gkAgent, uint64(int64(target)), uint64(int64(sig)))
	}
}

// signalledPids is who got a signal, in order, and how many of them before the answer.
func (f *fakeKernel) signalledPids() (pids []int, before int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.signalled {
		pids = append(pids, f.pidfdPid[s.pidfd])
		if s.afterResponses == 0 {
			before++
		}
	}
	return pids, before
}

// TestASignalToAGroupStaysInTheRun: the agent is in its launcher's process group, and a program that suspends itself signals
// that whole group (Codex and vim on Ctrl-Z: kill(0, SIGTSTP)), as a script's `kill 0` does. The run's members of the group
// get the signal, its launcher and the shell's other jobs do not, and the call succeeds, as with the scope of ABI 6. The
// loop refused the call, so Ctrl-Z did nothing in such an agent.
func TestASignalToAGroupStaysInTheRun(t *testing.T) {
	const continued = unix.Errno(1 << 20)
	other := func(pids ...int) func(*fakeKernel) { // processes of another user
		return func(f *fakeKernel) {
			f.creds = map[int]sys.TaskCreds{}
			for _, pid := range pids {
				f.creds[pid] = sys.TaskCreds{RUID: 2000, SUID: 2000, EUID: 2000}
			}
		}
	}
	left := func(f *fakeKernel) { f.pgrps[gkAgent] = gkAgent }
	all := []int{gkChild, gkLate, gkAgent}
	for _, tc := range []struct {
		name   string
		target int
		sig    int
		set    []func(*fakeKernel)
		want   []int // who gets the signal, in order
		before int   // how many of them before the answer
		answer unix.Errno
	}{
		{"it suspends itself", 0, 20, nil, all, 3, 0},
		{"it names the group", -gkGroup, 15, nil, all, 3, 0},
		{"it asks whether anybody is there", 0, 0, nil, nil, 0, 0},
		{"it has left the group", -gkGroup, 15, []func(*fakeKernel){left}, []int{gkChild, gkLate}, 0, 0},
		{"it has left the group and asks", -gkGroup, 0, []func(*fakeKernel){left}, nil, 0, 0},
		{"a signal ends the wait", 0, 20, []func(*fakeKernel){func(f *fakeKernel) { f.interruptible = true }},
			[]int{gkAgent, gkChild, gkLate}, 0, 0},
		{"a signal ends the wait and it has left", -gkGroup, 20, []func(*fakeKernel){left, func(f *fakeKernel) { f.interruptible = true }},
			[]int{gkChild, gkLate}, 0, 0},
		{"it may not signal the others", 0, 15, []func(*fakeKernel){other(gkChild, gkLate)}, []int{gkAgent}, 1, 0},
		{"it may signal nobody", -gkGroup, 15, []func(*fakeKernel){left, other(gkChild)}, nil, 0, unix.EPERM},
		{"it may continue its session", -gkGroup, 18, []func(*fakeKernel){left, other(gkChild)}, []int{gkChild, gkLate}, 0, 0},
		{"another session stays", -gkGroup, 18, []func(*fakeKernel){left, other(gkChild), func(f *fakeKernel) { f.sessions = map[int]int{gkChild: 7} }},
			nil, 0, unix.EPERM},
		{"nobody has waited for the child", -gkGroup, 15, []func(*fakeKernel){left, func(f *fakeKernel) { f.dead = map[int]bool{gkChild: true} }},
			[]int{gkChild}, 0, 0},
		{"the run's list cannot be read", 0, 15, []func(*fakeKernel){func(f *fakeKernel) { f.cgroupProcsErr = unix.EMFILE }},
			[]int{gkChild, gkAgent}, 2, 0},
		{"nobody is in the group", -999, 9, nil, nil, 0, unix.ESRCH},
		{"there is no such signal", 0, 65, nil, nil, 0, continued},
		{"there is no signal below 0", 0, -1, nil, nil, 0, continued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := groupKillFake()
			for _, set := range tc.set {
				set(f)
			}
			l, sink, kill := groupKillLoop(t, f)
			l.handle(kill(tc.target, tc.sig))
			got, _ := f.lastResp()
			if cont := got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0; cont != (tc.answer == continued) || !cont && got.Error != -int32(tc.answer) {
				t.Errorf("answer %+v, want error %d", got, tc.answer)
			}
			pids, before := f.signalledPids()
			if !slices.Equal(pids, tc.want) || before != tc.before {
				t.Errorf("signalled %v, %d of them before the answer; want %v and %d", pids, before, tc.want, tc.before)
			}
			for _, s := range f.signalled {
				if int(s.sig) != tc.sig {
					t.Errorf("signal %d sent, want %d", s.sig, tc.sig)
				}
			}
			if evs := sink.all(); len(evs) != 0 {
				t.Errorf("%d lines written for a signal that stayed in the run", len(evs))
			}
			if left := f.fdBalance(); left != 0 || len(f.tasksOpened) != 0 {
				t.Errorf("%d descriptors left open, the folders of %v opened, which a caller may forbid", left, f.tasksOpened)
			}
		})
	}
}

// TestAGroupThatHasEndedIsNobody: a program waits for its children's group with kill(-N, 0) in a loop. The scan that names
// the last one is kept for a moment, and the answer after its end was EPERM, which reads as still there, with a refused line.
func TestAGroupThatHasEndedIsNobody(t *testing.T) {
	f := groupKillFake()
	f.pgrps[gkAgent] = gkAgent
	l, sink, kill := groupKillLoop(t, f)
	for _, pid := range []int{gkLauncher, gkPipe} { // the group is the child's alone
		delete(f.cgroups, pid)
		delete(f.pgrps, pid)
	}
	if members, err := l.groupMembers(gkGroup); err != nil || !slices.Equal(members, []int{gkChild}) {
		t.Fatalf("the scan names %v (%v), want the child", members, err)
	}
	delete(f.cgroups, gkChild)
	delete(f.pgrps, gkChild)
	l.handle(kill(-gkGroup, 0))
	if got, _ := f.lastResp(); got.Error != -int32(unix.ESRCH) || len(sink.all()) != 0 {
		t.Errorf("answer %+v and %d lines, want ESRCH and none", got, len(sink.all()))
	}
}

// TestAChildBeingMadeGetsTheSignal: a new process is in its group a moment before it is in the list of the run's cgroup, so
// one read that names nobody new is not the end.
func TestAChildBeingMadeGetsTheSignal(t *testing.T) {
	f := groupKillFake()
	f.onSignal, f.pgrps[gkLate] = nil, gkGroup
	delete(f.cgroups, gkLate)
	f.onProcs = func(reads int) {
		if reads == 3 {
			f.cgroups[gkLate] = gkRun
		}
	}
	l, _, kill := groupKillLoop(t, f)
	l.handle(kill(0, 9))
	if pids, _ := f.signalledPids(); !slices.Equal(pids, []int{gkChild, gkLate, gkAgent}) {
		t.Errorf("signalled %v, want the child that was being made too", pids)
	}
}

// TestAGroupThatGrowsWithoutEnd: a group whose processes start others for ever keeps neither its caller nor the loop, and the
// run's own log says that some got no signal.
func TestAGroupThatGrowsWithoutEnd(t *testing.T) {
	f := groupKillFake()
	next := 1000
	f.onSignal = func(int) {
		next++
		f.mu.Lock()
		f.cgroups[next], f.pgrps[next] = gkRun, gkGroup
		f.mu.Unlock()
	}
	l, _, kill := groupKillLoop(t, f)
	log := logged(l)
	l.handle(kill(0, 15))
	if got, _ := f.lastResp(); got.Error != 0 || f.procsReads != maxGroupReads || len(f.signalled) != maxGroupReads+1 {
		t.Errorf("answer %+v after %d reads and %d signals, want success after %d reads", got, f.procsReads, len(f.signalled), maxGroupReads)
	}
	if !strings.Contains(log.String(), "faster than a signal") {
		t.Errorf("the log says nothing about it:\n%s", log)
	}
}

// TestAMemberThatCannotBeReadIsNamed: it gets no signal, the others do, and the run's own log names it.
func TestAMemberThatCannotBeReadIsNamed(t *testing.T) {
	f := groupKillFake()
	f.pgrps[gkMoved] = gkGroup
	f.pgrpErrs = map[int]error{gkChild: unix.EMFILE}
	l, _, kill := groupKillLoop(t, f)
	log := logged(l)
	l.handle(kill(0, 15))
	if pids, _ := f.signalledPids(); !slices.Equal(pids, []int{gkMoved, gkAgent}) {
		t.Errorf("signalled %v, want the two that can be read", pids)
	}
	if !strings.Contains(log.String(), "did not get a signal") || !strings.Contains(log.String(), "pid=101") {
		t.Errorf("the log does not name process %d:\n%s", gkChild, log)
	}
}

// logged is what the loop writes to the run's own log from now on.
func logged(l *Loop) *bytes.Buffer {
	var buf bytes.Buffer
	l.log = slog.New(slog.NewTextHandler(&buf, nil))
	return &buf
}

// TestACallThatIsGoneSignalsNobody: the caller's own process is known by its number, which is another process's once the caller
// has ended.
func TestACallThatIsGoneSignalsNobody(t *testing.T) {
	for name, gone := range map[string]func(*fakeKernel){
		"when its process was looked up": func(f *fakeKernel) {
			f.onOpen = func(int) {
				f.mu.Lock()
				f.stale[7] = true
				f.mu.Unlock()
			}
		},
		"when the answer went out first": func(f *fakeKernel) { f.interruptible, f.sendErrno = true, unix.ENOENT },
	} {
		t.Run(name, func(t *testing.T) {
			f := groupKillFake()
			gone(f)
			l, sink, kill := groupKillLoop(t, f)
			l.handle(kill(0, 15))
			if pids, _ := f.signalledPids(); len(pids)+f.respCount()+len(sink.all())+f.fdBalance() != 0 {
				t.Errorf("signalled %v, %d answers, %d lines, %d descriptors open; want nothing of all that", pids, f.respCount(), len(sink.all()), f.fdBalance())
			}
		})
	}
}

// TestASignalReachesOnlyWhoIsStillAMember: between the look at the group and the signal a member may leave it, or end and
// give its pid to a process outside the run. Neither gets the signal, and the loop's next look finds the rest.
func TestASignalReachesOnlyWhoIsStillAMember(t *testing.T) {
	for name, change := range map[string]func(*fakeKernel){
		"it left the group":           func(f *fakeKernel) { f.pgrps[gkChild] = gkChild },
		"its pid is a stranger's now": func(f *fakeKernel) { f.cgroups[gkChild] = "/session.scope" },
		"it ended":                    func(f *fakeKernel) { delete(f.cgroups, gkChild); delete(f.pgrps, gkChild) },
	} {
		t.Run(name, func(t *testing.T) {
			f := groupKillFake()
			f.pgrps[gkMoved] = gkGroup
			f.onOpen = func(pid int) {
				if pid == gkChild {
					f.mu.Lock()
					change(f)
					f.mu.Unlock()
				}
			}
			l, sink, kill := groupKillLoop(t, f)
			l.handle(kill(0, 15))
			if pids, _ := f.signalledPids(); !slices.Equal(pids, []int{gkMoved, gkAgent}) {
				t.Errorf("signalled %v, want %v", pids, []int{gkMoved, gkAgent})
			}
			if evs := sink.all(); len(evs) != 0 || f.fdBalance() != 0 {
				t.Errorf("%d lines written, %d descriptors left open", len(evs), f.fdBalance())
			}
		})
	}
}

// TestASignalGoesToTheGroupThatWasRead: the group is read once, and its members get the signal whatever group the caller is
// in by then.
func TestASignalGoesToTheGroupThatWasRead(t *testing.T) {
	f := groupKillFake()
	f.cgroups[60], f.pgrps[60] = "/session.scope", 60
	child := f.onSignal
	f.onSignal = func(pid int) {
		child(pid)
		f.mu.Lock()
		f.pgrps[gkAgent] = 60
		f.mu.Unlock()
	}
	l, _, kill := groupKillLoop(t, f)
	l.handle(kill(0, 19))
	if got, _ := f.lastResp(); got.Flags != 0 || got.Error != 0 {
		t.Errorf("answer %+v, want success without a continue", got)
	}
	if pids, _ := f.signalledPids(); !slices.Equal(pids, []int{gkChild, gkLate, gkAgent}) {
		t.Errorf("signalled %v, want the group the caller was in", pids)
	}
}

// TestTheAnswerWaitsForTheSignalledCaller: a kernel without cce436aa loses an answer that arrives while the caller goes from
// the wait its signal ended to the one only the answer ends (state D), and makes the call again: a second Ctrl-Z after fg.
func TestTheAnswerWaitsForTheSignalledCaller(t *testing.T) {
	for _, tc := range []struct {
		name   string
		states string        // what the caller's reads say, the last one for good
		want   time.Duration // how long a caller that never gets there is waited for
	}{
		{"it wakes up at once", "SRRDD", 0},
		{"it waits for the listener's lock on its way", "SDRDD", 0},
		{"it is stopped with its process", "SSTT", 0},
		{"another thread takes the signal", "S", holdLook},
		{"it never gets a CPU", "R", holdMax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { answerWaits(t, tc.states, tc.want) })
		})
	}
}

// answerWaits is the test's body for one row, in a bubble whose clock moves only while everybody sleeps.
func answerWaits(t *testing.T, states string, want time.Duration) {
	f := groupKillFake()
	reads := 0
	f.taskState = func(tid int) byte { // called under f.mu
		if tid != gkAgent || len(f.signalled) < 3 {
			return 'S' // the caller has no signal yet
		}
		if len(f.responses) != 0 {
			t.Error("read after the answer")
		}
		reads++
		return states[min(reads, len(states))-1]
	}
	l, _, kill := groupKillLoop(t, f)
	start := time.Now()
	l.handle(kill(0, 20))
	if _, before := f.signalledPids(); before != 3 || len(f.responses) != 1 {
		t.Errorf("%d signals before the answer, %d answers; want 3 and 1", before, len(f.responses))
	}
	if want == 0 && reads != len(states) {
		t.Errorf("answered after %d looks at the caller, want %d", reads, len(states))
	}
	if took := time.Since(start); want != 0 && (took < want || took > want+time.Millisecond) {
		t.Errorf("answered after %v, want %v", took, want)
	}
}

// TestAHeldGroupKillWaits: a launcher that stops with its agent holds the kills of process groups (HoldGroupSignals) until it
// has continued the agent. A kill that began in between would stop part of the agent after the rest went on. A stop received
// before the launcher stopped is not sent any more, as a SIGCONT takes back the stops before it: the agent stopped a second
// time after fg. One received later is the agent's next, made before the launcher let go of the hold.
func TestAHeldGroupKillWaits(t *testing.T) {
	continued := []int{gkAgent, gkChild, gkLate}
	for _, tc := range []struct {
		name        string
		target, sig int
		later       bool // the call comes after the launcher's stop
		want        []int
	}{
		{"a stop of the agent's group", 0, 20, false, nil},
		{"the next stop of the agent's group", 0, 20, true, []int{gkChild, gkLate, gkAgent}},
		{"another signal", 0, 15, false, []int{gkChild, gkLate, gkAgent}},
		{"a stop of another group", -gkMoved, 20, false, []int{gkMoved}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := groupKillFake()
			l, _, kill := groupKillLoop(t, f)
			hold := l.HoldGroupSignals()
			l.handle(kill(0, 0)) // a question reaches nobody, so it does not wait
			call, done, stopped := kill(tc.target, tc.sig), make(chan struct{}), time.Now()
			if tc.later {
				call.recvAt = time.Now()
			}
			go func() { defer close(done); l.handle(call) }()
			testutil.Never(t, func() bool { return f.respCount() > 1 }, 50*time.Millisecond, "a kill of a group while the launcher holds them")
			if err := hold.Continue(gkGroup); err != nil {
				t.Errorf("continue: %v", err)
			}
			hold.Resumed(gkGroup, stopped)
			hold.Release()
			<-done
			if got, _ := f.lastResp(); got.Error != 0 || got.Flags != 0 || f.respCount() != 2 {
				t.Errorf("answer %+v, the last of %d; want success", got, f.respCount())
			}
			if pids, _ := f.signalledPids(); !slices.Equal(pids, append(slices.Clone(continued), tc.want...)) {
				t.Errorf("signalled %v, want %v continued and then the signal to %v", pids, continued, tc.want)
			}
			for i, s := range f.signalled {
				want := unix.SIGCONT
				if i >= len(continued) {
					want = unix.Signal(tc.sig)
				}
				if s.sig != want {
					t.Errorf("signal %d is %v, want %v", i, s.sig, want)
				}
			}
		})
	}
	l, _, _ := groupKillLoop(t, groupKillFake())
	hold := l.HoldGroupSignals()
	if err := hold.Continue(999); !errors.Is(err, unix.ESRCH) {
		t.Errorf("continue a group of nobody: %v, want ESRCH", err)
	}
	hold.Release()
	var none *GroupHold // a run without a supervisor
	none.Resumed(gkGroup, time.Now())
	none.Release()
}

// TestAHeldGroupKillLeavesTheLoopFree: the only worker waits with a kill of a group, and another call is answered meanwhile.
func TestAHeldGroupKillLeavesTheLoopFree(t *testing.T) {
	f := groupKillFake()
	f.put(0x60000, cstr("/work/new"))
	l, _, kill := groupKillLoop(t, f)
	hold := l.HoldGroupSignals()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- l.Run(ctx) }()
	f.queue(sysNotif{ID: 1, Pid: gkAgent, Data: sysData(kill(0, 15).nr, 0, 15)})
	testutil.Eventually(t, func() bool { return l.standby.Load() == 1 }, "a stand-in for the worker that waits")
	f.queue(sysNotif{ID: 2, Pid: gkAgent, Data: sysData(nrFor(t, "mkdirat"), argCWD, 0x60000, 0o755)})
	testutil.Eventually(t, func() bool { return f.respCount() == 1 }, "an answer while a kill waits")
	if got, _ := f.lastResp(); got.ID != 2 {
		t.Errorf("answered call %d first, want the one that does not wait", got.ID)
	}
	hold.Release()
	testutil.Eventually(t, func() bool { return f.respCount() == 2 && l.standby.Load() == 0 }, "the kill's answer")
	cancel()
	if err := <-ended; err != nil {
		t.Errorf("Run: %v", err)
	}
}

// TestAnUnreadableSenderIsRefused: whether the kernel lets a task send a signal is asked of its credentials, and a task whose
// credentials cannot be read sends none.
func TestAnUnreadableSenderIsRefused(t *testing.T) {
	f := groupKillFake()
	f.taskErr = unix.EMFILE
	l, sink, kill := groupKillLoop(t, f)
	l.handle(kill(0, 15))
	if got, _ := f.lastResp(); got.Error != -int32(unix.EPERM) || len(f.signalled) != 0 {
		t.Errorf("answer %+v and %d signals, want EPERM and none", got, len(f.signalled))
	}
	if evs := sink.all(); len(evs) != 1 || evs[0].Kind != record.KindRefused || evs[0].Rule != ruleSignalScope {
		t.Errorf("events %+v, want one refused signal-scope line", evs)
	}
}
