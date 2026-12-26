// SPDX-License-Identifier: AGPL-3.0-only

package supervisor

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The open deputy sits in its own leaf of the run's scope and is not the agent's to signal, stop or slow down (ADR
// 0161): a deputy stopped by the agent would keep a pause from ever completing. Where the loop decides signals (below
// Landlock ABI 6) and process changes (every ABI), a target in the deputy's leaf is outside the run, refused with the
// signal-scope and process-scope lines, while a signal to a process of the agent is continued and one to a group of the
// agent's is sent.
func TestADeputyInItsLeafIsOutsideTheRun(t *testing.T) {
	const (
		agent     = 100 // the caller
		child     = 101 // a process of the agent, in a group of its own
		deputy    = 200 // the open deputy, in the group it leads
		deputyThr = 201 // a thread of the deputy
		agentPG   = 101
		deputyPG  = 200
		scope     = "/user.slice/run-1.scope"
	)
	nr := func(x86, arm int32) int32 {
		if nativeAuditArch() == auditArchARM {
			return arm
		}
		return x86
	}
	kill, tkill, tgkill := nr(nrX86Kill, nrARMKill), nr(nrX86Tkill, nrARMTkill), nr(nrX86Tgkill, nrARMTgkill)
	setprio, ioprio := nr(nrX86Setpriority, nrARMSetpriority), nr(nrX86IoprioSet, nrARMIoprioSet)
	affinity, sched := nr(nrX86SchedSetaffinity, nrARMSchedSetaffinity), nr(nrX86SchedSetscheduler, nrARMSchedSetscheduler)
	prlimit := nr(nrX86Prlimit64, nrARMPrlimit64)
	neg := func(v int) uint64 { return uint64(int64(v)) }
	for _, tc := range []struct {
		name  string
		nr    int32
		rule  string
		args  []uint64
		allow bool
	}{
		{"SIGSTOP to the deputy", kill, ruleSignalScope, []uint64{deputy, 19}, false},
		{"signal 0 to the deputy", kill, ruleSignalScope, []uint64{deputy, 0}, false},
		{"SIGSTOP to the deputy's group", kill, ruleSignalScope, []uint64{neg(-deputyPG), 19}, false},
		{"tkill of a deputy thread", tkill, ruleSignalScope, []uint64{deputyThr, 19}, false},
		{"tgkill of the deputy", tgkill, ruleSignalScope, []uint64{deputy, deputyThr, 19}, false},
		{"SIGTERM to a process of the agent", kill, ruleSignalScope, []uint64{child, 15}, true},
		{"a trapped signal to the agent's own group", kill, ruleSignalScope, []uint64{neg(-agentPG), 10}, true},
		{"setpriority of the deputy", setprio, ruleProcessScope, []uint64{prioProcess, deputy, 19}, false},
		{"setpriority of the deputy's group", setprio, ruleProcessScope, []uint64{prioPgrp, deputyPG, 19}, false},
		{"ioprio_set of the deputy", ioprio, ruleProcessScope, []uint64{ioprioWhoProcess, deputy, 0}, false},
		{"sched_setaffinity of the deputy", affinity, ruleProcessScope, []uint64{deputy, 8, 0x1000}, false},
		{"sched_setscheduler of a deputy thread", sched, ruleProcessScope, []uint64{deputyThr, 5, 0x1000}, false},
		{"prlimit64 of the deputy", prlimit, ruleProcessScope, []uint64{deputy, unix.RLIMIT_CPU, 0x1000}, false},
		{"setpriority of a process of the agent", setprio, ruleProcessScope, []uint64{prioProcess, child, 19}, true},
		{"setpriority of the agent's group", setprio, ruleProcessScope, []uint64{prioPgrp, agentPG, 19}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.cgroups = map[int]string{agent: scope + "/agent", child: scope + "/agent/sub", 102: scope + "/agent",
				deputy: scope + "/deputy", deputyThr: scope + "/deputy"}
			f.pgrps = map[int]int{agent: agent, child: agentPG, 102: agentPG, deputy: deputyPG, deputyThr: deputyPG}
			pol := testPolicy(nil, nil, nil)
			pol.Cgroup = scope
			pol.DeputyCgroup = scope + "/deputy"
			l, sink := newTestLoop(t, f, pol)
			l.handle(notifFor(tc.nr, agent, tc.args...))
			got, _ := f.lastResp()
			allowed := got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 || got.Error == 0 && len(f.signalled) > 0
			if allowed != tc.allow {
				t.Fatalf("response %+v, %d signals sent: allowed=%v, want %v", got, len(f.signalled), allowed, tc.allow)
			}
			evs := sink.all()
			if tc.allow {
				if len(evs) != 0 {
					t.Errorf("an allowed call was recorded: %+v", evs)
				}
				return
			}
			if len(f.signalled) != 0 {
				t.Errorf("%d signals sent to the deputy", len(f.signalled))
			}
			if got.Error != -int32(unix.EPERM) {
				t.Errorf("refused with %d, want EPERM", got.Error)
			}
			if len(evs) != 1 || evs[0].Kind != record.KindRefused || evs[0].Rule != tc.rule || evs[0].Reason != record.ReasonLandlockTopology {
				t.Errorf("events %+v, want one refused %s line", evs, tc.rule)
			}
		})
	}
}

// A run with no deputy leaf (an adopted scope) keeps the whole scope as the run, whatever a process's cgroup is named.
func TestAScopeWithoutLeavesIsRunWhole(t *testing.T) {
	const agent, other = 100, 101
	f := newFake()
	f.cgroups = map[int]string{agent: "/user.slice/adopt-1.scope", other: "/user.slice/adopt-1.scope/deputy"}
	f.pgrps = map[int]int{agent: agent, other: other}
	pol := testPolicy(nil, nil, nil)
	pol.Cgroup = "/user.slice/adopt-1.scope"
	l, sink := newTestLoop(t, f, pol)
	kill := int32(nrX86Kill)
	if nativeAuditArch() == auditArchARM {
		kill = nrARMKill
	}
	l.handle(notifFor(kill, agent, other, 10))
	if got, _ := f.lastResp(); got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0 {
		t.Errorf("a signal to a process of a flat scope: %+v, want continued", got)
	}
	if evs := sink.all(); len(evs) != 0 {
		t.Errorf("events %+v", evs)
	}
}
