// SPDX-License-Identifier: AGPL-3.0-only
//go:build amd64 || arm64

package supervisor

import (
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestTracemeOfAParentOutsideTheRunIsRefused: a PTRACE_TRACEME makes the caller's parent its tracer, and Landlock's
// ptrace scope admits that of a parent outside the domain. This loop refuses one whose parent is no process of the
// run (the launcher above the run's first process, the subreaper an orphan was handed to, the open deputy) with
// R10's errno and a refused process-scope line naming the parent, as the decision plane's ptrace_traceme hook
// does where one decides; a TRACEME asked of a parent in the run, a debugger's child, is continued with no line. A
// caller whose parent cannot be read is refused, and an observe run refuses nothing.
func TestTracemeOfAParentOutsideTheRunIsRefused(t *testing.T) {
	const (
		first    = 100 // the run's first process, a child of the launcher
		child    = 101 // a child of first
		orphan   = 102 // reparented to the launcher's subreaper
		helped   = 103 // a child of the open deputy
		gone     = 104 // no /proc entry
		launcher = 50
		deputy   = 60
		run      = "/user.slice/run-1.scope"
	)
	nr := int32(nrX86Ptrace)
	if nativeAuditArch() == auditArchARM {
		nr = nrARMPtrace
	}
	for _, tc := range []struct {
		name    string
		pid     int
		observe bool
		allow   bool
		parent  int
	}{
		{"a child asks its parent in the run", child, false, true, first},
		{"the run's first process asks the launcher", first, false, false, launcher},
		{"an orphan asks the subreaper", orphan, false, false, launcher},
		{"a child of the open deputy asks it", helped, false, false, deputy},
		{"a caller whose parent cannot be read", gone, false, false, 0},
		{"an observe run", first, true, true, launcher},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.stats = map[int]procStat{first: {ppid: launcher}, child: {ppid: first}, orphan: {ppid: launcher}, helped: {ppid: deputy}}
			f.cgroups = map[int]string{first: run, child: run + "/sub", orphan: run, helped: run, launcher: "/user.slice/tego.scope",
				deputy: run + "/deputy"}
			pol := testPolicy(nil, nil, nil)
			pol.Cgroup, pol.DeputyCgroup, pol.Observe = run, run+"/deputy", tc.observe
			l, sink := newTestLoop(t, f, pol)
			l.handle(notifFor(nr, tc.pid, unix.PTRACE_TRACEME))
			got, ok := f.lastResp()
			if !ok {
				t.Fatal("no response")
			}
			if cont := got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0; cont != tc.allow {
				t.Fatalf("response %+v: continued=%v, want %v", got, cont, tc.allow)
			}
			evs := sink.all()
			if tc.allow {
				if len(evs) != 0 {
					t.Errorf("a continued TRACEME was recorded: %+v", evs)
				}
				return
			}
			if got.Error != -int32(refusalErrno) {
				t.Errorf("refusal errno %d, want R10's, the plane's for the same request", got.Error)
			}
			if len(evs) != 1 {
				t.Fatalf("%d lines, want the one refusal: %+v", len(evs), evs)
			}
			var p record.RefusedPayload
			if err := evs[0].DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			if evs[0].Kind != record.KindRefused || evs[0].Rule != ruleProcessScope || evs[0].Reason != record.ReasonLandlockTopology ||
				p.Op != opTraceme || p.Target != strconv.Itoa(tc.parent) || p.Rule != ruleProcessScope {
				t.Errorf("line %s rule %s reason %s payload %+v, want a refused %s under %s naming parent %d",
					evs[0].Kind, evs[0].Rule, evs[0].Reason, p, opTraceme, ruleProcessScope, tc.parent)
			}
		})
	}
}
