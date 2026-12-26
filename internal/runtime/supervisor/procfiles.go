// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"errors"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The kernel opens a process's environ, its maps and a few more files of its /proc directory only for a caller that may
// trace the process (ptrace_may_access). The run's Landlock domain refuses that for every process outside it, on every
// kernel that has Landlock. No entry of a contract says so, and the line of such an open said allow (public issue 169).

// tracedFile is the task whose directory holds the file at p when its open asks that question, else 0. ofMemory is a file
// about the task's memory: nothing is asked for a task that has none. stack, syscall, personality, io and wchan ask when
// they are read, so their open goes through and their line stays (envProcFiles measures both kinds).
func tracedFile(p string) (task int, ofMemory bool) {
	rest, ok := strings.CutPrefix(p, "/proc/")
	if !ok {
		return 0, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) > 3 && parts[1] == "task" { // <pid>/task/<tid>/<file>
		parts = parts[2:]
	}
	if len(parts) < 2 {
		return 0, false
	}
	task, err := strconv.Atoi(parts[0])
	if err != nil || task <= 0 {
		return 0, false
	}
	switch parts[1] {
	case "environ", "auxv", "mem", "maps", "smaps", "smaps_rollup", "numa_maps", "pagemap":
		if len(parts) == 2 {
			return task, true
		}
	case "fdinfo": // from 5.14, the folder and each descriptor's file in it
		if len(parts) <= 3 {
			return task, false
		}
	}
	return 0, false
}

// tracedOutside reports whether the file at p is a tracedFile of a process outside the run, whose open the run's domain
// refuses. A process that has ended, or whose cgroup cannot be read, is not said to be outside.
func (l *Loop) tracedOutside(p string) bool {
	task, ofMemory := tracedFile(p)
	if task == 0 || l.table.Load().pol.Cgroup == "" {
		return false
	}
	inside, err := l.inRun(task)
	if err == nil && !inside && ofMemory {
		var st proc.Stat
		if st, err = l.k.Stat(task); err == nil && (st.KernelThread() || st.Exiting()) {
			return false
		}
	}
	if err != nil && !errors.Is(err, unix.ESRCH) {
		l.log.Warn("supervisor: whose /proc file was opened is unreadable, its line keeps the rules' answer", "path", p, "err", err)
	}
	return err == nil && !inside
}

// tracedOpen is d for an open this loop continues at tier landlock: refused as the run's process boundary when it is of
// a tracedOutside file, which the kernel then refuses. Only the line changes. It is asked after the gates and the asks,
// so none of them is skipped for a refusal that this loop does not make itself.
func (l *Loop) tracedOpen(n *notif, e fsEnd, flags int, d fsDecided) fsDecided {
	if d.verdict != record.VerdictAllow || flags&unix.O_PATH != 0 || l.observing() || l.table.Load().tier() != backend.TierLandlock {
		return d
	}
	at := l.landed(n, e)
	if task, _ := tracedFile(at); task == 0 || task == l.tgidOfNotif(n) {
		return d // the caller's own, which programs open often, is answered with no read
	}
	return l.tracedRefusal(d, at)
}

// tracedRefusal is d for an open of p that the kernel refuses: the run's process boundary when d allowed it and p is a
// tracedOutside file.
func (l *Loop) tracedRefusal(d fsDecided, p string) fsDecided {
	if d.verdict == record.VerdictAllow && l.tracedOutside(p) {
		d.rule, d.verdict, d.reason = ruleProcessScope, record.VerdictRefused, record.ReasonLandlockTopology
	}
	return d
}
