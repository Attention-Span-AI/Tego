// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The processes of the private-file tests: pfAgent makes the calls and pfThread is one of its threads, pfChild is in the
// run as well, and the other ones are not.
const (
	pfRun    = "/user.slice/run-1.scope"
	pfAgent  = 100
	pfThread = 107
	pfChild  = 101
	pfOther  = 50
	pfDeputy = 51 // the open deputy, in its own leaf of the run's cgroup
	pfKernel = 2
	pfEnding = 52
	pfGone   = 999
)

func privateFilesFake() *fakeKernel {
	f := newFake()
	f.tgid = map[int]int{pfThread: pfAgent}
	f.cgroups = map[int]string{pfAgent: pfRun, pfThread: pfRun, pfChild: pfRun + "/sub", pfDeputy: pfRun + "/tego-deputy",
		pfOther: "/user.slice/tego.scope", pfKernel: "/", pfEnding: "/user.slice/tego.scope"}
	f.pgrps = map[int]int{pfOther: pfOther, pfDeputy: pfAgent, pfKernel: 0, pfEnding: pfEnding}
	f.taskFlags = map[int]uint32{pfKernel: 0x00200000, pfEnding: 0x00000004}
	return f
}

func privateFilesPolicy(fs ...agent.FSRule) *Policy {
	pol := testPolicy(nil, fs, nil)
	pol.Cgroup, pol.DeputyCgroup = pfRun, pfRun+"/tego-deputy"
	pol.Rules.Record, pol.Rules.Tier = agent.RecordFull, backend.TierLandlock
	return pol
}

func TestTracedFile(t *testing.T) {
	for _, tc := range []struct {
		path   string
		task   int
		memory bool
	}{
		{"/proc/50/environ", 50, true},
		{"/proc/50/auxv", 50, true},
		{"/proc/50/mem", 50, true},
		{"/proc/50/maps", 50, true},
		{"/proc/50/smaps", 50, true},
		{"/proc/50/smaps_rollup", 50, true},
		{"/proc/50/numa_maps", 50, true},
		{"/proc/50/pagemap", 50, true},
		{"/proc/50/fdinfo", 50, false},
		{"/proc/50/fdinfo/3", 50, false},
		{"/proc/50/task/53/environ", 53, true},
		{"/proc/50/task/53/fdinfo/3", 53, false},
		{"/proc/50/stat", 0, false},
		{"/proc/50/stack", 0, false},
		{"/proc/50/clear_refs", 0, false},
		{"/proc/50/attr/current", 0, false},
		{"/proc/50/task/53/stat", 0, false},
		{"/proc/50/task", 0, false},
		{"/proc/50/task/53", 0, false},
		{"/proc/50/net/maps", 0, false},
		{"/proc/50/environ/x", 0, false},
		{"/proc/50/fdinfo/3/x", 0, false},
		{"/proc/50", 0, false},
		{"/proc/self/environ", 0, false}, // a landed path names the process
		{"/proc/0/environ", 0, false},
		{"/proc/-1/environ", 0, false},
		{"/proc/environ", 0, false},
		{"/proc", 0, false},
		{"/work/proc/50/environ", 0, false},
		{"/work/50/environ", 0, false},
	} {
		if task, memory := tracedFile(tc.path); task != tc.task || memory != tc.memory {
			t.Errorf("tracedFile(%q) = %d, %v, want %d, %v", tc.path, task, memory, tc.task, tc.memory)
		}
	}
}

// TestPrivateFileOfAProcessOutsideTheRun: the run's Landlock domain refuses the open of environ, maps and the like for
// every process outside the run, and the line said allow (public issue 169). The loop still continues the call: the kernel
// is what refuses it. An open the domain lets through keeps its line.
func TestPrivateFileOfAProcessOutsideTheRun(t *testing.T) {
	file := func(pid int, name string) string { return "/proc/" + strconv.Itoa(pid) + "/" + name }
	for _, tc := range []struct {
		name    string
		path    string
		flags   uint64
		change  func(*Policy)
		refused bool
	}{
		{"environ", file(pfOther, "environ"), unix.O_RDONLY, nil, true},
		{"the maps of a thread", file(pfOther, "task/50/maps"), unix.O_RDONLY, nil, true},
		{"the folder of descriptors", file(pfOther, "fdinfo"), unix.O_RDONLY | unix.O_DIRECTORY, nil, true},
		{"a descriptor", file(pfOther, "fdinfo/3"), unix.O_RDONLY, nil, true},
		{"the open deputy, which is Tego's own", file(pfDeputy, "environ"), unix.O_RDONLY, nil, true},
		{"the caller's own", file(pfAgent, "environ"), unix.O_RDONLY, nil, false},
		{"a thread of the caller", file(pfThread, "maps"), unix.O_RDONLY, nil, false},
		{"another process of the run", file(pfChild, "environ"), unix.O_RDONLY, nil, false},
		{"a process that is gone", file(pfGone, "environ"), unix.O_RDONLY, nil, false},
		{"a kernel thread has no memory", file(pfKernel, "maps"), unix.O_RDONLY, nil, false},
		{"a kernel thread's descriptors", file(pfKernel, "fdinfo"), unix.O_RDONLY, nil, true},
		{"a process that ends has none any more", file(pfEnding, "environ"), unix.O_RDONLY, nil, false},
		{"a file that asks when it is read", file(pfOther, "stack"), unix.O_RDONLY, nil, false},
		{"a public file", file(pfOther, "stat"), unix.O_RDONLY, nil, false},
		{"a handle that opens nothing", file(pfOther, "environ"), unix.O_PATH, nil, false},
		{"a root tier, whose lines the recorder writes", file(pfOther, "environ"), unix.O_RDONLY,
			func(p *Policy) { p.Rules.Tier = backend.TierCgroup }, false},
		{"an observing run, which has no domain", file(pfOther, "environ"), unix.O_RDONLY,
			func(p *Policy) { p.Observe = true }, false},
		{"a run whose cgroup is not known", file(pfOther, "environ"), unix.O_RDONLY,
			func(p *Policy) { p.Cgroup, p.DeputyCgroup = "", "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const pathAddr = 0x10000
			f, pol := privateFilesFake(), privateFilesPolicy()
			if tc.change != nil {
				tc.change(pol)
			}
			f.put(pathAddr, cstr(tc.path))
			f.fsTargets[tc.path] = tc.path
			l, sink := newTestLoopOpts(t, f, pol, Options{})
			l.handle(notifFor(nrFor(t, "openat"), pfAgent, argCWD, pathAddr, tc.flags))
			if got, _ := f.lastResp(); got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0 {
				t.Fatalf("response %+v, want CONTINUE: the kernel decides", got)
			}
			evs := sink.all()
			if len(evs) != 1 || evs[0].Kind != record.KindFS {
				t.Fatalf("lines %+v, want one of the open", evs)
			}
			refused := evs[0].Verdict == record.VerdictRefused && evs[0].Rule == ruleProcessScope && evs[0].Reason == record.ReasonLandlockTopology
			if tc.refused && !refused || !tc.refused && evs[0].Verdict == record.VerdictRefused {
				t.Errorf("the line says %s by %q (%s), want refused %v", evs[0].Verdict, evs[0].Rule, evs[0].Reason, tc.refused)
			}
		})
	}
}

// TestPrivateFileUnderItsOwnRule: a deny_read that names the file and a gate that scores it keep their own refusal. A read
// that is recorded only when it is refused is recorded.
func TestPrivateFileUnderItsOwnRule(t *testing.T) {
	const pathAddr, path = 0x10000, "/proc/50/environ"
	deny := agent.FSRule{Path: path, Kind: agent.FSDenyRead, Raw: path}
	scored := testGate(t, gate.ReadMatches, "environ", 90)
	for _, tc := range []struct {
		name   string
		rules  []agent.FSRule
		gate   *gate.Policy
		reason record.Reason
		want   string
	}{
		{"named by deny_read", []agent.FSRule{deny}, nil, record.ReasonReadDenied, "fs.deny_read[" + path + "]"},
		{"refused by a gate", nil, scored, record.ReasonFSGate, ""},
		{"named by no rule", nil, nil, record.ReasonLandlockTopology, ruleProcessScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, pol := privateFilesFake(), privateFilesPolicy(tc.rules...)
			pol.Rules.Record, pol.Rules.ReasonReads, pol.Rules.Gate = agent.RecordSummary, agent.ReasonReadsOn, tc.gate
			f.put(pathAddr, cstr(path))
			f.fsTargets[path] = path
			l, sink := newTestLoopOpts(t, f, pol, Options{})
			l.handle(notifFor(nrFor(t, "openat"), pfAgent, argCWD, pathAddr, unix.O_RDONLY))
			if evs := sink.all(); len(evs) != 1 || evs[0].Verdict != record.VerdictRefused || evs[0].Reason != tc.reason || tc.want != "" && evs[0].Rule != tc.want {
				t.Errorf("lines %+v, want one refused %s by %q", evs, tc.reason, tc.want)
			}
			if got, _ := f.lastResp(); (got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0) != (tc.gate != nil) {
				t.Errorf("response %+v: want the loop's own refusal for the gate's, and CONTINUE else", got)
			}
		})
	}
}

// TestPrivateFileOpenedByTheDeputy: where the run holds its reads the deputy opens the file in the agent's own domain, so it
// meets the same refusal, on its walk already where the kernel asks to search fdinfo. The line names it.
func TestPrivateFileOpenedByTheDeputy(t *testing.T) {
	const outside = "/user.slice/tego.scope"
	other := os.Getppid()
	for _, tc := range []struct {
		name, file, cgroup string
		errno              unix.Errno
		walk               bool // the walk fails, before any open
		refused            bool
	}{
		{"outside the run", "environ", outside, unix.EACCES, false, true},
		{"outside the run, on the walk", "fdinfo/0", outside, unix.EACCES, true, true},
		{"in the run, refused by something else", "environ", pfRun, unix.EACCES, false, false},
		{"in the run, on the walk", "fdinfo/0", pfRun, unix.EACCES, true, false},
		{"a file whose open asks nothing", "stat", outside, unix.EACCES, false, false},
		{"another error", "environ", outside, unix.ENOMEM, false, false},
		{"another error on the walk", "fdinfo/0", outside, unix.ENOENT, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newHeldAskFixture(t)
			x.pol.Cgroup = pfRun
			x.pol.Rules.Gate = testGate(t, gate.ReadMatches, "*.env", 90).WithHeldCompletion()
			x.f.cgroups, x.f.pgrps = map[int]string{other: tc.cgroup}, map[int]int{other: other}
			opens := 1
			if x.dep.openErr = tc.errno; tc.walk {
				x.dep.pinErr, opens = tc.errno, 0
			}
			l, sink, _ := x.loop(t, func(ask.Request) ask.Decision { return ask.Decision{} })
			x.open(t, l, "/proc/"+strconv.Itoa(other)+"/"+tc.file, unix.O_RDONLY)
			if res, _ := x.f.lastResp(); res.Error != -int32(tc.errno) || len(x.dep.opened) != opens {
				t.Fatalf("answer %+v after %d opens by the deputy, want its %v", res, len(x.dep.opened), tc.errno)
			}
			evs := sink.all()
			if len(evs) != 1 {
				t.Fatalf("lines %+v, want one", evs)
			}
			refused := evs[0].Verdict == record.VerdictRefused && evs[0].Rule == ruleProcessScope && evs[0].Reason == record.ReasonLandlockTopology
			if tc.refused && !refused || !tc.refused && evs[0].Verdict != record.VerdictAllow {
				t.Errorf("the line says %s by %q (%s), want refused %v", evs[0].Verdict, evs[0].Rule, evs[0].Reason, tc.refused)
			}
		})
	}
}
