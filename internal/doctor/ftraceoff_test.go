// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// fakeFtrace sets kernel.ftrace_enabled as the probe reads it, and counts every attach of a trampoline kind
// (fentry, fexit, fmod_ret) and every LSM attach the probe's seams make.
func fakeFtrace(t *testing.T, off bool) (trampolines, lsm *int) {
	t.Helper()
	oldOff, oldT, oldL := ftraceOff, attachTracing, attachLSM
	t.Cleanup(func() { ftraceOff, attachTracing, attachLSM = oldOff, oldT, oldL })
	ftraceOff = func() bool { return off }
	trampolines, lsm = new(int), new(int)
	attachTracing = func(o link.TracingOptions) (link.Link, error) {
		if slices.Contains([]ebpf.AttachType{ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit, ebpf.AttachModifyReturn}, o.AttachType) {
			*trampolines++
		}
		return nil, errAttachFake
	}
	attachLSM = func(link.LSMOptions) (link.Link, error) { *lsm++; return nil, errAttachFake }
	return trampolines, lsm
}

var errAttachFake = bpfobj.ErrAttachRefused

// TestWithFtraceOffNoTrampolineAttachIsMade: with kernel.ftrace_enabled at 0, or unreadable, D7 makes no fentry or
// fexit attach, the plane's two modes are unavailable with the plain reason before any load, D6's functional probe
// attaches no LSM program, and the rows say why. At 1 nothing changes.
func TestWithFtraceOffNoTrampolineAttachIsMade(t *testing.T) {
	spec, err := loadKernelSpec()
	if err != nil {
		t.Skip("no kernel BTF to resolve the hooks' attach points: " + err.Error())
	}
	for name, off := range map[string]bool{"0": true, "unreadable": true, "1": false} {
		t.Run(name, func(t *testing.T) {
			trampolines, lsm := fakeFtrace(t, off)
			var rows []HookResult
			for _, h := range tierHooks(backend.TierCgroup) {
				if h.kind == hookFEntry || h.kind == hookFExit {
					rows = append(rows, testHookWith(h, spec, nil, nil, Version{6, 17, 0}, bpfobj.Load))
				}
			}
			if len(rows) == 0 {
				t.Fatal("no fentry or fexit rows")
			}
			for _, r := range rows {
				switch {
				case off && (!r.FtraceOff || r.Loaded || r.Attached || !strings.Contains(r.Detail, "kernel.ftrace_enabled is 0")):
					if !r.Absent {
						t.Errorf("%s at ftrace off: %+v", r.Hook, r)
					}
				case !off && r.FtraceOff:
					t.Errorf("%s at ftrace on says it is off", r.Hook)
				}
			}
			if off && (*trampolines != 0 || *lsm != 0) {
				t.Errorf("attach calls at ftrace off: %d trampoline, %d LSM; want none", *trampolines, *lsm)
			}
			// The plane's modes are unavailable before any load, with the one plain reason and the fix.
			env := PlaneEnv{FtraceOff: off}
			for _, m := range bpfobj.PlaneModes {
				why, fix := modePrecondition(m, env, LSMState{BPFActive: true})
				if off && (why != bpfobj.ErrFtraceOff.Error() || fix != bpfobj.FtraceFix) {
					t.Errorf("%s mode at ftrace off: %q / %q", m, why, fix)
				}
				if !off && strings.Contains(why, "ftrace") {
					t.Errorf("%s mode at ftrace on: %q", m, why)
				}
			}
			if off {
				res, _ := probePlaneMode(bpfobj.PlaneLSM, spec, env, LSMState{BPFActive: true}, bpfobj.ObjectPlaneRdonly, "", "", 0, nil, nil)
				if res.OK || res.Tested || res.Faulted || res.Detail != bpfobj.ErrFtraceOff.Error() {
					t.Errorf("a mode probe at ftrace off: %+v", res)
				}
				if ran, err := bpfLSMRuns(); ran || !strings.Contains(err.Error(), "kernel.ftrace_enabled") {
					t.Errorf("D6's functional probe at ftrace off: %v, %v", ran, err)
				}
				if *lsm != 0 {
					t.Error("D6's functional probe attached an LSM program")
				}
			}
		})
	}
}

// TestFtraceOffReportsItsFixAndRefusesTierCgroup: doctor's report at ftrace_enabled=0: D7 fails with the reason and the
// fix a person would choose, the tier that needs the trampolines is not offered, and tier landlock is.
func TestFtraceOffReportsItsFixAndRefusesTierCgroup(t *testing.T) {
	var n calls
	ch := passingChecks(&n)
	inner := ch.programs
	ch.programs = func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult) {
		_, rows := inner(root, uid, kernel, tier, capture)
		for i, h := range tier {
			if h.kind == hookFEntry || h.kind == hookFExit {
				rows[i] = HookResult{Hook: h.Name, Tier: h.Tier, Object: string(h.object), BTF: true, FtraceOff: true, Detail: bpfobj.ErrFtraceOff.Error()}
			}
		}
		return programsVerdict(rows), rows
	}
	st := scope{root: true, checks: ch}.run(context.Background())
	allBuilt(&st)
	rep := st.report(nil, "")
	if rep.Probe()[backend.TierCgroup] || !rep.Probe()[backend.TierLandlock] {
		t.Errorf("tiers offered at ftrace off: %v", rep.Probe())
	}
	var buf bytes.Buffer
	if err := rep.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"kernel.ftrace_enabled is 0 on this machine", "an administrator set it; Tego does not change it", "sysctl -w kernel.ftrace_enabled=1"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor's report lacks %q", want)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "ftrace") {
			t.Log(strings.TrimSpace(l))
		}
	}
}

// TestTheKeyHoldsFtraceEnabled: the run-probe cache needs no change for this: its key reads kernel.ftrace_enabled
// (runCacheKey.Ftrace), so an answer proven at one value is never read at the other.
func TestTheKeyHoldsFtraceEnabled(t *testing.T) {
	c, k := splitCache(t)
	k.Ftrace = "1"
	runSplit(c, nil)
	other := *k
	other.Ftrace = "0"
	if c.machineName(other.machine()) == c.machineName(k.machine()) {
		t.Fatal("the machine half's name ignores kernel.ftrace_enabled")
	}
	*k = other
	if _, n := runSplit(c, nil); !probedInFull(n) {
		t.Errorf("a run at ftrace_enabled=0 read the answer kept at 1: D7 %v", n.progCalls)
	}
}
