// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestFilterNotifiesTracemeAlone: the TRACEME arm notifies ptrace(PTRACE_TRACEME) and no other ptrace request, on
// both architectures, at the kernel's own number for the call (it is not a field of archTable, so
// TestFilterNumbersAreTheKernels does not see it). The request is a long: a value whose low half alone is zero is not
// a TRACEME. Without the arm, and where a plane's ptrace_traceme hook decides the request, nothing is notified.
func TestFilterNotifiesTracemeAlone(t *testing.T) {
	for _, c := range []struct {
		tab    archTable
		goarch string
	}{{x86Table, "amd64"}, {arm64Table, "arm64"}} {
		canon, err := testutil.LinuxSyscalls(c.goarch)
		if err != nil {
			t.Fatal(err)
		}
		nr := c.tab.ptrace()
		if nr != canon["ptrace"] {
			t.Fatalf("%s: ptrace = %d, the kernel's number is %d", c.goarch, nr, canon["ptrace"])
		}
		arch := c.tab.Arch
		arm := filterOpts{abi: 7, traceme: true}
		if got := planeVerdict(t, arch, arm, nr, unix.PTRACE_TRACEME); got != retNotify {
			t.Errorf("%s ptrace(PTRACE_TRACEME): %#x, want notified", arch, got)
		}
		for _, request := range []uint64{unix.PTRACE_ATTACH, unix.PTRACE_SEIZE, unix.PTRACE_CONT, unix.PTRACE_PEEKDATA, 1 << 32} {
			if got := planeVerdict(t, arch, arm, nr, request, 1234); got != retAllow {
				t.Errorf("%s ptrace(%#x): %#x, want left to the kernel", arch, request, got)
			}
		}
		if got := planeVerdict(t, arch, filterOpts{abi: 7}, nr, unix.PTRACE_TRACEME); got != retAllow {
			t.Errorf("%s ptrace(PTRACE_TRACEME) with no arm: %#x, want allow", arch, got)
		}
		arm.plane = planeSkips(hookSet(HookPtraceTraceme), false, false)
		if got := planeVerdict(t, arch, arm, nr, unix.PTRACE_TRACEME); !arm.plane.traceme || got != retAllow {
			t.Errorf("%s ptrace(PTRACE_TRACEME) under the plane's hook: skip %v, %#x, want left to the kernel", arch, arm.plane.traceme, got)
		}
	}
}

// TestPrepareInstallsTheTracemeArm: every enforcing run's filter has the TRACEME arm, whatever its tier, and the
// plane's filter leaves it out, naming it, where the ptrace_traceme hook is attached.
func TestPrepareInstallsTheTracemeArm(t *testing.T) {
	nr := x86Table.ptrace()
	if NativeArch() == ArchARM64 {
		nr = arm64Table.ptrace()
	}
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
		h, _ := prepare(t, 7, &agent.RuleTable{Contract: &agent.Contract{}, Tier: tier})
		if got := planeVerdict(t, NativeArch(), h.filterOpts, nr, unix.PTRACE_TRACEME); !h.filterOpts.traceme || got != retNotify {
			t.Errorf("tier %s: the arm is installed %v, ptrace(PTRACE_TRACEME) answered %#x, want notified", tier, h.filterOpts.traceme, got)
		}
		_, dropped, err := h.PlaneFilter(hookSet(HookPtraceTraceme))
		if err != nil || !slices.Equal(dropped, []string{"ptrace-traceme"}) {
			t.Errorf("tier %s: the plane's filter dropped %v (%v), want the TRACEME arm alone", tier, dropped, err)
		}
	}
}
