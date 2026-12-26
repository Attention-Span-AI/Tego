// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package doctor

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestRootAutoTiersAreOnlyTiersWhoseProbePassed is the tier-auto debt's bug on a real root process: with D3 made to
// fail through the checks the doctor tests describe machines by, the auto set filtered by the run's probe (what `tego
// run` compiles an auto contract for) must not offer tier cgroup or bpflsm, so an auto contract with fs.ask_read compiles
// at landlock and runs there. The control is the same on the machine's own checks, which must still offer tier cgroup:
// a guest that cannot run tier cgroup fails this test, since it would otherwise prove nothing.
func TestRootAutoTiersAreOnlyTiersWhoseProbePassed(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("a normal user's auto tiers are read from the preconditions alone and no probe runs for them")
	}
	if enforce.Buildable(backend.TierCgroup) != nil {
		t.Skip("this build constructs no tier above landlock, so there is no root tier for a probe to refuse (needs -tags tegobpf)")
	}
	ctx := context.Background()
	m := config.Builtin()
	pre := AutoTiers()
	if !slices.Contains(pre.Tiers, backend.TierCgroup) {
		t.Fatalf("the preconditions do not offer tier cgroup to root with the objects built in: %+v", pre)
	}

	real, err := ForRun(ctx, m, backend.TierBPFLSM)
	if err != nil {
		t.Fatal(err)
	}
	if !real.Probe()[backend.TierCgroup] {
		t.Fatalf("this guest cannot run tier cgroup so the control proves nothing: doctor says\n%s", real.WhyNot(backend.TierCgroup))
	}
	if got := pre.WithProbe(real.Probe()); !slices.Contains(got.Tiers, backend.TierCgroup) {
		t.Errorf("control: the machine's own probe offers tier cgroup and the filtered set does not: %+v", got)
	}

	old := machineChecks
	t.Cleanup(func() { machineChecks = old })
	machineChecks.cgroup = func(int, []config.Value, bool) Result {
		return Result{ID: CheckCgroupV2, Detail: "made to fail by the test"}
	}
	failed, err := ForRun(ctx, m, backend.TierBPFLSM)
	if err != nil {
		t.Fatal(err)
	}
	got := pre.WithProbe(failed.Probe())
	if !slices.Equal(got.Tiers, []backend.Tier{backend.TierLandlock}) {
		t.Errorf("with the cgroup check failing the auto set is %v; want landlock alone (%+v)", got.Tiers, got)
	}
	if !slices.Contains(got.ProbeFailed, backend.TierCgroup) {
		t.Errorf("tier cgroup is not named as left out by a failed probe: %+v", got)
	}
}
