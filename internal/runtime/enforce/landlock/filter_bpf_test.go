// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestFilterBPFArmAtTierLandlock is ADR 0033's amendment: tier landlock's filter answers bpf(2) EPERM, as the
// root-tier arm does at tiers 2 and 3, on both architectures. The other five calls of that arm are left to the
// kernel there: each needs a capability no process of a tier-1 run can hold.
func TestFilterBPFArmAtTierLandlock(t *testing.T) {
	for _, arch := range []Arch{ArchX86_64, ArchARM64} {
		tab, err := tableFor(arch)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range tab.RootDeny {
			if got := planeVerdict(t, arch, filterOpts{abi: 7}, s.NR); got != retAllow {
				t.Errorf("%s %s with no arm: %#x, want allow", arch, s.Name, got)
			}
			want := uint32(retAllow)
			if s.Name == "bpf" {
				want = retEPERM
			}
			if got := planeVerdict(t, arch, filterOpts{abi: 7, bpfDeny: true}, s.NR); got != want {
				t.Errorf("%s %s under the bpf arm: %#x, want %#x", arch, s.Name, got, want)
			}
		}
	}
}

// TestPrepareRefusesBPFAtEveryTier: the filter Prepare builds answers bpf(2) EPERM whatever the run's tier, by the
// bpf arm at tier landlock and by the root-tier arm at tiers cgroup and bpflsm, and a table with no tier (one built
// by hand) gets the arm too.
func TestPrepareRefusesBPFAtEveryTier(t *testing.T) {
	tab, err := tableFor(NativeArch())
	if err != nil {
		t.Fatal(err)
	}
	var bpfNR uint32
	for _, s := range tab.RootDeny {
		if s.Name == "bpf" {
			bpfNR = s.NR
		}
	}
	for _, tier := range []backend.Tier{"", backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
		h, _ := prepare(t, 7, &agent.RuleTable{Contract: &agent.Contract{}, Tier: tier})
		root := tier == backend.TierCgroup || tier == backend.TierBPFLSM
		if h.filterOpts.bpfDeny == root || h.filterOpts.rootTier != root {
			t.Errorf("tier %q: bpf arm %v, root-tier arm %v", tier, h.filterOpts.bpfDeny, h.filterOpts.rootTier)
		}
		if got := planeVerdict(t, NativeArch(), h.filterOpts, bpfNR); got != retEPERM {
			t.Errorf("tier %q: bpf(2) is answered %#x, want EPERM", tier, got)
		}
	}
}
