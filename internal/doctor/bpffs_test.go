// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestAMissingBPFFilesystemIsSaid: a run at a root tier pins its programs under /sys/fs/bpf, and the check said ready on
// a machine where every such run then failed because nothing was mounted there.
func TestAMissingBPFFilesystemIsSaid(t *testing.T) {
	missing := errors.New("cgroup: bpf filesystem is not mounted: /sys/fs/bpf is not a bpf filesystem")
	for _, tc := range []struct {
		name  string
		root  bool
		reach backend.Tier
		asked bool
	}{
		{"the check, as root", true, "", true},
		{"a run that can reach tier cgroup", true, backend.TierCgroup, true},
		{"a run that can reach tier bpflsm", true, backend.TierBPFLSM, true},
		{"a run that stays at tier landlock", true, backend.TierLandlock, false},
		{"the check, as an ordinary user", false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n calls
			ch := passingChecks(&n)
			asked := 0
			ch.bpffs = func() error { asked++; return missing }
			st := scope{root: tc.root, reach: tc.reach, checks: ch}.run(context.Background())
			allBuilt(&st)
			rep := st.report(nil, "")
			if (asked == 1) != tc.asked {
				t.Fatalf("asked %d times", asked)
			}
			if !rep.Tiers[backend.TierLandlock] {
				t.Errorf("tier landlock needs no bpf filesystem: %v", rep.Tiers)
			}
			if !tc.asked {
				return
			}
			for _, tier := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
				if tier == backend.TierBPFLSM && tc.reach == backend.TierCgroup {
					continue
				}
				if why := rep.WhyNot(tier); rep.Tiers[tier] || !strings.Contains(why, missing.Error()) || !strings.Contains(why, "mount -t bpf bpf /sys/fs/bpf") {
					t.Errorf("tier %s offered=%t, reason %q", tier, rep.Tiers[tier], why)
				}
			}

			ch.bpffs = func() error { return nil }
			st = scope{root: tc.root, reach: tc.reach, checks: ch}.run(context.Background())
			allBuilt(&st)
			if rep := st.report(nil, ""); !rep.Tiers[backend.TierCgroup] {
				t.Errorf("a mounted bpf filesystem takes tier cgroup away: %s", rep.WhyNot(backend.TierCgroup))
			}
		})
	}
}
