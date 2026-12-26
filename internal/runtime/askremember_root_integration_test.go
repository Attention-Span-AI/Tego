// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// TestIntegrationRememberedHeldAnswersAtLandlock is the same agent's restarts with the requests held mkdirs under fs.ask,
// the hold every tier has, so the scene the root tiers run is first run here, unprivileged.
func TestIntegrationRememberedHeldAnswersAtLandlock(t *testing.T) {
	newRememberSceneAt(t, tegoBinary(t), "landlock", true, "  remember: 1h\n").scenario(t)
}

// TestRootRememberedAnswersCarryAcrossRestarts is it at the root tiers, from a root launcher whose agent is the invoking
// user, as `sudo tego run` runs: the run directory is root's until the run closes, and the agent's Landlock ruleset and
// seccomp filter are still the tier 1 ones. It needs root with SUDO_UID (test/vm/root-suites.sh gives both).
func TestRootRememberedAnswersCarryAcrossRestarts(t *testing.T) {
	needRootLauncher(t)
	bin := tegoBPFBinary(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) {
			rs := newRememberSceneAt(t, bin, tier, true, "  remember: 1h\n")
			testutil.RequireTier(t, rs.tego(t, "doctor", "--require", tier), tier)
			rs.scenario(t)
		})
	}
}
