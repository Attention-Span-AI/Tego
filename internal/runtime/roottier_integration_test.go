// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// Helpers of the root-tier tests that drive the real binary (tego with the BPF objects, tegoBPFBinary) from a root
// launcher, the shape of `sudo tego run`: the agent is dropped to the invoking user, who owns the scene's files.

// rootTiers are the enforcement tiers a root launcher can pin.
var rootTiers = []string{"cgroup", "bpflsm"}

// needRootLauncher skips the test unless this process is root with SUDO_UID naming the user the launcher drops to, as
// `sudo go test` and test/vm/root-suites.sh give.
func needRootLauncher(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
}

// pinTier makes the contract the scene's tego binary runs pin tier. The fixture compiles at tier landlock, the one
// tier this test process offers (see newAskMutationScene), and the file the binary runs names the tier.
func pinTier(t *testing.T, s *askReadScene, tier string) {
	t.Helper()
	path := filepath.Join(s.f.dir, "agent.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\ntier: landlock\n") {
		t.Fatalf("the scene's contract has no tier: landlock line to pin:\n%s", b)
	}
	pinned := strings.Replace(string(b), "\ntier: landlock\n", "\ntier: "+tier+"\n", 1)
	// fs.ask_read holds a read for a person at tier landlock only: at a root tier compile refuses every entry as
	// [unenforced]. The scenes that pin a root tier do not read the secret, so the entry goes.
	var kept []string
	for _, l := range strings.Split(pinned, "\n") {
		if !strings.HasPrefix(l, "  ask_read:") {
			kept = append(kept, l)
		}
	}
	pinned = strings.Join(kept, "\n")
	if err := os.WriteFile(path, []byte(pinned), 0o600); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, path)
}

// requireRootTier is testutil.RequireTier for the root-tier tests: a machine that offers no tier skips the test, except
// that tier bpflsm is not skippable in a KVM guest where bpf is in the active LSM list (the lsm-bpf boot): there the tier must be
// offered, and its absence is the failure. test/vm/root-must-pass.txt has no boot field, so a must-pass line cannot say
// that of a /bpflsm subtest; this does, and the default-lsm boot, where bpf is not active, keeps the skip root-skips.txt
// allows.
func requireRootTier(t *testing.T, cmd *exec.Cmd, tier string) {
	t.Helper()
	offered, out, err := testutil.DoctorOffers(cmd)
	switch {
	case err != nil:
		t.Fatalf("tego machine check --require %s gave no answer about this machine: %v\n%s", tier, err, out)
	case offered:
	case tier == "bpflsm" && bpfInActiveLSM() && inKVMGuest():
		t.Fatalf("bpf is in the active LSM list (/sys/kernel/security/lsm), so tier bpflsm must be offered, and tego machine check --require bpflsm says it is not:\n%s", out)
	default:
		t.Skipf("this machine offers no tier %s (tego machine check --require %s):\n%s", tier, tier, out)
	}
}

// inKVMGuest reports a guest of test/vm/kvm-run.sh: its /.vm/env, written for every guest whatever it passes with
// --env, is there. A VM_HOST=sudo run on a CI runner has none.
func inKVMGuest() bool {
	_, err := os.Stat("/.vm/env")
	return err == nil
}

// bpfInActiveLSM reports bpf in the kernel's active LSM list.
func bpfInActiveLSM() bool {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	return err == nil && strings.Contains(","+strings.TrimSpace(string(b))+",", ",bpf,")
}
