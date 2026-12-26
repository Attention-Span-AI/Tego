// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// TestRootLaunchOverARunDirectoryAtModeZero is GAPS C52 from a root launcher: an earlier run of the invoking user, whose
// directory and record an agent took every right from (chmod 000), lies in the user's ledger root, and a root `tego run`
// starts and ends as any other. Root reads and writes through any mode (CAP_DAC_OVERRIDE), so the launch needs no
// restore, restores none (the entry's "a root launcher restores nothing"), and the new run is chained and anchored.
// TestIntegrationOwnStateModesAreRestored skips as root for that reason, which left no test of the launch itself.
func TestRootLaunchOverARunDirectoryAtModeZero(t *testing.T) {
	needRootLauncher(t)
	bin := tegoBPFBinary(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) {
			s := newScene(t, "30s", "", "#!/bin/sh\necho hello > out/hello\n")
			s.bin = bin
			pinTier(t, s, tier)
			requireRootTier(t, s.tego(t, "doctor", "--require", tier), tier)
			agentOwns(t, s.f.root)
			tegoRun := func() string {
				t.Helper()
				run := s.tego(t, "run", filepath.Join(s.f.dir, "agent.yaml"), "--", "/bin/sh", "agent.sh")
				run.Dir = s.f.dir
				out, err := run.CombinedOutput()
				if err != nil {
					t.Fatalf("tego run at tier %s: %v\n%s", tier, err, out)
				}
				return string(out)
			}

			tegoRun()
			dirs := runDirs(t, s.f.root)
			if len(dirs) != 1 {
				t.Fatalf("run directories %v, want one", dirs)
			}
			first := dirs[0]
			events1 := filepath.Join(first, ledger.EventsFile)
			// What the agent of that run would have done to its own record, left in the user's ledger root.
			for _, p := range []string{events1, first} {
				if err := os.Chmod(p, 0); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { ownerRightsBack(s.f.root) })

			out := tegoRun()
			if strings.Contains(out, "[own-state-mode]") {
				t.Errorf("a root launcher restored a mode:\n%s", out)
			}
			if fi, err := os.Stat(first); err != nil || fi.Mode().Perm() != 0 {
				t.Errorf("the earlier run directory is %v (%v), want mode 000 left as the agent made it", fi, err)
			}
			var second string
			for _, d := range runDirs(t, s.f.root) {
				if d != first {
					second = d
				}
			}
			if second == "" {
				t.Fatalf("the second run left no directory\n%s", out)
			}
			anchored(t, second)
			if got := runStartPayload(t, events(t, second)).Tier; got != tier {
				t.Errorf("the second run's tier is %q, want %q", got, tier)
			}
			if rep, err := ledger.VerifyRunDir(t.Context(), second, ledger.NewFileChainAnchor(os.Getenv("TEGO_TEST_CHAIN_ANCHOR"))); err != nil || !rep.Anchored {
				t.Errorf("the second run does not verify against its anchor: %+v %v", rep, err)
			}
		})
	}
}
