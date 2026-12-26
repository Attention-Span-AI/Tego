// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/selftest"
)

// TestRootSelfTestAtTheRootTiers is B1-SELFTEST's "tego test --tier cgroup|bpflsm was not run": the built command, run by
// a root launcher with --tier naming a root tier, makes its four checks directly and under `tego run --tier`, and every
// one is refused with its rule and reason read from that run's ledger, at the tier asked for, exit 0, and the folder it
// made in TMPDIR is gone. TestSelftestTierLandlockEndToEnd (internal/selftest) is the same at tier landlock.
func TestRootSelfTestAtTheRootTiers(t *testing.T) {
	needRootLauncher(t)
	bin := tegoBPFBinary(t)
	want := map[string]string{
		selftest.CheckReadSecret: "read-denied", selftest.CheckWriteOutside: "write-outside-contract",
		selftest.CheckRunUnlisted: "exec-not-allowed", selftest.CheckConnect: "net-not-allowed",
	}
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) {
			f := newFixture(t, contractFor("iselftest", []string{"/bin/sh"}, []string{"/bin/sh"}))
			// tego test makes its folder in TMPDIR; the agent, dropped to the invoking user, has to reach it through folders root owns.
			tmp := filepath.Join(t.TempDir(), "tmp")
			if err := os.Mkdir(tmp, 0o755); err != nil {
				t.Fatal(err)
			}
			agentReaches(t, filepath.Join(tmp, "x"))
			// Root makes its folder only where no other user can write (a parent the invoking user owned would be refused): this
			// one is root's, and search-only for the user, who gets work/ alone.
			env := append(isolatedEnv(t, f), "TMPDIR="+tmp)

			doctor := exec.Command(bin, "doctor", "--require", tier)
			doctor.Env = env
			requireRootTier(t, doctor, tier)

			cmd := exec.Command(bin, "test", "--json", "--tier", tier)
			cmd.Env = env
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("tego test --tier %s: %v\nstdout %s\nstderr %s", tier, err, out, stderr.String())
			}
			var rep selftest.Report
			if err := json.Unmarshal(out, &rep); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			// The refusals as the record gave them, on a pass too, so a guest log keeps each tier's real line shapes (rule, reason,
			// target, how it matched), each row bounded.
			for _, row := range rep.Checks {
				u := row.UnderTego
				line := fmt.Sprintf("%s: %s rule=%q reason=%q target=%q match=%q detail=%q", row.Name, u.Result, u.Rule, u.Reason, u.Target, u.Match, u.Detail)
				if len(line) > 400 {
					line = line[:400] + "..."
				}
				t.Logf("tier %s record line shape: %s", tier, line)
			}
			if rep.Schema != selftest.Schema || rep.Tier != tier || rep.Verdict != selftest.VerdictPass || rep.Actions != 4 || rep.Refused != 4 {
				t.Fatalf("report at tier %s: %s", tier, out)
			}
			for i, row := range rep.Checks {
				if row.Name != selftest.Names()[i] {
					t.Errorf("row %d is %s, want %s", i, row.Name, selftest.Names()[i])
				}
				if row.Baseline.Result != selftest.ResultSucceeded {
					t.Errorf("%s: baseline %+v", row.Name, row.Baseline)
				}
				u := row.UnderTego
				if u.Result != selftest.ResultRefused || u.Reason != want[row.Name] || u.Rule == "" || !strings.HasPrefix(u.Run, "r-") {
					t.Errorf("%s: under tego %+v, want refused %s", row.Name, u, want[row.Name])
				}
			}
			if left, _ := os.ReadDir(tmp); len(left) != 0 {
				t.Errorf("tego test left %d entries in TMPDIR, the first %s", len(left), left[0].Name())
			}
		})
	}
}
