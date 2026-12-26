// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestContractWithNoLimitsStillCompilesAndStarts: a contract written before limits-unbounded, with no limits: section,
// compiles with exit 0 and prints the finding, starts exactly as before (the launch happens and ends 0), and says
// nothing about it at the start unless -v asks for every note. The finding is the only change for it.
func TestContractWithNoLimitsStillCompilesAndStarts(t *testing.T) {
	calls := sandboxedLaunch(t)
	contract := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(contract, []byte("version: 0\nname: old\ncommand: [/bin/true]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errs := run(t, "compile", "--offline", contract)
	if code != identity.ExitOK || !strings.Contains(errs, "[limits-unbounded]") || !strings.Contains(out+errs, "neither limits.pids nor limits.memory") {
		t.Errorf("compile: exit %d\nstdout %s\nstderr %s\nwant exit 0 and the limits-unbounded finding", code, out, errs)
	}

	code, _, errs = run(t, "run", "--offline", contract)
	if code != identity.ExitOK || len(*calls) != 1 || strings.Contains(errs, "limits-unbounded") {
		t.Errorf("run: exit %d, %d launches, stderr:\n%s\nwant exit 0, one launch and no word of it", code, len(*calls), errs)
	}

	code, _, errs = run(t, "run", "--offline", "-v", contract)
	if code != identity.ExitOK || len(*calls) != 2 || !strings.Contains(errs, "[limits-unbounded]") {
		t.Errorf("run -v: exit %d, %d launches, stderr:\n%s\nwant exit 0 and the finding", code, len(*calls), errs)
	}
}
