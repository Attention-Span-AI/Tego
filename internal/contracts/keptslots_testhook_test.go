// SPDX-License-Identifier: AGPL-3.0-only

package contracts

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// keptRootProbeEnv makes this test binary print where it keeps the kept slots as it starts, before OwnHelperPool.
const keptRootProbeEnv = "TEGO_CONTRACTS_KEPT_ROOT_PROBE"

// A binary built with -tags tegotesthooks keeps the kept slots where EnvTestKeptSlots says, and has none without it,
// so a test that starts tego never writes the developer's /run/user/<uid>/tego; a product build keeps logind's folder
// whatever the variable says.
func TestKeptSlotsFolderOfATestBuild(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		set         bool
		hooks, prod string
	}{
		{"unset", "", false, "", config.LogindRuntimeRoot},
		{"empty", "", true, "", config.LogindRuntimeRoot},
		{"set", "/k", true, "/k", config.LogindRuntimeRoot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^$")
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, EnvTestKeptSlots+"=") {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			cmd.Env = append(cmd.Env, keptRootProbeEnv+"=1")
			if tc.set {
				cmd.Env = append(cmd.Env, EnvTestKeptSlots+"="+tc.value)
			}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("the probe: %v\n%s", err, out)
			}
			want := tc.prod
			if testHooksBuild {
				want = tc.hooks
			}
			if got := strings.TrimSpace(string(out)); got != fmt.Sprintf("kept-root=%q", want) {
				t.Fatalf("test hooks %v, %s %q: the probe says %s, want %q", testHooksBuild, EnvTestKeptSlots, tc.value, got, want)
			}
		})
	}
}
