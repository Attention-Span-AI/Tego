// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestCheckSaysTheKernelRowsBeforeTheStart: rules check of a contract pinned to a root tier refuses one whose network
// addresses the kernel map does not hold, with the count and the limit, and passes the same contract at tier landlock
// and one that fits.
func TestCheckSaysTheKernelRowsBeforeTheStart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TEGO_CONFIG", "")
	contract := func(tier string, hosts int) string {
		var b strings.Builder
		fmt.Fprintf(&b, "version: 0\nname: rows\ncommand: [\"true\"]\ntier: %s\nnet:\n  dns: {mode: \"off\"}\n  allow:\n", tier)
		for i := range hosts {
			fmt.Fprintf(&b, "    - \"198.18.%d.%d:443\"\n", i/250, 1+i%250)
		}
		p := filepath.Join(dir, fmt.Sprintf("%s-%d.yaml", tier, hosts))
		if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const need = "network addresses need 4400 rows, and the kernel map that holds them has 4096"
	for _, tc := range []struct {
		tier  string
		hosts int
		code  int
		says  string
	}{
		{"cgroup", 1100, identity.ExitFinding, "error: "},
		{"cgroup", 1000, identity.ExitOK, "two runs of this contract at once do not fit at tier cgroup"},
		{"cgroup", 500, identity.ExitOK, ""},
		{"landlock", 1100, identity.ExitOK, ""},
	} {
		code, _, errs := run(t, "rules", "check", contract(tc.tier, tc.hosts), "--offline")
		if code != tc.code || !strings.Contains(errs, tc.says) {
			t.Errorf("tier %s, %d hosts: exit %d, want %d and %q:\n%s", tc.tier, tc.hosts, code, tc.code, tc.says, errs)
		}
		if strings.Contains(errs, need) != (tc.code == identity.ExitFinding) || strings.Contains(errs, "two runs of") != (tc.hosts == 1000) {
			t.Errorf("tier %s, %d hosts: says\n%s", tc.tier, tc.hosts, errs)
		}
	}
}

// TestCheckCountsTheMachinesResolvers: the rows of the name servers the machine sets are in the count, as they are in a
// start's, so a contract that fits without them is refused with them, and fits where it takes no resolver.
func TestCheckCountsTheMachinesResolvers(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // a machine config others can write is refused
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "tego.yaml")
	if err := os.WriteFile(cfg, []byte("ledger_root: "+filepath.Join(dir, "runs")+"\nresolver: [\"192.0.2.53\", \"192.0.2.54\", \"192.0.2.55\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEGO_CONFIG", cfg)
	var hosts strings.Builder
	for i := range 1024 { // 4096 rows, all the map holds
		fmt.Fprintf(&hosts, "    - \"198.18.%d.%d:443\"\n", i/250, 1+i%250)
	}
	for dns, code := range map[string]int{"": identity.ExitFinding, "  dns: {mode: \"off\"}\n": identity.ExitOK} {
		p := filepath.Join(dir, "rows.yaml")
		if err := os.WriteFile(p, []byte("version: 0\nname: rows\ncommand: [\"true\"]\ntier: cgroup\nnet:\n"+dns+"  allow:\n"+hosts.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		got, _, errs := run(t, "rules", "check", p, "--offline")
		if got != code || strings.Contains(errs, "and the kernel map that holds them has 4096") != (code == identity.ExitFinding) {
			t.Errorf("dns %q: exit %d, want %d:\n%s", dns, got, code, errs)
		}
	}
}
