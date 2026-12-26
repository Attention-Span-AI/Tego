// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// compileCounter counts the compiles the run command makes.
func compileCounter(t *testing.T) *int {
	t.Helper()
	calls := 0
	prev := compileRunContract
	compileRunContract = func(c *agent.Contract, m *config.Machine, opts ...agent.CompileOption) (*agent.RuleTable, []agent.Diagnostic, error) {
		calls++
		return prev(c, m, opts...)
	}
	t.Cleanup(func() { compileRunContract = prev })
	return &calls
}

// A compile refused because a scan ran out of its budget is refused at every tier, so an auto run does not make the scan
// a second time for the next tier. A refusal held at a tier is still compiled again (the fs.ask_read contract).
func TestAScanRefusalIsNotCompiledAgainForAnotherTier(t *testing.T) {
	requireLandlockABI(t)
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM}})

	t.Run("a scan over its budget", func(t *testing.T) {
		probes := probeCounter(t, backend.Probe{backend.TierLandlock: true})
		compiles := compileCounter(t)
		gcRoot(t)
		dir := t.TempDir()
		contract := filepath.Join(dir, "agent.yaml")
		if err := os.WriteFile(contract, []byte("version: 0\nname: auto\ncommand: [/bin/true]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// One .env link more than the scan resolves.
		for i := range 257 {
			if err := os.Symlink(contract, filepath.Join(dir, ".env.l"+strconv.Itoa(i))); err != nil {
				t.Fatal(err)
			}
		}
		var said bytes.Buffer
		p, code := planRun(context.Background(), &runOptions{contract: contract, offline: true}, &said)
		if p != nil || code == 0 || !bytes.Contains(said.Bytes(), []byte(".env files that are symlinks")) {
			t.Fatalf("plan %v, exit %d, want the scan's refusal:\n%s", p != nil, code, said.String())
		}
		if *compiles != 1 || *probes != 0 {
			t.Errorf("%d compiles and %d probes, want one compile and no probe", *compiles, *probes)
		}
	})

	t.Run("a refusal held at a tier", func(t *testing.T) {
		probeCounter(t, backend.Probe{backend.TierLandlock: true})
		compiles := compileCounter(t)
		secret := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
			t.Fatal(err)
		}
		if p, code, said := planFor(t, "fs:\n  ask_read: ["+strconv.Quote(secret)+"]\n", runOptions{}); p == nil {
			t.Fatalf("exit %d:\n%s", code, said)
		}
		if *compiles != 2 {
			t.Errorf("%d compiles, want the second for the tier the probe leaves", *compiles)
		}
	})
}
