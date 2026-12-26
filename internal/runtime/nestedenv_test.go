// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

const nestedConfigEntry = config.EnvConfigVar + "=/machine/tego.yaml"

func nestedRunner(pass []string, environ []string) *runner {
	rt := &agent.RuleTable{Contract: &agent.Contract{}, Env: pass}
	return &runner{rt: rt, deps: Deps{Enforce: tierBackend{tier: backend.TierLandlock}, Environ: environ}}
}

// A tego started inside a run reads the machine config its launcher read, with or without an env.pass list; a launcher
// that had none hands the agent none, and an env.set of the name does not stand against the runtime's value.
func TestAgentGetsTheLaunchersMachineConfigInBothModes(t *testing.T) {
	withConfig := []string{"HOME=/nonexistent", "PATH=/bin", nestedConfigEntry, "TEGO_ON_MAC=1"}
	without := []string{"HOME=/nonexistent", "PATH=/bin", "TEGO_ON_MAC=1"}
	for _, pass := range [][]string{nil, {"HOME", "PATH"}} {
		got := nestedRunner(pass, withConfig).agentEnv()
		if n := countEnv(got, config.EnvConfigVar); n != 1 || !slices.Contains(got, nestedConfigEntry) {
			t.Errorf("pass %v: agent environment %v, want exactly %q", pass, got, nestedConfigEntry)
		}
		if slices.Contains(got, "TEGO_ON_MAC=1") {
			t.Errorf("pass %v: an inherited switch reached the agent: %v", pass, got)
		}
		if n := countEnv(nestedRunner(pass, without).agentEnv(), config.EnvConfigVar); n != 0 {
			t.Errorf("pass %v: the launcher had no machine config, the agent has %d", pass, n)
		}
	}

	r := nestedRunner(nil, withConfig)
	r.rt.Set = map[string]string{config.EnvConfigVar: "/contract/other.yaml"}
	if got := r.agentEnv(); countEnv(got, config.EnvConfigVar) != 1 || !slices.Contains(got, nestedConfigEntry) {
		t.Errorf("env.set of the machine config name stood against the runtime's value: %v", got)
	}
}

func countEnv(env []string, name string) int {
	n := 0
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok && k == name {
			n++
		}
	}
	return n
}
