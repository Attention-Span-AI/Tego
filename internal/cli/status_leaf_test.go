// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
)

// scopeWithLeaves is a scope directory whose scope and two leaves each hold a cgroup.events with the given text.
func scopeWithLeaves(t *testing.T, scope, agent, deputy string) cgroup.Cgroup {
	t.Helper()
	dir := t.TempDir()
	for path, events := range map[string]string{dir: scope, filepath.Join(dir, "agent"): agent, filepath.Join(dir, "deputy"): deputy} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "cgroup.events"), []byte(events), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return cgroup.Cgroup{Path: dir}
}

// A paused run's agent leaf is frozen and its scope is not: tego status and tego stop read the leaf, or a run frozen on
// purpose would read as running with no launcher (ADR 0161).
func TestFactOfReadsTheAgentLeaf(t *testing.T) {
	const pausedAgent = "populated 1\nfrozen 1\n"
	const runningScope = "populated 1\nfrozen 0\n"
	c := scopeWithLeaves(t, runningScope, pausedAgent, runningScope)
	if got := factOf(c); got != (scopeFact{Known: true, Populated: true, Frozen: true}) {
		t.Errorf("a frozen agent leaf beside a running deputy: %+v", got)
	}
	// The agent's leaf is empty and only the deputy is left: the scope is not empty (a stop is not complete), and an agent
	// leaf with no process is not read as frozen.
	c = scopeWithLeaves(t, runningScope, "populated 0\nfrozen 1\n", runningScope)
	if got := factOf(c); got != (scopeFact{Known: true, Populated: true}) {
		t.Errorf("an empty agent leaf beside a live deputy: %+v, want populated and not frozen", got)
	}
	// Nothing in any leaf: the scope is empty, whatever a stale frozen flag says.
	c = scopeWithLeaves(t, "populated 0\nfrozen 0\n", "populated 0\nfrozen 1\n", "populated 0\nfrozen 0\n")
	if got := factOf(c); got != (scopeFact{Known: true}) {
		t.Errorf("an empty scope: %+v, want known and empty", got)
	}
	c = scopeWithLeaves(t, runningScope, runningScope, runningScope)
	if got := factOf(c); got != (scopeFact{Known: true, Populated: true}) {
		t.Errorf("a running agent leaf: %+v", got)
	}
}

// A scope with no leaves (an adoption's, or one an older Tego made) is read whole.
func TestFactOfReadsAFlatScopeWhole(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\nfrozen 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := factOf(cgroup.Cgroup{Path: dir}); got != (scopeFact{Known: true, Populated: true, Frozen: true}) {
		t.Errorf("a flat frozen scope: %+v", got)
	}
}
