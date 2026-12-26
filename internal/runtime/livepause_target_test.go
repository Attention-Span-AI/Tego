// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
)

// recordTargets replaces the freezer with one that records the path of each cgroup it is asked to write or wait on.
func recordTargets(t *testing.T) *[]string {
	t.Helper()
	oldF, oldW, oldA := freezeCgroup, waitFrozen, pauseAskWaiting
	t.Cleanup(func() { freezeCgroup, waitFrozen, pauseAskWaiting = oldF, oldW, oldA })
	var seen []string
	freezeCgroup = func(c cgroup.Cgroup, _ bool) error { seen = append(seen, c.Path); return nil }
	waitFrozen = func(_ context.Context, c cgroup.Cgroup, _ bool, _ time.Duration) error {
		seen = append(seen, c.Path)
		return nil
	}
	pauseAskWaiting = func(*runner) bool { return false }
	return &seen
}

// A pause of a launched run writes the agent leaf's cgroup.freeze and waits on its cgroup.events, and no write goes
// to the scope or to the deputy's leaf: the open deputy keeps running while the agent is frozen (ADR 0161).
func TestPauseFreezesTheAgentLeafOnly(t *testing.T) {
	fs, err := cgroup.NewAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cg, err := fs.Create("retriever", "r-pause")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cg.Close() })
	seen := recordTargets(t)
	r := pauseRunner(t)
	r.cg = cg
	if err := r.setFrozen(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if err := r.setFrozen(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(*seen) == 0 {
		t.Fatal("no freezer call was made")
	}
	for _, p := range *seen {
		if p != cg.Agent.Path {
			t.Errorf("the freezer was asked for %s, want only the agent leaf %s (scope %s, deputy %s)", p, cg.Agent.Path, cg.Path, cg.Deputy.Path)
		}
	}
}

// A scope with no leaves (an adopted one) is frozen as the one flat cgroup it is.
func TestPauseFreezesAFlatScopeWhole(t *testing.T) {
	seen := recordTargets(t)
	r := pauseRunner(t)
	if err := r.setFrozen(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	for _, p := range *seen {
		if p != r.cg.Path {
			t.Errorf("the freezer was asked for %s, want the flat scope %s", p, r.cg.Path)
		}
	}
	if len(*seen) == 0 {
		t.Fatal("no freezer call was made")
	}
}
