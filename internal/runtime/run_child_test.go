// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"log/slog"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
)

// The supervisor is told the run's cgroup and, when the scope has leaves, the open deputy's leaf, in the spelling
// /proc/<pid>/cgroup uses; a scope without leaves names none, so nothing in it is taken for the deputy.
func TestPolicyCgroupsNameTheDeputyLeaf(t *testing.T) {
	r := &runner{log: slog.New(slog.DiscardHandler),
		cg: cgroup.Cgroup{Path: "/sys/fs/cgroup/user.slice/tego.slice/run-x.scope", Agent: &cgroup.Cgroup{}, Deputy: &cgroup.Cgroup{}}}
	run, deputy := r.policyCgroups()
	if run != "/user.slice/tego.slice/run-x.scope" || deputy != "/user.slice/tego.slice/run-x.scope/deputy" {
		t.Errorf("run %q, deputy %q", run, deputy)
	}
	r.cg.Agent, r.cg.Deputy = nil, nil
	if run, deputy = r.policyCgroups(); run == "" || deputy != "" {
		t.Errorf("a flat scope: run %q, deputy %q, want the run and no deputy leaf", run, deputy)
	}
	if run, deputy = (&runner{}).policyCgroups(); run != "" || deputy != "" {
		t.Errorf("no cgroup: %q %q", run, deputy)
	}
}
