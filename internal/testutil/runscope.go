// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// RunScopeDir is the run's scope for the cgroup a process of a launched run is in, as /proc/<pid>/cgroup names it, with
// or without the mount in front. A launched run's scope holds no process: its processes sit in the two leaves
// (identity.AgentLeaf and identity.DeputyLeaf, ADR 0161) or in a cgroup the agent made beneath one, while the limits,
// cgroup.kill, the attached programs, the run-set row and the id every line of the record names are the scope's. A
// test that reads one of those beside a member's own cgroup reads an empty or a different cgroup, so it takes the
// scope from here. The scope is the nearest run-<run id>.scope at or above dir that stands where a run's does, under
// tego-<agent>.slice under tego.slice (runscope.GovernedBy's rule); a cgroup of no launched run, such as an adopted
// run's flat scope, is returned as it is.
func RunScopeDir(dir string) string {
	for d := filepath.Clean(dir); d != "/" && d != "."; d = filepath.Dir(d) {
		if isRunScope(d) {
			return d
		}
	}
	return dir
}

// isRunScope reports whether d is named and placed as a launched run's scope.
func isRunScope(d string) bool {
	run := identity.RunID(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(d), "run-"), ".scope"))
	if !run.Valid() || filepath.Base(d) != identity.RunScope(run) {
		return false
	}
	slice := filepath.Dir(d)
	agent, err := identity.ParseAgentID(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(slice), "tego-"), ".slice"))
	return err == nil && filepath.Base(slice) == identity.AgentSlice(agent) && filepath.Base(filepath.Dir(slice)) == identity.TopSlice
}
