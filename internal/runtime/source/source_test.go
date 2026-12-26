// SPDX-License-Identifier: AGPL-3.0-only

package source

import "testing"

func TestAgentRoot(t *testing.T) {
	r := RunRef{CgroupID: 4, CgroupPath: "/scope"}
	if id, p := r.AgentRoot(); id != 4 || p != "/scope" {
		t.Errorf("a run with no agent leaf is rooted at its scope, got %d %q", id, p)
	}
	r.AgentCgroupID, r.AgentCgroupPath = 5, "/scope/agent"
	if id, p := r.AgentRoot(); id != 5 || p != "/scope/agent" {
		t.Errorf("a run with an agent leaf is rooted at it, got %d %q", id, p)
	}
}
