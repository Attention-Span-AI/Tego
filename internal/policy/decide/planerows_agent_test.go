// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestPlaneExecRowsMaxMatchesCompile: compile counts a table's exec rows against agent.PlaneExecRowsMax before a run
// (ADR 0174 D12 condition 7), which must be the plane's own bound.
func TestPlaneExecRowsMaxMatchesCompile(t *testing.T) {
	if agent.PlaneExecRowsMax != PlaneExecRowsMax {
		t.Fatalf("agent.PlaneExecRowsMax = %d, decide.PlaneExecRowsMax = %d", agent.PlaneExecRowsMax, PlaneExecRowsMax)
	}
}
