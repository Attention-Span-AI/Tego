// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"strings"
	"testing"

	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestRunLeavesTheRoutineHeldNoteToVerbose: what every machine with a task-labelling module is told, which asks nothing
// of the person, is not in a terminal's quiet start. With -v it is said in full, each time, and a quiet start does not
// count as having said it.
func TestRunLeavesTheRoutineHeldNoteToVerbose(t *testing.T) {
	summaryHarness(t)
	const note = "on AppArmor a file open that tego checks and makes for the agent requires the same profile"
	old := startRun
	t.Cleanup(func() { startRun = old })
	startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, d tegoruntime.Deps) (tegoruntime.Result, error) {
		d.Warn(tegoruntime.WarnHeldLabelRoutine, note)
		return tegoruntime.Result{}, nil
	}
	for i, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"testdata/minimal.yaml", "--offline"}, false},
		{[]string{"testdata/minimal.yaml", "--offline", "-v"}, true},
		{[]string{"testdata/minimal.yaml", "--offline", "-v"}, true},
		{[]string{"testdata/minimal.yaml", "--offline"}, false},
	} {
		code, _, got := terminalRunOutput(t, tc.args...)
		if code != identity.ExitOK {
			t.Fatalf("run %d: exit %d: %s", i+1, code, got)
		}
		if has := strings.Contains(got, "note: tego run: "+note+" [held-label]\n"); has != tc.want {
			t.Errorf("run %d %v: note shown %v, want %v:\n%s", i+1, tc.args, has, tc.want, got)
		}
	}
}
