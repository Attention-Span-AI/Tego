// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestASessionNamedByItsNameIsAnsweredByIt: pause, resume and stop lead their line with what the person typed, in the
// commands the line says to type as well; a run named by its id is answered by its id (TestPauseResumeLifecycle).
func TestASessionNamedByItsNameIsAnsweredByIt(t *testing.T) {
	old := pauseConfirmWait
	pauseConfirmWait = 100 * time.Millisecond
	t.Cleanup(func() { pauseConfirmWait = old })
	dir, id, _ := liveRun(t)
	if err := liveblock.MarkControl(dir); err != nil {
		t.Fatal(err)
	}
	name := sessionName("tester", id)
	for _, step := range []struct{ verb, want string }{
		{"pause", name + ": pause asked; the run's launcher has not confirmed it yet"},
		{"pause", name + ": already paused\n"},
		{"resume", name + ": resume asked"},
		{"resume", name + ": was not paused\n"},
	} {
		code, out, errs := run(t, "session", step.verb, name)
		if code != identity.ExitOK || !strings.HasPrefix(out, step.want) || strings.Contains(out, id) {
			t.Errorf("session %s %s: exit %d stdout %q stderr %q, want it to begin %q", step.verb, name, code, out, errs, step.want)
		}
	}

	const ended = identity.RunID("r-519c2703-0dmw7w54wuixg-naw97n")
	endedRunNamed(t, gcRoot(t), ended, "helper")
	if code, out, errs := run(t, "session", "stop", "helper-w97n"); code != identity.ExitOK || out != "helper-w97n: not running\n" {
		t.Errorf("session stop by name: exit %d stdout %q stderr %q", code, out, errs)
	}
	if code, out, errs := run(t, "session", "stop", string(ended)); code != identity.ExitOK || out != string(ended)+": not running\n" {
		t.Errorf("session stop by id: exit %d stdout %q stderr %q", code, out, errs)
	}
}
