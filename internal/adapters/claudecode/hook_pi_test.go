// SPDX-License-Identifier: AGPL-3.0-only

package claudecode

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/reason"
)

// piPayload is what Pi's extension sends for event: the event's name and nothing else (internal/adapters/pi).
func piPayload(event string) []byte { return []byte(`{"hook_event_name":"` + event + `"}`) }

// hookUnder runs the hook in this process under the harness word given.
func (f *fixture) hookUnder(t testing.TB, word string, payload []byte, args ...string) result {
	t.Helper()
	var o, e bytes.Buffer
	code := run(bytes.NewReader(payload), &o, &e, append([]string{word}, args...), f.getenv, uint32(os.Getuid()), LockBudget) //nolint:gosec // a uid fits 32 bits
	return result{o.String(), e.String(), code}
}

// TestPiWordIsServed: `tego hook pi` answers the payload Pi's extension sends as `tego hook claude-code` answers
// Claude Code's: the session's start gets the run's facts, a tool's result the new refusals once, and a second call
// with nothing new prints nothing. A word that is neither harness's prints nothing and claims nothing.
func TestPiWordIsServed(t *testing.T) {
	f := newFixture(t)
	r := f.hookUnder(t, HarnessPi, piPayload(EventSessionStart), "--reason", f.reasonFile, "--mode", ModeJSON)
	if got := additionalContext(t, r.stdout, EventSessionStart); got != reason.HookInstructions(f.reasonFile) || r.code != 0 {
		t.Errorf("session start under the pi word: %+v", r)
	}
	f.refusals(t, 2)
	r = f.hookUnder(t, "cursor", piPayload(EventPostToolUse), "--reason", f.reasonFile)
	if r.stdout != "" || r.code != 0 || !strings.Contains(r.stderr, Harness+" and "+HarnessPi) {
		t.Errorf("a word no hook is built for: %+v", r)
	}
	r = f.hookUnder(t, HarnessPi, piPayload(EventPostToolUse), "--reason", f.reasonFile, "--mode", ModeJSON)
	want := reason.Render([]reason.Entry{entry(t, 0), entry(t, 1)}, 0)
	if got := additionalContext(t, r.stdout, EventPostToolUse); got != want || r.code != 0 {
		t.Errorf("a tool result under the pi word:\n%s\nwant\n%s", got, want)
	}
	if s := f.state(t); s.RefusalsDelivered != 2 || s.Deliveries != 1 {
		t.Errorf("state %+v, want two refusals delivered once", s)
	}
	if r = f.hookUnder(t, HarnessPi, piPayload(EventPostToolUse), "--reason", f.reasonFile, "--mode", ModeJSON); r != (result{}) {
		t.Errorf("a second call with nothing new: %+v", r)
	}
}
