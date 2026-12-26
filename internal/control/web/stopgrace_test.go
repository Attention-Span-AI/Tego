// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/liveblock"
)

// graceFixture is a live run whose run_start records its stop_grace (graceJSON, "" for a ledger that does not), and
// that its launcher paused or failed to pause (why).
func graceFixture(t *testing.T, graceJSON, why string) string {
	t.Helper()
	root := t.TempDir()
	t0 := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	start := `"tier":"landlock","command":["sh","agent.sh"]` + graceJSON
	lines := []string{
		line(harmRun, "demo-harm", 0, t0, "run_start", start),
		line(harmRun, "demo-harm", 1, t0.Add(time.Second), "gap", `"what":"enforce","why":"`+why+`","live_control":{"op":"pause","by":"uid:1000 pid:9 dashboard","serial":1,"at":"2026-10-25T12:00:00Z"}`),
	}
	if err := os.MkdirAll(filepath.Join(root, harmRun), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, harmRun, "events.jsonl"), []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	markLive(t, root, harmRun)
	if err := liveblock.MarkControl(filepath.Join(root, harmRun)); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestPausedRunPageNamesTheRunsOwnStopGrace: the page names the grace the launcher will keep, from the run's own
// run_start (stop_grace), not "10 s by default" whatever the machine's setting; a ledger that does not record it keeps
// the default's words. The failed-pause banner's back-off cap is the launcher's own constant.
func TestPausedRunPageNamesTheRunsOwnStopGrace(t *testing.T) {
	for _, tc := range []struct {
		name, grace, why, want, notWant string
	}{
		{"set, frozen", `,"stop_grace":"25s"`, "run-paused", "Stop run still ends it (within the stop grace, 25 s).", "10 s by default"},
		{"set, resume failed", `,"stop_grace":"1m30s"`, "resume-failed", "Stop run still ends it (within the stop grace, 1 m 30 s).", "10 s by default"},
		{"not recorded", ``, "run-paused", "Stop run still ends it (within the stop grace, 10 s by default).", "stop grace, 25 s"},
		{"unreadable", `,"stop_grace":"soon"`, "run-paused", "Stop run still ends it (within the stop grace, 10 s by default).", "stop grace, soon"},
		{"failed pause", `,"stop_grace":"25s"`, "pause-failed", "Tego keeps trying, at most " + human(liveblock.PauseRetryMax) + " apart, until it takes", "10 s by default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServer(t, graceFixture(t, tc.grace, tc.why))
			body := f3Text(get(t, s, login(t, s), "/runs/"+harmRun))
			if !strings.Contains(body, tc.want) || strings.Contains(body, tc.notWant) {
				t.Errorf("want %q and not %q in:\n%s", tc.want, tc.notWant, body[max(strings.Index(body, "banner-"), 0):])
			}
		})
	}
}

// TestStopGraceWords: the grace in the design's words, the default's words for what the record does not say.
func TestStopGraceWords(t *testing.T) {
	for in, want := range map[string]string{"": "10 s by default", "10s": "10 s", "2m": "2 m 0 s", "0s": "10 s by default", "-5s": "10 s by default", "x": "10 s by default"} {
		if got := stopGraceWords(in); got != want {
			t.Errorf("stopGraceWords(%q) = %q, want %q", in, got, want)
		}
	}
}
