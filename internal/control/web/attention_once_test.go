// SPDX-License-Identifier: Apache-2.0

package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// askingFixture writes one live run with n requests waiting.
func askingFixture(t *testing.T, n int) string {
	t.Helper()
	root := t.TempDir()
	t0 := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	lines := []string{line(harmRun, "demo-harm", 0, t0, "run_start", `"tier":"landlock","command":["sh","agent.sh"]`)}
	for i := range n {
		id := "ask-" + string(rune('1'+i))
		lines = append(lines, line(harmRun, "demo-harm", 1+2*i, t0.Add(time.Duration(1+2*i)*time.Second), "net",
			`"verdict":"ask","rule":"net.ask[example.com]","proto":"tcp","dst":"93.184.216.34:443","host":"example.com"`),
			line(harmRun, "demo-harm", 2+2*i, t0.Add(time.Duration(2+2*i)*time.Second), "ask", `"ask_id":"`+id+`","hold":"net"`))
	}
	if err := os.MkdirAll(filepath.Join(root, harmRun), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, harmRun, "events.jsonl"), []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	markLive(t, root, harmRun)
	return root
}

// TestAWaitingRequestIsShownOnceInFull: the one request that waits for a person is the banner at the top of the
// Overview and of its run's page. The headline says "1 request needs you" and no line repeats the request with a link.
// With several waiting, that line stays.
func TestAWaitingRequestIsShownOnceInFull(t *testing.T) {
	for _, tc := range []struct {
		name     string
		asks     int
		wantLine bool
	}{{"one request", 1, false}, {"two requests", 2, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServer(t, askingFixture(t, tc.asks))
			c := login(t, s)
			for _, path := range []string{"/", "/runs/" + harmRun} {
				b := get(t, s, c, path)
				if got := strings.Contains(b, `data-attention="waiting"`); got != tc.wantLine {
					t.Errorf("%s: the waiting line is shown: %v, want %v", path, got, tc.wantLine)
				}
				if !strings.Contains(b, `id="ask-banner"`) {
					t.Errorf("%s: no banner with the request", path)
				}
			}
		})
	}
}

// TestNothingNeedsYouIsNotSaidAboveAnUncheckedRecord: when the record could not be checked, that line is the headline,
// and with a request waiting it follows the request, never the all-clear.
// endedFixture writes one clean ended run and nothing else: a ledger with no chain anchor, whose record cannot be checked.
func endedFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t0 := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	if err := os.MkdirAll(filepath.Join(root, cleanRun), 0o755); err != nil {
		t.Fatal(err)
	}
	body := line(cleanRun, "demo-clean", 0, t0, "run_start", `"tier":"landlock","command":["true"]`) +
		line(cleanRun, "demo-clean", 1, t0.Add(time.Second), "run_end", `"reason":"exit","exit_code":0`)
	if err := os.WriteFile(filepath.Join(root, cleanRun, "events.jsonl"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestNothingNeedsYouIsNotSaidAboveAnUncheckedRecord: when the record could not be checked, that line is the headline,
// and with a request waiting it follows the request, never the all-clear.
func TestNothingNeedsYouIsNotSaidAboveAnUncheckedRecord(t *testing.T) {
	s := newServer(t, endedFixture(t))
	b := get(t, s, login(t, s), "/")
	if !strings.Contains(b, "Record not checked") || strings.Contains(b, "Nothing needs you") {
		t.Error("an unchecked record is under the all-clear headline, or its line is missing")
	}

	s = newServer(t, fixture(t)) // a request waiting, and the record not checked
	ov := get(t, s, login(t, s), "/")
	head := ov[strings.Index(ov, `data-live="r-ov-head"`):]
	head = head[:strings.Index(head, `data-live="r-ov-tiles"`)]
	waiting, unchecked := strings.Index(head, "1 request needs you"), strings.Index(head, `data-attention="unchecked"`)
	if waiting < 0 || unchecked < 0 || waiting > unchecked || strings.Contains(head, "Nothing needs you") {
		t.Errorf("the line that needs the person comes first: waiting at %d, unchecked at %d:\n%s", waiting, unchecked, head)
	}
}
