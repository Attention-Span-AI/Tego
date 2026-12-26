// SPDX-License-Identifier: AGPL-3.0-only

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
// With several waiting, the Overview's banner lists them and links to all of them, so its line still goes; a run's
// page shows only the first in its banner and keeps the line.
func TestAWaitingRequestIsShownOnceInFull(t *testing.T) {
	for _, tc := range []struct {
		name    string
		asks    int
		runLine bool
	}{{"one request", 1, false}, {"two requests", 2, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServer(t, askingFixture(t, tc.asks))
			c := login(t, s)
			for path, wantLine := range map[string]bool{"/": false, "/runs/" + harmRun: tc.runLine} {
				b := get(t, s, c, path)
				if got := strings.Contains(b, `data-attention="waiting"`); got != wantLine {
					t.Errorf("%s: the waiting line is shown: %v, want %v", path, got, wantLine)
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

// TestNothingNeedsYouIsNotSaidAboveAnUncheckedRecord: when the record could not be checked, that is the headline,
// never the all-clear, and with a request waiting the headline is the request's and the record's state follows it.
func TestNothingNeedsYouIsNotSaidAboveAnUncheckedRecord(t *testing.T) {
	s := newServer(t, endedFixture(t))
	b := get(t, s, login(t, s), "/")
	if !strings.Contains(b, "<h1>Record not checked</h1>") || strings.Contains(b, "Nothing needs you") {
		t.Error("an unchecked record is under the all-clear headline, or its headline is missing")
	}

	s = newServer(t, fixture(t)) // a request waiting, and the record not checked
	ov := get(t, s, login(t, s), "/")
	waiting, unchecked := strings.Index(ov, "<h1>1 request needs you</h1>"), strings.Index(ov, "Record not checked")
	if waiting < 0 || unchecked < 0 || waiting > unchecked || strings.Contains(ov, "Nothing needs you") {
		t.Errorf("the request is the headline and the record's state follows it: headline at %d, state at %d", waiting, unchecked)
	}
}

// noneEndedFixture writes one run that has started and not ended, and marks it live: runs exist and none has ended,
// so nothing can be checked yet.
func noneEndedFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t0 := time.Date(2026, 11, 12, 15, 0, 0, 0, time.UTC)
	if err := os.MkdirAll(filepath.Join(root, cleanRun), 0o755); err != nil {
		t.Fatal(err)
	}
	body := line(cleanRun, "demo-clean", 0, t0, "run_start", `"tier":"landlock","command":["sleep","600"]`)
	if err := os.WriteFile(filepath.Join(root, cleanRun, "events.jsonl"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	markLive(t, root, cleanRun)
	return root
}

// TestUncheckedRecordIsSaidOnceInItsCard: the record's state is said once in the pair of the page's heading and the
// record card under it, and never under an all-clear. With nothing waiting the heading says it and the card starts
// with its reason, without the state as a title. With a request waiting the heading counts the request and the card
// keeps its title. With no record yet there is nothing unchecked: the all-clear stands over "No record yet". And
// with runs of which none has ended nothing can be checked yet: that is no unchecked record, the card's title says
// "No ended run to check yet" and the all-clear may stand over it.
func TestUncheckedRecordIsSaidOnceInItsCard(t *testing.T) {
	const title = "<strong>Record not checked</strong>"
	for _, tc := range []struct {
		name, root, heading string
		titles              int
		reason              bool
	}{
		{"not checked, nothing waiting", endedFixture(t), "Record not checked", 0, true},
		{"not checked, a request waiting", fixture(t), "1 request needs you", 1, true},
		{"no record yet", t.TempDir(), "Nothing needs you", 0, false},
		{"runs, none ended", noneEndedFixture(t), "Nothing needs you", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServer(t, tc.root)
			b := get(t, s, login(t, s), "/")
			if !strings.Contains(b, "<h1>"+tc.heading+"</h1>") {
				t.Errorf("the heading is not %q", tc.heading)
			}
			if got := strings.Count(b, title); got != tc.titles {
				t.Errorf("the record card says the state as its title %d times, want %d", got, tc.titles)
			}
			if got := strings.Contains(b, "Why not checked"); got != tc.reason {
				t.Errorf("the card gives its reason: %v, want %v", got, tc.reason)
			}
			said := strings.Count(b, "<h1>Record not checked</h1>") + strings.Count(b, title)
			if tc.reason && said != 1 {
				t.Errorf("the heading and the card's title say the record's state %d times between them, want once", said)
			}
			if strings.Contains(b, "<h1>Nothing needs you</h1>") && (strings.Contains(b, "Record not checked") || strings.Contains(b, "Why not checked")) {
				t.Error("the all-clear stands over a record that was not checked")
			}
			if yet := strings.Contains(b, "No ended run to check yet"); yet != (tc.name == "runs, none ended") {
				t.Errorf("the card says that no ended run can be checked yet: %v", yet)
			}
			if strings.Contains(b, "No ended run to check yet") && strings.Contains(b, "Record not checked") {
				t.Error("a ledger with no ended run is called a record that was not checked")
			}
			if strings.Contains(b, `data-attention="unchecked"`) {
				t.Error("a line between the heading and the card repeats the record's state")
			}
		})
	}
}
