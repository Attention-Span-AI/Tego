// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
)

// TestAProgramsLineSaysAllowedToStart: Tego decides whether a program may start, and the record holds no exit status
// for a command, so an allowed program's line says "Allowed to start", never "Allowed" alone, which reads as "it
// worked" next to a command the program itself then failed. Every view of a line takes the word from lineVerdict: the
// run's timeline, the line page, "Around it" and Logs. Other kinds keep "Allowed", and the Glossary says what the
// words mean.
func TestAProgramsLineSaysAllowedToStart(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		e    ledgerview.Event
		word string
	}{
		{ledgerview.Event{Kind: "exec", Verdict: "allow"}, "Allowed to start"},
		{ledgerview.Event{Kind: "fs", Verdict: "allow"}, "Allowed"},
		{ledgerview.Event{Kind: "net", Verdict: "allow"}, "Allowed"},
		{ledgerview.Event{Kind: "exec", Verdict: "observed"}, "Observed"},
	} {
		if class, icon, word := lineVerdict(c.e); word != c.word || class != "allowed" && c.e.Verdict == "allow" || icon == "" {
			t.Errorf("%s %s: %s %s %q, want %q", c.e.Kind, c.e.Verdict, class, icon, word, c.word)
		}
	}
	s, c, _, _ := detailServer(t)
	page := do(s, "GET", "/runs/"+detailRun+"/lines/2", "127.0.0.1:8484", c).Body.String()
	if !strings.Contains(page, "Allowed to start") {
		t.Errorf("the line page of an allowed program does not say Allowed to start")
	}
	// Around it, on the page of the connection (#4), lists the two git lines before it.
	around := do(s, "GET", "/runs/"+detailRun+"/lines/4", "127.0.0.1:8484", c).Body.String()
	if i := strings.Index(around, `<ul class="ev-ctx">`); i < 0 || !strings.Contains(around[i:i+strings.Index(around[i:], "</ul>")], "Allowed to start") {
		t.Errorf("Around it does not say Allowed to start on the git lines")
	}
	if logs := get(t, s, c, "/logs?kind=exec"); !strings.Contains(logs, "Allowed to start") {
		t.Errorf("Logs does not say Allowed to start on a program's line")
	}
	g := get(t, s, c, "/glossary")
	for _, want := range []string{`id="allowed-to-start"`, "<dt>Allowed to start</dt>",
		"Tego decides whether a program may start; whether it then succeeded is the program&#39;s own result, which the record does not hold."} {
		if !strings.Contains(g, want) {
			t.Errorf("the Glossary lacks %q", want)
		}
	}
}
