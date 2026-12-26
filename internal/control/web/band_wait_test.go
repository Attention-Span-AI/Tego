// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
)

// A person can answer from either band. Both must show the held duration and
// whether the agent is likely still waiting before presenting those controls.
func TestAskBandWaitContext(t *testing.T) {
	s, c := f3Server(t)
	for _, path := range []string{"/", "/logs", "/no-such-page"} {
		b := do(s, "GET", path, "127.0.0.1:8484", c).Body.String()
		start := strings.Index(b, `id="ask-banner"`)
		if start < 0 {
			t.Fatalf("%s lacks band", path)
		}
		b = b[start:]
		b = b[:strings.Index(b, "</section>")]
		for _, want := range []string{"Held for 2 m 0 s", "asked at", "Codex has likely given up; Tego refuses it at 3 m"} {
			if !strings.Contains(f3Text(b), want) {
				t.Errorf("%s band lacks %q: %s", path, want, f3Text(b))
			}
		}
	}
}

// TestSharedWaitNote: a banner that lists several requests says the wait note once when every row would say the
// same, with the time of the first row, the first to change. One request, and rows whose notes differ (another
// agent's client, or one request already past its client's wait), keep their own.
func TestSharedWaitNote(t *testing.T) {
	asked := time.Date(2026, 11, 12, 15, 20, 0, 0, time.UTC)
	ask := func(run string, after time.Duration) ledgerview.Ask {
		return ledgerview.Ask{Run: run, TS: asked.Add(after)}
	}
	metas := map[string]askMeta{"any": {}, "codex": {Harness: "codex"}}
	soon := asked.Add(10 * time.Second)
	if w := sharedWait([]ledgerview.Ask{ask("any", 0)}, metas, soon); w != nil {
		t.Errorf("one request has a shared note: %+v", *w)
	}
	w := sharedWait([]ledgerview.Ask{ask("any", 0), ask("any", time.Second), ask("any", 2*time.Second)}, metas, soon)
	// The shared note is the first row's, with its time, said of a request where one row's note says "it".
	single := waitOf(metas["any"], ask("any", 0), soon)
	if !strings.Contains(single.Text+single.Late, "Tego refuses it") {
		t.Fatalf("one row's note no longer says \"Tego refuses it\": %+v", single)
	}
	if w == nil || !w.LateAt.Equal(single.LateAt) || strings.Contains(w.Text+w.Late, "Tego refuses it") || !strings.Contains(w.Text+w.Late, "Tego refuses a request") {
		t.Errorf("three rows with one note share %+v, want the first row's, said of a request: %+v", w, single)
	}
	if w := sharedWait([]ledgerview.Ask{ask("any", 0), ask("codex", 0)}, metas, soon); w != nil {
		t.Errorf("rows of two clients share a note: %+v", *w)
	}
	// The first request is past its client's wait and the second is not: their notes differ.
	if w := sharedWait([]ledgerview.Ask{ask("any", 0), ask("any", 20*time.Second)}, metas, asked.Add(harnessWait+time.Second)); w != nil {
		t.Errorf("a late row and a row still waited for share a note: %+v", *w)
	}
}
