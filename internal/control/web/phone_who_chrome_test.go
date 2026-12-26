// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A line of a run's timeline whose words are a sentence (a recording gap) is cut by an ellipsis at phone width, and then carries its words in a title: nothing in the first line
// of a row is cut short with an ellipsis and no title to read the rest from.
func TestRunTimelineSentencesAreNotClippedAtPhoneWidth(t *testing.T) {
	root := wordsFixture(t)
	events := filepath.Join(root, wordsRun, "events.jsonl")
	f, err := os.OpenFile(events, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 10, 25, 12, 1, 0, 0, time.UTC)
	if _, err := f.WriteString(line(wordsRun, "codex", 9, t0, "gap", `"what":"enforce","why":"unprivileged-tier"`)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	_, addr, _ := liveServer(t, root, 10*time.Second, 30*time.Second)
	c := placeChrome(t)
	tb := sweepTab(t, c, t.Name(), 390, 900, "light")
	c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/runs/" + wordsRun + "?t=tok123"})
	tb.until(t, "the run page", `document.readyState==='complete'&&!!document.querySelector('.run-tl .phone-who')`)
	got := tb.eval(t, `JSON.stringify([...document.querySelectorAll('.phone-who')].filter(e => e.offsetParent !== null && e.scrollWidth > e.clientWidth + 1 && !e.title).map(e => e.textContent.trim()))`)
	if got != `"[]"` {
		t.Errorf("text cut short with an ellipsis and no title to read the rest from, at 390 px: %s", got)
	}
}
