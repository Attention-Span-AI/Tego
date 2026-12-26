// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// The sentence under the record card on the Overview ("Some runs do not record refused reads...") starts where the
// card's own words start, at every width: it does not touch the card's border. The card's own words are its first
// part: its title, or its reason when the page's heading already says the record's state and the card has no title.
func TestOverviewRecordNoteIsPaddedLikeTheCardInChrome(t *testing.T) {
	root := wordsFixture(t)
	events := filepath.Join(root, wordsRun, "events.jsonl")
	b, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	// The run was at tier landlock with reason.reads off: its refused reads leave no line, which the Overview says.
	b = bytes.Replace(b, []byte(`"tier":"landlock",`), []byte(`"tier":"landlock","reads_notified":{"notified":false,"why":"reason-off"},`), 1)
	if err := os.WriteFile(events, b, 0o644); err != nil {
		t.Fatal(err)
	}
	_, addr, _ := liveServer(t, root, 10*time.Second, 30*time.Second)
	c := placeChrome(t)
	for _, w := range []int{1280, 390} {
		t.Run(strconv.Itoa(w), func(t *testing.T) {
			tb := sweepTab(t, c, t.Name(), w, 900, "light")
			c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/?t=tok123"})
			tb.until(t, "the overview", `document.readyState==='complete'&&!!document.querySelector('.overview-summary .record-seal .record-copy > :first-child')`)
			got := tb.eval(t, `(function(){var card=document.querySelector('.overview-summary'),h=card.querySelector('.record-seal .record-copy > :first-child'),n=[...card.querySelectorAll(':scope > p')].find(p=>p.textContent.includes('refused reads'));if(!n)return 'no note';var c=card.getBoundingClientRect(),hr=h.getBoundingClientRect(),r=document.createRange();r.selectNodeContents(n);var nr=r.getBoundingClientRect();return JSON.stringify({fromBorder:Math.round(nr.left-c.left),fromHeading:Math.round(nr.left-hr.left)})})()`)
			if got == `"no note"` {
				t.Fatal("the fixture's Overview has no note under the record card")
			}
			if got != `"{\"fromBorder\":26,\"fromHeading\":0}"` && got != `"{\"fromBorder\":18,\"fromHeading\":0}"` {
				// the heading sits after the card's border, the seal's bar and the seal's padding; the note starts at the same column
				t.Errorf("the note's left edge differs from the heading's: %s", got)
			}
		})
	}
}
