// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"fmt"
	"testing"
	"time"
)

// TestRequestShownOnceInChrome: the one request that waits for a person has one visible Allow once, in the banner at the
// top of the Overview and of its run's page, and no line of the page repeats it with a link of its own. With nothing
// waiting and the record not checked, the headline names the record. TEGO_CHROME_SHOTS saves each page, phone and
// laptop width, light and dark.
func TestRequestShownOnceInChrome(t *testing.T) {
	c := placeChrome(t)
	_, waiting, _ := liveServer(t, fixture(t), 10*time.Second, 30*time.Second)
	_, unchecked, _ := liveServer(t, endedFixture(t), 10*time.Second, 30*time.Second)
	for _, w := range []int{1440, 390} {
		for _, scheme := range []string{"light", "dark"} {
			for _, pg := range []struct {
				name, addr, path, repeats string
				answers                   int
			}{
				{"overview", waiting, "/", `main [data-attention="waiting"]`, 1},
				{"run", waiting, "/runs/" + harmRun, `main [data-attention="waiting"]`, 1},
				{"unchecked", unchecked, "/", `main [data-attention="waiting"]`, 0},
			} {
				t.Run(fmt.Sprintf("%s/%d/%s", pg.name, w, scheme), func(t *testing.T) {
					tb := sweepTab(t, c, t.Name(), w, 900, scheme)
					defer c.closeTarget(t, tb.target)
					c.call(t, tb.session, "Page.navigate", map[string]any{"url": a1URL(pg.addr, pg.path)})
					arrive(t, tb, pg.name, `!!document.querySelector('main h1, main h2')`)
					shown := tb.eval(t, `Array.from(document.querySelectorAll(`+fmt.Sprintf("%q", pg.repeats)+`)).filter(e=>e.checkVisibility()).length`)
					if shown != "0" {
						t.Errorf("%s repeats the waiting request: %s elements match %s", pg.name, shown, pg.repeats)
					}
					if got := tb.eval(t, `Array.from(document.querySelectorAll('form[action="/approvals/answer"] button[value=approve]')).filter(e=>e.checkVisibility()).length`); got != fmt.Sprint(pg.answers) {
						t.Errorf("%s shows %s Allow once buttons, want %d", pg.name, got, pg.answers)
					}
					if pg.name == "unchecked" {
						if tb.eval(t, `document.querySelector('main h1').textContent`) != `"Record not checked"` {
							t.Error("the headline over an unchecked record is not the record's")
						}
						if tb.eval(t, `!document.querySelector('.overview-summary .record-copy strong') && !!document.querySelector('.overview-summary .record-failure-details summary')?.checkVisibility()`) != "true" {
							t.Error("under the record's headline the card repeats the state as its title, or does not start with its reason")
						}
					}
					pageChecks(t, tb, pg.name, w, fmt.Sprintf("dash-%s-request-%d-%s", pg.name, w, scheme), "")
				})
			}
		}
	}
}
