// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import "testing"

// Item 8: a refused line's page says "Refused" once, under its title; the card "What happened" does not say it again.
func TestPhoneLessRefusedBadgeOnceInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	line := "/runs/" + harmRun + "/lines/1"
	p.eachTheme(t, line, "line", func(t *testing.T, tb *tab) {
		if got := tb.eval(t, `(()=>{const w=document.querySelector('.ev-lede .b')?.textContent.trim();return [w,[...document.querySelectorAll('.event-page .b')].filter(e=>e.checkVisibility()&&e.textContent.trim()===w).length].join(':')})()`); got != `"Refused:1"` {
			t.Errorf("the verdict badge (word:times) is %s, want Refused:1", got)
		}
	})
	for _, w := range []int{768, 1280} {
		tb := p.open(t, line, w, "light")
		if got := tb.eval(t, `[...document.querySelectorAll('.event-page .b')].filter(e=>e.checkVisibility()&&e.textContent.trim()==='Refused').length`); got != "1" {
			t.Errorf("at %d px the Refused badge is on the page %s times, want 1", w, got)
		}
		p.close(t, tb)
	}
}
