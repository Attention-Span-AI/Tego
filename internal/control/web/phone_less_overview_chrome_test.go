// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import "testing"

// Second pass, item 2: on a phone the Overview's banner already offers the waiting request and leads where its Details
// leads, so the title is not followed by a second "Review request" link to the same place.
func TestPhoneLessOverviewHasOneWayToTheRequestInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	p.eachTheme(t, "/", "overview", func(t *testing.T, tb *tab) {
		if tb.eval(t, `!!document.getElementById('ask-banner')&&document.getElementById('ask-banner').checkVisibility()`) != "true" {
			t.Fatal("no banner on the Overview")
		}
		if got := tb.eval(t, `[...document.querySelectorAll('.overview-page .head a')].filter(e=>e.checkVisibility()&&/request/i.test(e.textContent)).map(e=>e.textContent.trim()+' '+e.getAttribute('href')).join('; ')`); got != `""` {
			t.Errorf("the title's block links to the waiting request again: %s", got)
		}
	})
}
