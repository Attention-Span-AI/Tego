// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import "testing"

// Third pass, item 6: the hour links of "Refusals by hour" are 44 px high on a phone, and the More popover's list has a name.
func TestPhoneLessHourLinksAndMoreMenuInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	p.eachTheme(t, "/refusals", "hours", func(t *testing.T, tb *tab) {
		if got := tb.eval(t, `[...document.querySelectorAll('a.hr-when')].filter(e=>e.checkVisibility()&&e.getBoundingClientRect().height<43.9).map(e=>e.textContent.trim()+' '+Math.round(e.getBoundingClientRect().height)).join('; ')`); got != `""` {
			t.Errorf("hour links under 44 px: %s", got)
		}
		if tb.eval(t, `document.querySelectorAll('a.hr-when').length>0`) != "true" {
			t.Error("the page has no hour links to measure")
		}
		if tb.eval(t, `(()=>{const m=document.getElementById('more-menu');return !!m&&m.matches('ul')&&(m.getAttribute('aria-label')||'').trim()==='More destinations'})()`) != "true" {
			t.Error("the More popover's list has no name")
		}
	})
}
