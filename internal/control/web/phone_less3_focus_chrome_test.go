// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import "testing"

// Third pass, item 5: when an answered request leaves the page, focus goes to the next waiting request's first button
// when there is one, else to the heading of the list (or the page's title), never to <main>.
func TestPhoneLessFocusAfterAnswerInChrome(t *testing.T) {
	active := `(()=>{const e=document.activeElement;if(!e||e===document.body)return 'body';if(e.matches('main'))return 'main';const f=e.closest('form');const k=f&&f.elements.ask?f.elements.ask.value:'';return e.tagName.toLowerCase()+(k?'['+k+']':'')+(e.value?':'+e.value:'')+(e.matches('h1,h2')?':'+e.id:'')})()`
	for _, tc := range []struct {
		name, path, first, next, last string
	}{
		{"banner", "/runs", `#ask-banner button[value=approve]`, `button[ask-B]:approve`, `h1:`},
		{"queue", "/approvals", `.approval-queue .ap-row-act button[value=approve]`, `button[ask-B]:approve`, `h1:`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, theme := range []string{"light", "dark"} {
				t.Run(theme, func(t *testing.T) {
					p := phoneLessTwoShort(t)
					tb := p.open(t, tc.path, 390, theme)
					defer p.close(t, tb)
					tb.until(t, "live", `!!window.tegoLive?.steady`)
					tb.eval(t, `document.querySelector('`+tc.first+`').focus(); ''`)
					tb.press(t, "Enter")
					tb.until(t, "the first request left", `!document.querySelector('[name=ask][value=ask-7]')`)
					if got := tb.eval(t, active); got != `"`+tc.next+`"` {
						t.Errorf("after the first answer focus is %s, want the next request's first button %s", got, tc.next)
					}
					tb.press(t, "Enter")
					tb.until(t, "the last request left", `!document.querySelector('[name=ask]')`)
					if got := tb.eval(t, active); got != `"`+tc.last+`"` {
						t.Errorf("after the last answer focus is %s, want the page's title", got)
					}
					p.shot(t, tb, "focus-"+tc.name+"-"+theme)
				})
			}
		})
	}
}
