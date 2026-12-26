// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"fmt"
	"testing"
)

func TestA11yOpenersCloseWithEscapeInChrome(t *testing.T) {
	v := richAgentsView()
	p := newPhoneLess(t, v)
	for _, c := range []struct {
		name, path, opener, panel string
		width                     int
	}{
		{"runs filter sheet", "/runs", "a[data-filter-open]", "dialog.filter-sheet", 390},
		{"logs filter sheet", "/logs", "a[data-filter-open]", "dialog.filter-sheet", 390},
		{"detections filter sheet", "/detections", "a[data-filter-open]", "dialog.filter-sheet", 390},
		{"more menu", "/runs", "button[popovertarget=more-menu]", "#more-menu", 768},
	} {
		for _, theme := range []string{"light", "dark"} {
			t.Run(fmt.Sprintf("%s/%s", c.name, theme), func(t *testing.T) {
				tb := p.open(t, c.path, c.width, theme)
				defer p.close(t, tb)
				const visible = `(()=>{const e=document.querySelector(%q);return !!e&&(e.matches('dialog')?e.open:e.matches(':popover-open'))})()`
				// Tab to the opener, then press Enter, as a keyboard does.
				found := false
				for i := 0; i < 60 && !found; i++ {
					tb.press(t, "Tab")
					found = tb.eval(t, fmt.Sprintf(`document.activeElement.matches(%q)`, c.opener)) == "true"
				}
				if !found {
					t.Fatalf("Tab never reaches %s", c.opener)
				}
				tb.eval(t, `window.__opener=document.activeElement;0`)
				tb.press(t, "Enter")
				tb.until(t, "the panel opens", fmt.Sprintf(visible, c.panel))
				if tb.eval(t, fmt.Sprintf(`document.querySelector(%q).matches('[popover]')`, c.panel)) == "true" {
					tb.press(t, "Tab") // a popover follows its button in the focus order: the next stop is inside it
				}
				if tb.eval(t, fmt.Sprintf(`document.querySelector(%q).contains(document.activeElement)`, c.panel)) != "true" {
					t.Errorf("%s opened and focus stayed outside it: %s", c.name, tb.eval(t, `document.activeElement.tagName+'.'+document.activeElement.className`))
				}
				tb.press(t, "Escape")
				tb.until(t, "the panel closes", "!"+fmt.Sprintf(visible, c.panel))
				if tb.eval(t, `document.activeElement===window.__opener`) != "true" {
					t.Errorf("%s closed with Escape and focus is on %s, not on the control that opened it", c.name, tb.eval(t, `document.activeElement.tagName+'.'+document.activeElement.className+' '+(document.activeElement.textContent||'').trim().slice(0,30)`))
				}
			})
		}
	}
}
