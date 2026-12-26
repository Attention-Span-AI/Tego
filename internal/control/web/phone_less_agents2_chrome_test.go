// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"encoding/json"
	"testing"
)

// Second pass, item 6: the Agents list's card does not repeat the page's title as its own header: it names what the
// list is and keeps its counts.
func TestPhoneLessAgentsListHeaderIsNotTheTitleInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	p.eachTheme(t, "/agents", "agents-list", func(t *testing.T, tb *tab) {
		var got string
		_ = json.Unmarshal([]byte(tb.eval(t, `(()=>{const t=document.querySelector('main h1').textContent.trim(),h=document.getElementById('h-ag-list'),c=h.parentElement.querySelector('.soft');return [t,h.textContent.trim(),c.textContent.replace(/\s+/g,' ').trim()].join('|')})()`)), &got)
		if got != "Agents|Recorded and seen|1 recorded run · 2 seen by scan" {
			t.Errorf("title|header|counts are %q", got)
		}
	})
}
