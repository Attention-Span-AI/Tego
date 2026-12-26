// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import "testing"

// Item 6: the More page lists only what the bottom bar does not show.
func TestPhoneLessMoreListsOnlyWhatTheBarLacksInChrome(t *testing.T) {
	for _, dash := range []struct {
		name string
		cfg  Config
	}{{"with the Agents list", Config{Agents: holdAgents(richAgentsView())}}, {"bare", Config{}}} {
		p := newPhoneLessWith(t, dash.cfg)
		t.Run(dash.name, func(t *testing.T) {
			p.eachTheme(t, "/more", "more-"+map[string]string{"with the Agents list": "agents", "bare": "bare"}[dash.name], func(t *testing.T, tb *tab) {
				if got := tb.eval(t, `(()=>{const bar=[...document.querySelectorAll('nav.side .nav > li')].filter(e=>e.getBoundingClientRect().width>0).map(e=>e.querySelector('.lbl')?.textContent.trim()),page=[...document.querySelectorAll('main nav.more-page a')].filter(e=>e.checkVisibility()).map(e=>e.textContent.trim());return page.filter(x=>bar.includes(x)).join(',')+'|'+page.length})()`); got[:2] != `"|` {
					t.Errorf("More repeats entries of the bottom bar: %s", got)
				}
				if tb.eval(t, `[...document.querySelectorAll('main nav.more-page a')].filter(e=>e.checkVisibility()).length>=6`) != "true" {
					t.Error("More lost destinations the bar does not have")
				}
			})
		})
	}
}
