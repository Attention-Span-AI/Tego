// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import "testing"

// Item 5: a page's title is the first thing of its content. "Show the guide again" is one of the page's actions, below
// the title, never above it (More and This machine).
func TestPhoneLessGuideButtonIsBelowTheTitleInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	for _, pg := range []struct{ name, path string }{{"more", "/more"}, {"machine", "/machine"}} {
		t.Run(pg.name, func(t *testing.T) {
			p.eachTheme(t, pg.path, "guide-"+pg.name, func(t *testing.T, tb *tab) {
				if tb.eval(t, `(()=>{const h=document.querySelector('main h1'),b=[...document.querySelectorAll('main button')].find(e=>e.textContent.trim()==='Show the guide again');return !!h&&!!b&&b.checkVisibility()&&b.getBoundingClientRect().top>=h.getBoundingClientRect().bottom})()`) != "true" {
					t.Error("the button 'Show the guide again' is not below the page's title")
				}
				if tb.eval(t, `(()=>{const m=document.querySelector('main'),h=m.querySelector('h1'),c=[...m.querySelectorAll('a[href],button,input,select,summary')].filter(e=>e.checkVisibility()&&!e.closest('#ask-banner,.banner'))[0];return !!c&&!!(h.compareDocumentPosition(c)&Node.DOCUMENT_POSITION_FOLLOWING)})()`) != "true" {
					t.Error("a control stands before the page's title")
				}
				if tb.eval(t, `(()=>{const b=[...document.querySelectorAll('main button')].find(e=>e.textContent.trim()==='Show the guide again');return b.getBoundingClientRect().height>=44})()`) != "true" {
					t.Error("the button is under 44 px high")
				}
			})
		})
	}
}
