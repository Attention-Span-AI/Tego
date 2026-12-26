// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"reflect"
	"testing"
)

// Second pass, item 3: a line's page keeps the space under its title that the other pages keep (8 px) before the
// verdict badge, and its two neighbour buttons say what they are: Previous and Next, 44 px high, the line's number in
// the accessible name and the title.
func TestPhoneLessLinePageTitleAndNeighboursInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	line := "/runs/" + harmRun + "/lines/1"
	check := func(t *testing.T, tb *tab) {
		if tb.eval(t, `(()=>{const h=document.querySelector('main h1'),b=document.querySelector('.ev-lede .b');return b.getBoundingClientRect().top-h.getBoundingClientRect().bottom>=8})()`) != "true" {
			t.Error("the badge is under 8 px below the title")
		}
		var nav [][]any
		if err := jsonUnquote(tb.eval(t, `JSON.stringify([...document.querySelectorAll('.ev-nav a')].map(a=>[a.textContent.trim(),a.getAttribute('aria-label'),a.title,Math.round(a.getBoundingClientRect().height)]))`), &nav); err != nil {
			t.Fatal(err)
		}
		want := [][]any{{"← Previous", "Previous line, #0", "The line before this one, #0", 44.0}, {"Next →", "Next line, #2", "The line after this one, #2", 44.0}}
		if !reflect.DeepEqual(nav, want) {
			t.Errorf("neighbour buttons are %v, want %v", nav, want)
		}
	}
	p.eachTheme(t, line, "line", func(t *testing.T, tb *tab) { check(t, tb) })
	for _, w := range []int{768, 1280} {
		tb := p.open(t, line, w, "light")
		if got := tb.eval(t, `(()=>{const h=document.querySelector('main h1'),b=document.querySelector('.ev-lede .b');return Math.round(b.getBoundingClientRect().top-h.getBoundingClientRect().bottom)>=8})()`); got != "true" {
			t.Errorf("at %d px the badge is under 8 px below the title", w)
		}
		p.close(t, tb)
	}
}
