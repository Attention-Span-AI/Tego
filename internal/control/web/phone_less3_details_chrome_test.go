// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import "testing"

// Third pass, item 3 (WCAG 2.5.3): the banner's "Details (2)" link is named with the words it shows, count included.
func TestPhoneLessDetailsNameHasItsCountInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	for _, w := range []int{1280, 390} {
		tb := p.open(t, "/runs", w, "light")
		got := tb.eval(t, `(()=>{const a=document.querySelector('#ask-banner .ab-act a'),c=a.querySelector('.ab-count'),norm=s=>s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu,' ').trim(),shown=norm(a.innerText||a.textContent),name=norm(a.getAttribute('aria-label'));return [c&&c.checkVisibility(),name.includes(shown),name.startsWith('details 2 '),a.getAttribute('aria-label').includes(', 2 waiting')].join(',')})()`)
		want := `"true,true,true,true"`
		if w == 390 {
			want = `"false,true,true,true"` // the phone hides the count's words; the name keeps it
		}
		if got != want {
			t.Errorf("at %d px (count shown, name has the shown words, starts with Details 2, keeps ', 2 waiting') %s, want %s", w, got, want)
		}
		p.close(t, tb)
	}
}
