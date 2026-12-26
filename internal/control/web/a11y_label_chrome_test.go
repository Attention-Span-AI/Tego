// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// A control that has an aria-label must still be named by the words it shows, so that a person who speaks "click
// demo-harm 8" or searches a list of links by what they see finds it (WCAG 2.5.3 Label in Name). Characters that are
// not letters or digits (arrows, a bare "?") are not words and are left out of the comparison.

import (
	"encoding/json"
	"fmt"
	"testing"
)

const labelInNameProbe = `JSON.stringify([...document.querySelectorAll('a[aria-label],button[aria-label],summary[aria-label],[role=button][aria-label]')].filter(e=>e.checkVisibility()&&!e.closest('.sr')).map(e=>{
 const norm=s=>s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu,' ').trim();
 const clone=e.cloneNode(true);clone.querySelectorAll('.sr,[aria-hidden=true],svg').forEach(x=>x.remove());e.querySelectorAll('.ab-count').forEach(c=>{if(!c.checkVisibility()){const i=[...e.querySelectorAll('.ab-count')].indexOf(c);clone.querySelectorAll('.ab-count')[i]?.remove()}});
 const shown=norm(clone.innerText||clone.textContent||'');const name=norm(e.getAttribute('aria-label'));
 if(shown.replace(/ /g,'').length<2||name.includes(shown))return null;
 return e.tagName.toLowerCase()+'.'+e.className+' shows "'+shown+'" named "'+e.getAttribute('aria-label').slice(0,80)+'"'}).filter(Boolean))`

func TestA11yLabelContainsVisibleTextInChrome(t *testing.T) {
	v := richAgentsView()
	v.DiscoveryNotice, v.DiscoveryTruncated = "", false
	p := newPhoneLess(t, v)
	for _, pg := range phoneWalkPages(v) {
		for _, w := range []int{390, 1280} {
			t.Run(fmt.Sprintf("%s/%d", pg.name, w), func(t *testing.T) {
				tb := p.open(t, pg.path, w, "light")
				defer p.close(t, tb)
				var enc string
				if err := json.Unmarshal([]byte(tb.eval(t, labelInNameProbe)), &enc); err != nil {
					t.Fatal(err)
				}
				var bad []string
				if err := json.Unmarshal([]byte(enc), &bad); err != nil {
					t.Fatal(err)
				}
				for _, b := range bad {
					t.Errorf("a control's name does not hold the words it shows: %s", b)
				}
			})
		}
	}
}
