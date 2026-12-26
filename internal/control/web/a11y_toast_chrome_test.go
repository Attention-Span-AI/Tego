// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// A screen reader announces a message put into a live region it already knows. A region made in the same moment as its
// first message is often not read, and the toast is the only word an in-place answer ("Allowed", "Not done: ...")
// gives (WCAG 4.1.3). So the polite region is in the page at load, empty, and the first toast goes into it.

import (
	"fmt"
	"testing"
)

func TestA11yToastRegionExistsBeforeTheFirstToastInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	for _, path := range []string{"/approvals", "/runs", "/logs", "/runs/" + harmRun} {
		for _, w := range []int{390, 1280} {
			t.Run(fmt.Sprintf("%s/%d", path, w), func(t *testing.T) {
				tb := p.open(t, path, w, "light")
				defer p.close(t, tb)
				if got := tb.eval(t, `(()=>{const b=document.getElementById('toasts');return !!b&&b.getAttribute('aria-live')==='polite'&&b.getAttribute('role')==='status'&&b.children.length===0})()`); got != "true" {
					t.Error("the page has no empty polite #toasts region at load: the first toast makes it and may not be read")
				}
				tb.eval(t, `window.tegoLive.toast({ok:false,text:'Not done: a probe.'}),0`)
				if got := tb.eval(t, `document.querySelectorAll('#toasts').length+' '+document.querySelectorAll('#toasts .toast').length`); got != `"1 1"` {
					t.Errorf("after one toast there are (regions, toasts) %s, want one of each", got)
				}
			})
		}
	}
}
