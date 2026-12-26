// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import "testing"

// Second pass, item 5: the count of waiting requests is said by the title and the tab's chip; the queue's header says
// only the order.
func TestPhoneLessApprovalsCountSaidTwiceNotThriceInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	p.eachTheme(t, "/approvals", "approvals-count", func(t *testing.T, tb *tab) {
		if got := tb.eval(t, `(()=>{const h=document.getElementById('ap-queue-h');const w=document.createTreeWalker(h,NodeFilter.SHOW_TEXT);let n,t='';while((n=w.nextNode())){if(n.parentElement.closest('.sr'))continue;t+=n.data}return t.trim()})()`); got != `"Oldest first"` {
			t.Errorf("the queue's header says %s, want only the order", got)
		}
		if tb.eval(t, `document.getElementById('ap-queue-h').textContent.includes('Waiting requests')`) != "true" {
			t.Error("the queue lost its accessible name")
		}
	})
}
