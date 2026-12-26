// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"strings"
	"testing"
	"time"
)

// Third pass, item 4: the polite announcement of a new request says whose it is and for what, as the banner's words
// (cut as the banner cuts a long target), once per request and not again on a refresh.
func TestPhoneLessNewRequestIsAnnouncedByNameInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	tb := p.open(t, "/runs", 390, "light")
	defer p.close(t, tb)
	tb.until(t, "live", `!!window.tegoLive?.steady`)
	if tb.eval(t, `document.getElementById('ask-say').textContent`) != `""` {
		t.Fatal("the requests there at load were announced")
	}
	tb.eval(t, `window.said=[];new MutationObserver(()=>{const x=document.getElementById('ask-say').textContent;if(x)window.said.push(x)}).observe(document.getElementById('ask-say'),{childList:true,characterData:true,subtree:true});''`)
	appendLine(t, p.root, harmRun, line(harmRun, "demo-harm", 20, time.Now(), "ask", `"ask_id":"ask-new","hold":"net","op":"connect","target":"later.example:443"`))
	tb.until(t, "announced", `window.said.length===1`)
	if got := tb.eval(t, `window.said[0]`); got != `"A new request is waiting for you: demo-harm wants to connect to later.example:443."` {
		t.Errorf("the announcement is %s", got)
	}
	tb.eval(t, `document.dispatchEvent(new CustomEvent('tego:merged')); ''`)
	long := "/home/dana/projects/storefront-web/" + strings.Repeat("deeper/", 14) + "Navigation.tsx"
	appendLine(t, p.root, harmRun, line(harmRun, "demo-harm", 21, time.Now(), "ask", `"ask_id":"ask-long","hold":"fs","op":"open","target":"`+long+`"`))
	tb.until(t, "second announced", `window.said.length===2`)
	if tb.eval(t, `window.said.length===2&&window.said[1].includes('…')&&window.said[1].includes('Navigation.tsx')&&window.said[1].length<130&&!window.said[1].includes('deeper/deeper/deeper/deeper/deeper/deeper')`) != "true" {
		t.Errorf("the long request is announced as %s", tb.eval(t, `window.said[1]`))
	}
}
