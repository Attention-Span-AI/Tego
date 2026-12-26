// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"fmt"
	"testing"
)

// Second pass, item 1: on a run's page, and on its line, refused, processes and receipt pages, the banner offers THIS
// run's oldest waiting request when it has one, never another agent's, and the run's own "request needs you" card
// is not shown beside it (the banner is that request). A run with none keeps the machine's oldest in the banner.
func TestPhoneLessRunPageBannerIsItsOwnRequestInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	for _, pg := range []struct{ name, path, run string }{
		{"run", "/runs/" + harmRun, harmRun},
		{"run refused", "/runs/" + harmRun + "/refusals", harmRun},
		{"run processes", "/runs/" + harmRun + "/processes", harmRun},
		{"run receipt", "/runs/" + harmRun + "/receipt", harmRun},
		{"line", "/runs/" + harmRun + "/lines/1", harmRun},
		{"other run", "/runs/" + secondRequestRun, secondRequestRun},
		{"run without a request", "/runs/" + cleanRun, secondRequestRun},
	} {
		check := func(t *testing.T, tb *tab) {
			got := tb.eval(t, `(()=>{const b=document.getElementById('ask-banner');if(!b)return 'no banner';const a=[...b.querySelectorAll('a[href*="/approvals?"],form input[name=run]')].map(e=>e.value||new URL(e.href).searchParams.get('run'));const card=[...document.querySelectorAll('main .verdict,main .vt')].filter(e=>e.checkVisibility()&&/needs you/.test(e.textContent)).length;return [...new Set(a)].join(',')+'|card='+card})()`)
			want := fmt.Sprintf(`"%s|card=0"`, pg.run)
			if got != want {
				t.Errorf("banner's run and run-card count are %s, want %s", got, want)
			}
		}
		t.Run(pg.name, func(t *testing.T) { p.eachTheme(t, pg.path, "runask-"+pg.name, check) })
	}
	tb := p.open(t, "/runs/"+harmRun, 1280, "light")
	defer p.close(t, tb)
	if got := tb.eval(t, `[...document.querySelectorAll('#ask-banner form input[name=run]')].map(e=>e.value).join(',')`); got != `"`+harmRun+`"` {
		t.Errorf("at 1280 px the banner's run is %s, want %s", got, harmRun)
	}
}
