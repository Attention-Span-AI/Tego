// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The lift confirmation of an exec entry whose store wrapper starts other programs lists every file the lift lets run
// (what tego lift and tego rules check list), as a list a screen reader names, and a long store path wraps inside the
// page at a phone's width and a desktop's, in both themes. Where an entry starts nothing there is no list.
func TestPhoneLessLiftListsTheFilesItLetsRunInChrome(t *testing.T) {
	const entry = "/usr/bin/psql"
	target := "/nix/store/jxn7l0vmd1zk7kqvw8vp0mkfqj2g4h5q-postgresql-17.5/bin/.psql-wrapped-with-a-name-long-enough-to-need-a-wrap"
	shell := "/nix/store/0pyz2yqh3dicxn8sgiqgbvp052rxm42h-bash-5.3p20/bin/bash"
	adj, _, _ := liveFenceServerDerived(t, "", []record.DerivedExec{
		{Entry: entry, Level: record.DerivedMakeWrapper, Path: target, Chain: []string{entry, target}},
		{Entry: entry, Level: record.DerivedInterpreter, Path: shell, Chain: []string{entry, shell}},
	})
	live, ad, _ := liveServer(t, adj.cfg.Ledger, 10*time.Second, 30*time.Second)
	live.cfg.Rules = adj.cfg.Rules
	live.cfg.Now = adj.cfg.Now
	p := &phoneLess{c: placeChrome(t), addr: ad, root: adj.cfg.Ledger}
	for _, width := range []int{390, 1280} {
		for _, theme := range []string{"light", "dark"} {
			t.Run(fmt.Sprintf("%d-%s", width, theme), func(t *testing.T) {
				tb := p.open(t, "/runs/"+adjRun+"/lift?kind=exec&value=%2Fusr%2Fbin%2Fpsql&for=run", width, theme)
				defer p.close(t, tb)
				got := tb.eval(t, `JSON.stringify((()=>{const ul=document.querySelector('ul[aria-labelledby="lf-also-h"]');if(!ul)return null;
 const name=document.getElementById('lf-also-h').textContent;const items=[...ul.querySelectorAll('li')].map(l=>l.textContent);
 const wrapped=[...ul.querySelectorAll('li')].every(l=>l.scrollWidth<=l.clientWidth+1);
 return {name,items,wrapped,visible:ul.checkVisibility({visibilityProperty:true}),page:document.documentElement.scrollWidth<=window.innerWidth,
  confirm:!!document.querySelector('form[action$="/lift"] button[type=submit]')}})())`)
				if want := strconv.Quote(`{"name":"It also lets these files run, which the run holds refused with it:","items":["` + target + `","` + shell +
					`"],"wrapped":true,"visible":true,"page":true,"confirm":true}`); got != want {
					t.Errorf("width %d: the confirmation lists %s, want %s", width, got, want)
				}
				tb.clean(t, "lift-also")
			})
		}
	}
	tb := p.open(t, "/runs/"+adjRun+"/lift?kind=read&value=%2Fsrv%2Fexports&for=run", 390, "light")
	defer p.close(t, tb)
	if tb.eval(t, `!!document.querySelector('.lf-also')`) != "false" {
		t.Error("a read entry's confirmation lists files that run")
	}
}
