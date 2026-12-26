// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"fmt"
	"testing"
	"time"
)

// Third pass, item 1 (WCAG 2.2.2): a page that updates itself has a button that pauses the updates and resumes them,
// named for what it will do, 44 px high, with the state in words; what arrived while paused is shown on resume; the
// request banner is never paused; with no script there is no button.
func TestPhoneLessLiveUpdatesCanBePausedInChrome(t *testing.T) {
	ctl := `(()=>{const b=document.querySelector('.live-pause');if(!b||!b.checkVisibility())return 'none';const r=b.getBoundingClientRect(),s=document.querySelector('.live-state');return [b.getAttribute('aria-label'),b.hasAttribute('aria-pressed'),Math.round(r.height)>=44&&Math.round(r.width)>=44,s?s.textContent.trim():''].join('|').replace(/\u00b7/g,'~')})()`
	for _, width := range []int{390, 1280} {
		for _, theme := range []string{"light", "dark"} {
			t.Run(fmt.Sprintf("%d/%s", width, theme), func(t *testing.T) {
				p := newPhoneLessRoot(t, Config{}, phoneLessBusyLedger(t))
				tb := p.open(t, "/logs?sys=hide", width, theme)
				defer p.close(t, tb)
				tb.until(t, "live", `!!window.tegoLive?.steady`)
				if got := tb.eval(t, ctl); got != `"Pause updates|false|true|"` {
					t.Fatalf("the control before a pause is %s", got)
				}
				rows := `document.querySelectorAll('#lq-rows tr.lq-r').length`
				before := tb.eval(t, rows)
				tb.eval(t, `document.querySelector('.live-pause').click(); ''`)
				if got := tb.eval(t, ctl); got != `"Resume updates|false|true|Updates paused"` {
					t.Fatalf("the control while paused is %s", got)
				}
				if width > 600 && tb.eval(t, `getComputedStyle(document.querySelector('.top-right .live'),'::after').content.replace(/\u00b7/g,'~')`) != `"\"~ updates paused\""` {
					t.Errorf("the Live chip does not say paused: %s", tb.eval(t, `getComputedStyle(document.querySelector('.top-right .live'),'::after').content`))
				}
				// A new line and a new request arrive while paused: the request shows, the row does not.
				appendLine(t, p.root, harmRun, line(harmRun, "demo-harm", 900, time.Now(), "fs", `"verdict":"allow","op":"open","path":"out/while-paused.txt","flags":0`))
				appendLine(t, p.root, harmRun, line(harmRun, "demo-harm", 901, time.Now(), "ask", `"ask_id":"ask-new","hold":"net","op":"connect","target":"later.example:443"`))
				// The state arrived (the control says so) and the banner follows it; only then is "the row did not come" a finding.
				tb.until(t, "the change is known and the request is in the navigation while paused", `document.querySelector('.live-state')?.textContent.includes('new activity waiting')&&document.querySelector('.nav').dataset.askKeys.includes('ask-new')`)
				if tb.eval(t, rows) != before || tb.eval(t, `document.body.textContent.includes('while-paused.txt')`) != "false" {
					t.Error("a row arrived while the updates were paused")
				}
				if tb.eval(t, `document.getElementById('ask-banner')!==null`) != "true" {
					t.Error("the request banner was paused")
				}
				if got := tb.eval(t, ctl); got != `"Resume updates|false|true|Updates paused ~ new activity waiting"` {
					t.Errorf("the control after changes arrived is %s", got)
				}
				tb.eval(t, `document.querySelector('.live-pause').click(); ''`)
				if got := tb.eval(t, ctl); got != `"Pause updates|false|true|"` {
					t.Errorf("the control after resuming is %s", got)
				}
				tb.until(t, "the row after resuming", `document.body.textContent.includes('while-paused.txt')`)
				p.shot(t, tb, fmt.Sprintf("pause-%d-%s", width, theme))
			})
		}
	}
}

// With no script nothing updates and no control is made.
func TestPhoneLessNoPauseWithoutScriptsInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	tb := sweepTab(t, p.c, t.Name(), 390, 844, "light")
	p.c.call(t, tb.session, "Emulation.setScriptExecutionDisabled", map[string]any{"value": true})
	p.c.call(t, tb.session, "Page.navigate", map[string]any{"url": a1URL(p.addr, "/logs")})
	tb.until(t, "page", `document.readyState==='complete'&&!!document.querySelector('main')`)
	if tb.eval(t, `document.querySelectorAll('.live-pause,.live-state').length`) != "0" {
		t.Error("a pause control stands on a page that cannot update")
	}
}

// Every page that follows the ledger has the control.
func TestPhoneLessEveryLivePageHasThePauseInChrome(t *testing.T) {
	v := richAgentsView()
	p := newPhoneLess(t, v)
	for _, pg := range []struct{ name, path string }{{"overview", "/"}, {"runs", "/runs"}, {"run", "/runs/" + harmRun}, {"logs", "/logs"}, {"approvals", "/approvals"}} {
		t.Run(pg.name, func(t *testing.T) {
			tb := p.open(t, pg.path, 390, "light")
			defer p.close(t, tb)
			tb.until(t, "live", `!!window.tegoLive?.steady`)
			if tb.eval(t, `document.querySelectorAll('.live-pause').length`) != "1" {
				t.Error("no pause control")
			}
		})
	}
}
