// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// The phone pages say each thing once and start with content (the owner's "crowded: show less"). These tests open
// real pages at 390 px in both themes and measure what a person sees: boxes, words and the order of controls, not
// markup. UI2_SHOTS=<dir> saves a screenshot of every page a test opens.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/agents"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// phoneLess is a dashboard with the Agents list configured (as the installed dashboard has it), one run with a
// waiting request, and a Chrome to look at it.
type phoneLess struct {
	c    *cdp
	addr string
	root string
}

// phoneLessFixture is the ledger of a run with refusals, a waiting request with a long target, and a second agent
// with a request of its own.
func phoneLessFixture(t *testing.T) string {
	t.Helper()
	root := twoRequestFixture(t)
	now := time.Date(2026, 10, 25, 12, 4, 0, 0, time.UTC)
	appendLine(t, root, harmRun, line(harmRun, "demo-harm", 7, now, "answer", `"ask_id":"ask-7","approved":false`))
	appendLine(t, root, harmRun, line(harmRun, "demo-harm", 8, now.Add(time.Second), "ask", `"ask_id":"ask-9","hold":"fs","op":"open","target":"/home/dana/projects/storefront/deploy/secrets/production.env"`))
	return root
}

func newPhoneLess(t *testing.T, v agents.View) *phoneLess {
	t.Helper()
	return newPhoneLessWith(t, Config{Agents: holdAgents(v)})
}

// newPhoneLessWith serves the fixture with cfg's services (none: the bare dashboard, which has no Agents list).
func newPhoneLessWith(t *testing.T, cfg Config) *phoneLess {
	t.Helper()
	return newPhoneLessRoot(t, cfg, phoneLessFixture(t))
}

// newPhoneLessRoot serves the ledger root.
func newPhoneLessRoot(t *testing.T, cfg Config, root string) *phoneLess {
	t.Helper()
	cfg.Ledger, cfg.Machine = root, config.Builtin()
	cfg.Now = func() time.Time { return time.Date(2026, 10, 25, 12, 5, 0, 0, time.UTC) }
	_, addr, _ := liveServerConfig(t, cfg, 10*time.Second, 30*time.Second)
	return &phoneLess{c: placeChrome(t), addr: addr, root: root}
}

// open shows path at width in theme and waits for it to be settled.
func (p *phoneLess) open(t *testing.T, path string, width int, theme string) *tab {
	t.Helper()
	tb := sweepTab(t, p.c, t.Name(), width, map[int]int{390: 844, 768: 1024, 1280: 900}[width], theme)
	p.c.call(t, tb.session, "Page.navigate", map[string]any{"url": a1URL(p.addr, path)})
	tb.until(t, "page and fonts", `document.readyState==='complete' && document.fonts.status==='loaded' && !!document.querySelector('main')`)
	p.c.call(t, tb.session, "Runtime.evaluate", map[string]any{"expression": "new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))", "awaitPromise": true})
	return tb
}

func (p *phoneLess) close(t *testing.T, tb *tab) { p.c.closeTarget(t, tb.target) }

// shot saves what tb shows as <name>.png in $UI2_SHOTS.
func (p *phoneLess) shot(t *testing.T, tb *tab, name string) {
	t.Helper()
	dir := os.Getenv("UI2_SHOTS")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var r struct{ Data string }
	if err := json.Unmarshal(p.c.call(t, tb.session, "Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": false}), &r); err != nil {
		t.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(r.Data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".png"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// eachTheme runs f at 390 px in both themes, each in its own subtest with a fresh window.
func (p *phoneLess) eachTheme(t *testing.T, path, shot string, f func(t *testing.T, tb *tab)) {
	t.Helper()
	for _, theme := range []string{"light", "dark"} {
		t.Run(theme, func(t *testing.T) {
			tb := p.open(t, path, 390, theme)
			defer p.close(t, tb)
			f(t, tb)
			p.shot(t, tb, fmt.Sprintf("%s-390-%s", shot, theme))
			tb.clean(t, shot)
		})
	}
}

// preambleJS counts the words a person reads in <main> before the first row, card or form of the page's content (the
// banner of a waiting request is counted apart), and names that first thing.
const preambleJS = `JSON.stringify((()=>{
 const m=document.querySelector('main');
 const box=e=>{while(e&&getComputedStyle(e).display==='contents')e=e.parentElement;return e};
 const shown=e=>{e=box(e);const h=e&&e.closest('#ask-banner-h');if(h&&getComputedStyle(h).clipPath!=='none')return false;if(!e||!e.checkVisibility({visibilityProperty:true,contentVisibilityAuto:true})||e.closest('.sr,.skip,[hidden],dialog:not([open]),noscript'))return false;const r=e.getBoundingClientRect();return r.width>2&&r.height>2};
 const isContent=e=>e.matches('.phone-row,tbody tr,form,.panel,.card,.ask,.kv,table,pre,.ov-phone-runs,.runs-panel,.overview-summary,.gf-question')&&!e.closest('#ask-banner,.gsearch,.banner')&&shown(e);
 const first=[...m.querySelectorAll('*')].find(isContent);
 const w=document.createTreeWalker(m,NodeFilter.SHOW_TEXT);let n,words=0,banner=0,text=[];
 while((n=w.nextNode())){
  if(first&&first.contains(n))break;
  const p=n.parentElement;if(!p||!shown(p))continue;
  const k=n.textContent.trim().split(/\s+/).filter(Boolean).length;if(!k)continue;
  if(p.closest('#ask-banner'))banner+=k;else words+=k;
  text.push((p.closest('#ask-banner')?'[band] ':'')+n.textContent.trim());
 }
 return {words,banner,first:first?first.tagName+'.'+first.className:'',text:text.join(' | ').slice(0,400)};
})())`

type preamble struct {
	Words, Banner int
	First, Text   string
}

func readPreamble(t *testing.T, tb *tab) preamble {
	t.Helper()
	var enc string
	if err := json.Unmarshal([]byte(tb.eval(t, preambleJS)), &enc); err != nil {
		t.Fatal(err)
	}
	var m preamble
	if err := json.Unmarshal([]byte(enc), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Item 1: a waiting request is on the Approvals page once, in its list, with Allow once and Deny on its own row; the
// banner every other page carries is not there.
func TestPhoneLessApprovalsOnceInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	p.eachTheme(t, "/approvals", "approvals", func(t *testing.T, tb *tab) {
		if tb.eval(t, `[...document.querySelectorAll('#ask-banner,.ap-compact')].filter(e=>e.checkVisibility()).length`) != "0" {
			t.Error("the page shows a banner for a request its list already shows")
		}
		sentences := `[...document.querySelectorAll('main .phone-who,main .ab-summary,main .ask-q')].filter(e=>e.checkVisibility()&&e.textContent.includes('second.')).length`
		if got := tb.eval(t, sentences); got != "1" {
			t.Errorf("the second agent's request is said %s times, want once", got)
		}
		rows := `(()=>{const rows=[...document.querySelectorAll('.approval-queue .phone-row')];return rows.length===2&&rows.every(r=>{const box=r.closest('.ap-row');if(!box)return false;const ask=new URL(r.href).searchParams.get('ask');const f=box.querySelector('form[action="/approvals/answer"]');if(!f||!f.checkVisibility()||f.elements.ask.value!==ask||f.elements.run.value!==new URL(r.href).searchParams.get('run'))return false;const b=[...f.querySelectorAll('button')];return b.length===2&&b[0].textContent.trim()==='Allow once'&&b[0].value==='approve'&&b[1].textContent.trim()==='Deny'&&b[1].value==='deny'&&b.every(x=>x.getBoundingClientRect().height>=44&&x.getBoundingClientRect().width>=44)})})()`
		if tb.eval(t, rows) != "true" {
			t.Error("a row of the list lacks its own Allow once and Deny (44 px, its own request)")
		}
		if tb.eval(t, `document.documentElement.scrollWidth<=innerWidth`) != "true" {
			t.Error("the page scrolls sideways")
		}
	})
	tb := p.open(t, "/approvals", 1280, "light")
	defer p.close(t, tb)
	if tb.eval(t, `[...document.querySelectorAll('#ask-banner,.ap-compact')].filter(e=>e.checkVisibility()).length`) != "0" {
		t.Error("the wide page shows a banner for a request its card already shows")
	}
	if tb.eval(t, `[...document.querySelectorAll('.ap-row-act')].filter(e=>e.checkVisibility()).length`) != "0" {
		t.Error("the wide list's rows carry answers beside the card's")
	}
}
