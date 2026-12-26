// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"fmt"
	"testing"
	"time"
)

// wordsOnLines lists the words of an element with the line each stands on, for a check that no number is parted from
// its word.
const wordsOnLines = `(sel=>{const out=[],w=document.createTreeWalker(document.querySelector(sel),NodeFilter.SHOW_TEXT);let n;while((n=w.nextNode())){const re=/\S+/g;let m;while((m=re.exec(n.data))){const r=document.createRange();r.setStart(n,m.index);r.setEnd(n,m.index+m[0].length);const b=r.getClientRects()[0];if(b&&b.width>0)out.push({w:m[0],top:Math.round(b.top)})}}return out})`

// Item 3: the Logs page starts with rows. Its explanation of how the list updates is a closed disclosure, and the
// count says "145 of 11,684 rows shown" and "19 system lines hidden" each on one line, never a number on one line and
// its word on the next.
func TestPhoneLessLogsStartWithRowsInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	p.eachTheme(t, "/logs?sys=hide", "logs", func(t *testing.T, tb *tab) {
		if tb.eval(t, `(()=>{const n=document.querySelector('.lq-live-note');return !!n&&!n.checkVisibility()})()`) != "true" {
			t.Error("the explanation of how the list updates is open above the rows")
		}
		if tb.eval(t, `(()=>{const d=document.querySelector('details:has(> .lq-live-note)'),s=d?.querySelector(':scope > summary');return !!s&&!d.open&&s.textContent.trim()==='How this list updates'&&s.getBoundingClientRect().height>=44})()`) != "true" {
			t.Error("the explanation is not a closed disclosure named How this list updates, 44 px high")
		}
		tb.eval(t, `document.querySelector('details:has(> .lq-live-note)').open=true;''`)
		if tb.eval(t, `document.querySelector('.lq-live-note').checkVisibility()`) != "true" {
			t.Error("the disclosure does not show the explanation when opened")
		}
		tb.eval(t, `document.querySelector('details:has(> .lq-live-note)').open=false;''`)
		if tb.eval(t, `(()=>{const r=document.querySelector('#lq-rows tr'),h=document.querySelector('#h-res');return !!r&&r.getBoundingClientRect().top>0&&[...document.querySelectorAll('#log-results p')].filter(e=>e.checkVisibility()&&e.getBoundingClientRect().top<r.getBoundingClientRect().top).length===0})()`) != "true" {
			t.Error("a paragraph stands between the count and the first row")
		}
	})
}

// TestPhoneLessCountsKeepNumbersWithWordsInChrome: at every phone width no number of the count line is parted from the
// word it counts, whatever the line breaks into.
func TestPhoneLessCountsKeepNumbersWithWordsInChrome(t *testing.T) {
	p := newPhoneLessRoot(t, Config{Agents: holdAgents(richAgentsView())}, phoneLessBusyLedger(t))
	for _, path := range []string{"/logs?sys=hide", "/logs?sys=hide&group=process"} {
		for _, w := range []int{320, 340, 360, 375, 390, 430} {
			t.Run(fmt.Sprintf("%s/%d", path, w), func(t *testing.T) {
				tb := p.open(t, path, w, "light")
				defer p.close(t, tb)
				if got := tb.eval(t, `(()=>{const t=`+wordsOnLines+`('#h-res');return t.map((x,i)=>/^[\d,]+$/.test(x.w)&&t[i+1]&&t[i+1].top!==x.top?x.w+' '+t[i+1].w:'').filter(Boolean).join('; ')})()`); got != `""` {
					t.Errorf("a number is parted from its word: %s", got)
				}
			})
		}
	}
}

// phoneLessBusyLedger is the fixture with a long record: 145 distinct file reads and 19 lookups of the system's name
// service, which the Logs page hides by default.
func phoneLessBusyLedger(t *testing.T) string {
	t.Helper()
	root := phoneLessFixture(t)
	at := time.Date(2026, 10, 25, 12, 6, 0, 0, time.UTC)
	for i := 0; i < 145; i++ {
		appendLine(t, root, harmRun, line(harmRun, "demo-harm", 20+i, at.Add(time.Duration(i)*time.Second), "fs", fmt.Sprintf(`"verdict":"allow","op":"open","path":"out/file-%d.txt","flags":0`, i)))
	}
	for i := 0; i < 19; i++ {
		appendLine(t, root, harmRun, line(harmRun, "demo-harm", 200+i, at.Add(time.Duration(200+i)*time.Second), "refused", `"rule":"unmatched","reason":"net-not-allowed","op":"connect","target":"unix:/var/run/nscd/socket"`))
	}
	return root
}

// Second pass, item 4: "N of N rows shown" says nothing new, so it is not shown when every row is; "100 of 157 rows
// shown" stays.
func TestPhoneLessLogsCountOnlyWhenCutInChrome(t *testing.T) {
	count := `(()=>{const c=document.querySelector('#h-res .lq-count');if(!c)return 'none';const r=c.getBoundingClientRect();return (r.width>2?'shown:':'hidden:')+c.textContent.replace(/\s+/g,' ').trim()})()`
	whole := newPhoneLess(t, richAgentsView())
	whole.eachTheme(t, "/logs?sys=hide", "logs-whole", func(t *testing.T, tb *tab) {
		if got := tb.eval(t, count); got != `"hidden:12 of 12 rows shown"` {
			t.Errorf("the count of a list shown whole is %s, want it hidden (and kept for a screen reader)", got)
		}
	})
	cut := newPhoneLessRoot(t, Config{Agents: holdAgents(richAgentsView())}, phoneLessBusyLedger(t))
	cut.eachTheme(t, "/logs?sys=hide", "logs-cut", func(t *testing.T, tb *tab) {
		if got := tb.eval(t, count); got != `"shown:100 of 157 rows shown"` {
			t.Errorf("the count of a cut list is %s, want it shown", got)
		}
	})
}
