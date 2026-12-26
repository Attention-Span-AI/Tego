// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// coversProbe counts the visible Allow once buttons, those with the sentence beside them (visible, inside the window and cut
// by no box around it), and the visible Review request links.
const coversProbe = `((sentence)=>{
const vis=e=>e.checkVisibility()&&e.getClientRects().length>0;
const whole=e=>{const r=document.createRange();r.selectNodeContents(e);return [...r.getClientRects()].every(x=>{
	if(x.left<0||x.right>innerWidth+1)return false;
	for(let p=e;p!==document.body;p=p.parentElement){const b=p.getBoundingClientRect();if(getComputedStyle(p).overflow!=='visible'&&(x.left<b.left-1||x.right>b.right+1||x.top<b.top-1||x.bottom>b.bottom+1))return false}
	return true})};
const out={answers:0,beside:0,review:[...document.querySelectorAll('.ab-review a')].filter(vis).length};
for(const b of document.querySelectorAll('button[name=decision][value=approve]')){
	if(!vis(b))continue;
	out.answers++;
	const said=[...b.closest('.ab-row,.ap-row,.ask').querySelectorAll('.req-covers')].filter(vis);
	if(said.length===1&&said[0].textContent===sentence&&whole(said[0]))out.beside++;
}
return out})`

// TestCoveringRequestInChrome: wherever a browser shows Allow once for a request whose yes also covers the create, the
// sentence that says so stands whole beside it; a phone's banner offers Review request instead.
func TestCoveringRequestInChrome(t *testing.T) {
	_, addr, _ := liveServer(t, coversFixture(t, true, "/p/held/config"), 10*time.Second, 30*time.Second)
	c := placeChrome(t)
	probe := coversProbe + "(" + strconv.Quote(record.CoversCreateWords(record.FSUnlink, true)) + ")"
	for _, tc := range []struct {
		w      int
		scheme string
	}{{320, "light"}, {390, "dark"}, {768, "light"}, {1280, "dark"}} {
		t.Run(fmt.Sprintf("%d/%s", tc.w, tc.scheme), func(t *testing.T) {
			tb := sweepTab(t, c, t.Name(), tc.w, 900, tc.scheme)
			defer c.closeTarget(t, tb.target)
			for _, p := range []struct {
				name, url string
				banner    bool
			}{
				{"overview", "/?t=tok123", true},
				{"runs", "/runs?t=tok123", true},
				{"approvals", "/approvals?t=tok123", false},
				{"request", "/approvals?run=" + coversRun + "&ask=q-wait&t=tok123", false},
			} {
				c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + p.url})
				tb.until(t, p.name, `document.readyState === "complete" && !!document.querySelector("button[name=decision]")`)
				var seen struct{ Answers, Beside, Review int }
				if err := json.Unmarshal([]byte(tb.eval(t, probe)), &seen); err != nil {
					t.Fatal(err)
				}
				phoneBanner := p.banner && tc.w <= 600
				if seen.Beside != seen.Answers || (seen.Answers == 0) != phoneBanner || (seen.Review == 1) != phoneBanner {
					t.Errorf("%s: %d Allow once, %d with the sentence whole beside it, %d Review request", p.name, seen.Answers, seen.Beside, seen.Review)
				}
				pageChecks(t, tb, p.name, tc.w, fmt.Sprintf("covers-%s-%d", p.name, tc.w), "")
			}
		})
	}
}
