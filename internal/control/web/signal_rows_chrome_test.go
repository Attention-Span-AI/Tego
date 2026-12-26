// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"testing"
	"time"
)

// TestOverviewRefusalRowsInChrome: each row of "Latest High and Medium" is one line, its time at the right and after the
// refusal it names, in both themes at laptop width (the phone hides this list). A second, later rule once made the rows
// blocks, so the time ran into the text. With TEGO_CHROME_SHOTS set it saves the page.
func TestOverviewRefusalRowsInChrome(t *testing.T) {
	c := placeChrome(t)
	_, addr, _ := liveServer(t, fixture(t), 10*time.Second, 30*time.Second)
	for _, scheme := range []string{"light", "dark"} {
		t.Run(scheme, func(t *testing.T) {
			tb := sweepTab(t, c, t.Name(), 1440, 900, scheme)
			defer c.closeTarget(t, tb.target)
			c.call(t, tb.session, "Page.navigate", map[string]any{"url": a1URL(addr, "/")})
			arrive(t, tb, "Overview", `!!document.querySelector('.overview-page .iv-linked > li')`)
			if got := tb.eval(t, `(()=>{const li=document.querySelector('.overview-page .iv-linked > li'), a=li.querySelector('.dt-what').getBoundingClientRect(), time=li.querySelector('time').getBoundingClientRect();
				return getComputedStyle(li).display==='flex' && time.left>=a.right-0.5 && Math.abs(time.top-a.top)<a.height ? 'ok' : getComputedStyle(li).display+' link ends '+a.right+', time starts '+time.left})()`); got != `"ok"` {
				t.Errorf("the refusal row is not a line with its time at the right: %s", got)
			}
			pageChecks(t, tb, "overview refusals", 1440, "dash-overview-refusals-1440-"+scheme, "#h-ref")
		})
	}
}
