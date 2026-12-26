// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// phoneLessOneRequest is a dashboard whose only waiting request is agent opening target.
func phoneLessOneRequest(t *testing.T, agent, target string) *phoneLess {
	t.Helper()
	root := fixture(t)
	now := time.Date(2026, 10, 25, 12, 4, 0, 0, time.UTC)
	appendLine(t, root, harmRun, line(harmRun, "demo-harm", 7, now, "answer", `"ask_id":"ask-7","approved":false`))
	appendLine(t, root, harmRun, line(harmRun, agent, 8, now.Add(time.Second), "ask", fmt.Sprintf(`"ask_id":"ask-9","hold":"fs","op":"open","target":%q`, target)))
	return newPhoneLessRoot(t, Config{Agents: holdAgents(richAgentsView()), Machine: config.Builtin()}, root)
}

// Item 2: on a phone the banner of a waiting request is two lines of sentence and one row of buttons: about 116 px,
// not 180. A sentence too long for two lines is cut in the middle with Review request in place of the answers, and
// its whole text stays in the banner's accessible name.
func TestPhoneLessBannerIsCompactInChrome(t *testing.T) {
	for _, tc := range []struct {
		name, agent, target string
		long                bool
		tail                string
	}{
		{"host", "claude", "registry.npmjs.org:443", false, "registry.npmjs.org:443"},
		{"path", "claude", "/home/dana/projects/storefront-web/src/components/Navigation.tsx", true, "Navigation.tsx"},
		{"deep", "claude", "/home/dana/projects/storefront-web/" + strings.Repeat("deeper/", 12) + "Navigation.tsx", true, "Navigation.tsx"},
		{"long agent", "an-agent-named-by-its-owner-at-length", "registry.npmjs.org:443", true, "registry.npmjs.org:443"},
	} {
		p := phoneLessOneRequest(t, tc.agent, tc.target)
		t.Run(tc.name, func(t *testing.T) {
			p.eachTheme(t, "/runs", "banner-"+strings.ReplaceAll(tc.name, " ", "-"), func(t *testing.T, tb *tab) {
				got := tb.eval(t, `(()=>{const b=document.getElementById('ask-banner'),r=b.getBoundingClientRect(),s=b.querySelector('.ab-summary'),btn=[...b.querySelectorAll('.btn')].filter(e=>e.checkVisibility());return JSON.stringify({h:r.height,screen:innerHeight,lines:Math.round(s.getBoundingClientRect().height/24),text:s.textContent.trim(),label:s.getAttribute('aria-label'),btn:btn.map(e=>({t:e.textContent.trim(),h:e.getBoundingClientRect().height,top:Math.round(e.getBoundingClientRect().top)}))})})()`)
				var m struct {
					H, Screen float64
					Lines     int
					Text      string
					Label     string
					Btn       []struct {
						T   string
						H   float64
						Top int
					}
				}
				if err := jsonUnquote(got, &m); err != nil {
					t.Fatal(err)
				}
				if m.H > 120 {
					t.Errorf("the banner is %.0f px of %.0f, want at most 120", m.H, m.Screen)
				}
				if m.Lines > 2 {
					t.Errorf("the sentence takes %d lines, want at most 2: %q", m.Lines, m.Text)
				}
				if !strings.Contains(m.Label, tc.target) {
					t.Errorf("the whole request is not in the banner's accessible name: %q", m.Label)
				}
				if tc.long != strings.Contains(m.Text, "…") || !strings.HasSuffix(m.Text, tc.tail) {
					t.Errorf("the sentence is %q, cut in the middle %v wanted, ending %q", m.Text, tc.long, tc.tail)
				}
				for _, b := range m.Btn {
					if b.H < 44 {
						t.Errorf("%q is %.0f px high, want at least 44", b.T, b.H)
					}
				}
				names := []string{}
				for _, b := range m.Btn {
					names = append(names, b.T)
				}
				switch {
				case tc.long && strings.Join(names, ",") != "Review request":
					t.Errorf("a cut sentence offers %v, want Review request alone", names)
				case !tc.long && strings.Join(names, ",") != "Allow once,Deny,Details":
					t.Errorf("a whole sentence offers %v, want Allow once, Deny and Details", names)
				case !tc.long && (m.Btn[0].Top != m.Btn[1].Top || m.Btn[1].Top != m.Btn[2].Top):
					t.Errorf("Allow once, Deny and Details are not on one row: %+v", m.Btn)
				}
			})
		})
	}
}
