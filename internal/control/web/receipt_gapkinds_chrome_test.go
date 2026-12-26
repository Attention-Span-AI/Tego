// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestReceiptGapKindsInChrome: the Receipt tab says what kind of gap each of its two gap sentences counts, in the words
// of the closing line (gaps.KindsWords), as a quieter line under the sentence. At 390 px the line wraps and is whole
// (at most four lines for this fixture), never cut with an ellipsis: a receipt is where the proof is read, and a
// sighted person on a phone has no way to see a cut line (a title does not open on touch). At 1280 px it is whole
// too. The kinds are in the page's text (so in its accessible name). Light and dark, no sideways scroll, contrast
// held.
func TestReceiptGapKindsInChrome(t *testing.T) {
	const run = "r-aaaaaaaa-0000000000077-gk1aaa"
	t0 := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	root := t.TempDir()
	finishRun(t, root, run,
		line(run, "py", 0, t0, "run_start", `"tier":"landlock","capture":"uprobe","command":["agent"]`),
		line(run, "py", 1, t0.Add(time.Second), "gap", `"what":"capture","why":"no-openssl","binary":"/usr/bin/curl","count":1`),
		line(run, "py", 2, t0.Add(2*time.Second), "gap", `"what":"record","why":"channel-full","count":3`),
		line(run, "py", 3, t0.Add(2*time.Second), "gap", `"what":"record","why":"ringbuf-full","count":2`),
		line(run, "py", 4, t0.Add(3*time.Second), "run_end", `"reason":"exit","exit_code":0`))
	_, addr, _ := liveServerConfig(t, Config{Ledger: root, Machine: pricedMachine(t, sonnetTable)}, 10*time.Second, 30*time.Second)
	c := placeChrome(t)
	wants := []string{
		"a program whose TLS library capture could not find (no-openssl)",
		"events lost, the pipeline fell behind (channel-full)",
		"kernel events dropped, the buffer was full (ringbuf-full)",
	}
	for _, w := range []int{390, 1280} {
		for _, theme := range []string{"light", "dark"} {
			t.Run(fmt.Sprintf("%d/%s", w, theme), func(t *testing.T) {
				tb := sweepTab(t, c, t.Name(), w, 900, theme)
				defer c.call(t, "", "Target.closeTarget", map[string]any{"targetId": tb.target})
				c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/runs/" + run + "/receipt?t=tok123"})
				tb.until(t, "the page", `document.readyState==='complete'&&document.fonts.status==='loaded'&&!!document.querySelector('main')`)
				var m struct {
					Kinds []struct {
						Text, Full             string
						H, LineH, Size, SentSz float64
						Clipped, Ellipsis      bool
						Color, SentColor       string
					}
				}
				raw := tb.eval(t, `JSON.stringify({kinds:[...document.querySelectorAll('.rc-gaps .rc-kinds')].map(k=>{const li=k.closest('li'),a=li.querySelector('a.link'),cs=getComputedStyle(k),as=getComputedStyle(a);return {text:k.textContent.trim(),full:li.innerText,h:k.getBoundingClientRect().height,lineH:parseFloat(cs.lineHeight)||parseFloat(cs.fontSize)*1.5,size:parseFloat(cs.fontSize),sentSz:parseFloat(as.fontSize),clipped:k.scrollWidth>k.clientWidth,ellipsis:cs.textOverflow==='ellipsis'||cs.whiteSpace==='nowrap',color:cs.color,sentColor:as.color}})})`)
				if err := jsonUnquote(raw, &m); err != nil {
					t.Fatal(err)
				}
				if len(m.Kinds) != 2 {
					t.Fatalf("%d kind lines on the page, want 2 (one under each gap sentence): %s", len(m.Kinds), raw)
				}
				body := tb.eval(t, `document.body.textContent`)
				for _, want := range wants {
					if !strings.Contains(body, want) {
						t.Errorf("the page lacks %q (the kinds are not in its text, which is what the accessible name reads)", want)
					}
				}
				for _, k := range m.Kinds {
					if k.Size > k.SentSz || k.Color == k.SentColor {
						t.Errorf("the kinds line %q is not quieter than its sentence: %v px %s against %v px %s", k.Text, k.Size, k.Color, k.SentSz, k.SentColor)
					}
					if k.Clipped || k.Ellipsis {
						t.Errorf("at %d px the kinds line %q is cut or held to one line: it is whole at every width", w, k.Text)
					}
					if w == 390 && k.H > k.LineH*4.5 {
						t.Errorf("at 390 px the kinds line %q is %v px high, over four lines of %v", k.Text, k.H, k.LineH)
					}
				}
				if tb.eval(t, `JSON.parse(`+builderMeasure+`).contrastFailures.length===0`) != "true" {
					t.Error("rendered contrast failed")
				}
				pageChecks(t, tb, "receipt", w, fmt.Sprintf("gk-receipt-%d-%s", w, theme), ".rc-gaps")
			})
		}
	}
}
