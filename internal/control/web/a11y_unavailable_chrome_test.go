// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// A page that is off says why and what to do next, in a sentence (WCAG 3.3.2, and the dashboard's own rule that an empty
// state never leaves a person with a title and a command). The bare dashboard has no rule service and no folder for
// severity rules, which turns New contract and Severity off.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestA11yUnavailableStatesSayWhyInChrome(t *testing.T) {
	p := newPhoneLessWith(t, Config{})
	for _, pg := range []struct{ name, path string }{{"new contract", "/rules/new"}, {"severity", "/severity"}} {
		for _, w := range []int{390, 1280} {
			for _, theme := range []string{"light", "dark"} {
				t.Run(fmt.Sprintf("%s/%d/%s", pg.name, w, theme), func(t *testing.T) {
					tb := p.open(t, pg.path, w, theme)
					defer p.close(t, tb)
					var text string
					if err := json.Unmarshal([]byte(tb.eval(t, `[...document.querySelectorAll('main .empty')].filter(e=>e.checkVisibility()).map(e=>{const c=e.cloneNode(true);c.querySelectorAll('.cli,code,.glyph').forEach(x=>x.remove());return c.textContent.replace(/\s+/g,' ').trim()}).join(' | ')`)), &text); err != nil {
						t.Fatal(err)
					}
					if text == "" {
						t.Fatal("the page shows no unavailable state")
					}
					// a heading and a command are not an explanation: a sentence with a verb says what is missing
					sentences := 0
					for _, part := range strings.Split(text, ". ") {
						if len(strings.Fields(part)) >= 6 {
							sentences++
						}
					}
					if sentences == 0 {
						t.Errorf("%s at %d px says only %q: no sentence says why it is off", pg.name, w, text)
					}
				})
			}
		}
	}
}
