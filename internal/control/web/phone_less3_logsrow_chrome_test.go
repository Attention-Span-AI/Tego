// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"strings"
	"testing"
	"time"
)

// Third pass, item 2: the Logs rows of a phone that have the same agent, verdict and age have a second, quieter line with
// the line's target, cut in the middle when long, whole in the row's accessible name.
func TestPhoneLessLogsRowsHaveTheirTargetInChrome(t *testing.T) {
	root := phoneLessFixture(t)
	long := "/home/dana/projects/storefront-web/" + strings.Repeat("deeper/", 12) + "Navigation.tsx"
	appendLine(t, root, harmRun, line(harmRun, "demo-harm", 30, time.Date(2026, 10, 25, 12, 6, 0, 0, time.UTC), "fs", `"verdict":"allow","op":"open","path":"`+long+`","flags":0`))
	p := newPhoneLessRoot(t, Config{}, root)
	p.eachTheme(t, "/logs?sys=hide", "logsrow", func(t *testing.T, tb *tab) {
		var m struct {
			Rows []struct {
				Who, Sub, Name  string
				Size, WhoSize   float64
				Color, WhoColor string
			}
		}
		if err := jsonUnquote(tb.eval(t, `JSON.stringify({rows:[...document.querySelectorAll('#lq-rows tr.lq-r a.phone-row')].filter(a=>a.checkVisibility()).map(a=>{const w=a.querySelector('.phone-who'),s=a.querySelector('.phone-sub');return {who:w.textContent.trim()+'|'+(a.querySelector('.b')?.textContent.trim()||'')+'|'+a.querySelector('time').textContent.trim(),sub:s&&s.checkVisibility()?s.textContent.trim():'',name:(a.getAttribute('aria-label')||[...a.querySelectorAll('.sr')].map(e=>e.textContent).join(' ')),size:s?parseFloat(getComputedStyle(s).fontSize):0,whoSize:parseFloat(getComputedStyle(w).fontSize),color:s?getComputedStyle(s).color:'',whoColor:getComputedStyle(w).color}})})`), &m); err != nil {
			t.Fatal(err)
		}
		same, distinct := map[string]bool{}, map[string]bool{}
		sawLong, bare := false, 0
		for _, r := range m.Rows {
			if r.Sub == "" {
				bare++ // a line that names no target: run start and end, a request with none
				continue
			}
			same[r.Who], distinct[r.Who+"|"+r.Sub] = true, true
			if r.Size >= r.WhoSize || r.Color == r.WhoColor {
				t.Errorf("the target line of %q is not quieter: %v %v", r.Who, r.Size, r.Color)
			}
			if strings.Contains(r.Sub, "Navigation.tsx") {
				sawLong = true
				if !strings.Contains(r.Sub, "…") || len(r.Sub) > 80 || !strings.Contains(r.Name, strings.Repeat("deeper/", 12)) {
					t.Errorf("the long target is %q (name %q)", r.Sub, r.Name)
				}
			}
		}
		if !sawLong {
			t.Error("the long line's row is not on the page")
		}
		if len(m.Rows)-bare < 8 {
			t.Errorf("only %d of %d rows have a target line", len(m.Rows)-bare, len(m.Rows))
		}
		if len(distinct) <= len(same) {
			t.Errorf("the target lines tell nothing apart: %d different rows by name and age, %d with their target", len(same), len(distinct))
		}
		if tb.eval(t, `document.documentElement.scrollWidth<=innerWidth`) != "true" {
			t.Error("the list scrolls sideways")
		}
	})
}
