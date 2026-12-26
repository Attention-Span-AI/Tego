// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"strconv"
	"testing"
	"time"
)

// phoneWidth is the window eachTheme opens (a page that overflows widens the layout viewport, so innerWidth cannot be
// the bound).
const phoneWidth = 390

// longKeyFolder is one folder name with no break a line could use, as a generated export folder has.
const longKeyFolder = "./customerexportsquarterlyreconciliationarchivewithalongfoldernamethathasnobreakinit1234567890abcdefghij/"

// longKeyFixture is one ended run whose person's "no" refused a read the fs.ask_read entry of longKeyFolder asked about:
// the line page writes that entry's key in the decision, the Rule row and the question's "asked by".
func longKeyFixture(t *testing.T) (root string, refused uint64) {
	t.Helper()
	root = t.TempDir()
	key := `fs.ask_read[` + longKeyFolder + `]`
	target := "/home/u/proj/" + longKeyFolder[2:] + "plan.md"
	factsLines(t, root, factsRun, time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC), [][3]string{
		{"100", "run_start", `"tier":"landlock","command":["codex","exec","fix it"],"cwd":"/home/u/proj","launcher_pid":100,"launcher_start_ns":5`},
		{"400", "ask", `"verdict":"ask","ask_id":"` + factsAsk + `","ask_rule":"` + key + `","hold":"open","op":"read","target":"` + target + `"`},
		{"400", "answer", `"ask_id":"` + factsAsk + `","approved":false,"by":"uid:1000 pid:9 dashboard","after_s":2.5,"answer_reason":"ask-denied","op":"read","target":"` + target + `"`},
		{"400", "fs", `"verdict":"refused","authority":"human","rule":"` + key + `","reason":"ask-denied","op":"open","path":"` + target + `","errno":13`},
		{"100", "run_end", `"reason":"exit","exit_code":0`},
	})
	return root, 3
}

// TestLongRuleKeyHoldsAtPhoneWidthInChrome measures the line page of a refusal whose rule key has a folder name with no
// break in it, at 390 px in both themes: the page does not scroll sideways and each of the three places that carry the
// key (the decision, the Rule row, the question's "asked by") stays inside the window.
func TestLongRuleKeyHoldsAtPhoneWidthInChrome(t *testing.T) {
	root, seq := longKeyFixture(t)
	p := newPhoneLessRoot(t, Config{}, root)
	page := "/runs/" + factsRun + "/lines/" + strconv.FormatUint(seq, 10)
	p.eachTheme(t, page, "longkey", func(t *testing.T, tb *tab) {
		var got struct {
			Page  bool
			Rows  map[string]float64
			Names []string
		}
		if err := jsonUnquote(tb.eval(t, `JSON.stringify((()=>{
 const rows={},names=[];
 const rule=document.getElementById('ev-rule');
 const dt=[...document.querySelectorAll('.event-page dt, main dt')];
 const dd=l=>{const t=dt.find(e=>e.textContent.trim()===l);return t&&t.nextElementSibling};
 for(const [name,el] of [['Decided by',dd('Decided by')],['Rule',rule],['Asked',dd('Asked')]]){
  if(!el)continue; names.push(name);
  rows[name]=Math.round(Math.max(el.getBoundingClientRect().right,...[...el.querySelectorAll('*')].map(c=>c.getBoundingClientRect().right)));
 }
 return {page:document.documentElement.scrollWidth<=`+strconv.Itoa(phoneWidth)+`,rows,names};
})())`), &got); err != nil {
			t.Fatal(err)
		}
		if !got.Page {
			t.Error("the line page scrolls sideways")
		}
		for _, name := range []string{"Decided by", "Rule", "Asked"} {
			right, ok := got.Rows[name]
			switch {
			case !ok:
				t.Errorf("the page has no %s row; found %v", name, got.Names)
			case right > phoneWidth:
				t.Errorf("the %s row reaches %.0f px, past the %d px window", name, right, phoneWidth)
			}
		}
	})
}
