// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"encoding/csv"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// One line says one word on every view (0078, 0088 PW-4): on the watched run of markFixture the send to the sink reads
// "Sent out" and the two secret reads "Read, not refused" on the timeline, the Logs rows, a row opened in place, the
// line page and the CSV download.
func TestALineSaysTheSameWordOnEveryView(t *testing.T) {
	s := newServer(t, markFixture(t))
	c := login(t, s)
	recs, err := csv.NewReader(strings.NewReader(do(s, "GET", "/logs.csv?noise=show&run="+markWatchRun, "127.0.0.1:8484", c).Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	seqCol, wordCol := slices.Index(recs[0], "Line"), slices.Index(recs[0], "Verdict")
	if seqCol < 0 || wordCol < 0 {
		t.Fatalf("the CSV names no Line or Verdict column: %v", recs[0])
	}
	csvWord := map[string]string{}
	for _, r := range recs[1:] {
		csvWord[r[seqCol]] = r[wordCol]
	}
	logs := get(t, s, c, "/logs?noise=show&run="+markWatchRun)
	chip := regexp.MustCompile(`<span class="b b-[a-z]+"[^>]*>(?:<svg[^>]*>.*?</svg>)?([^<]+?)(?: ×|</span>)`)
	for seq, want := range map[int]string{2: "Read, not refused", 3: "Read, not refused", 4: "Observed", 5: "Sent out"} {
		n := strconv.Itoa(seq)
		row := logs[strings.Index(logs, `data-k="`+markWatchRun+"-"+n+`"`):]
		row = row[:strings.Index(row, "</tr>")]
		panel := get(t, s, c, "/logs/line?run="+markWatchRun+"&seq="+n)
		page := get(t, s, c, "/runs/"+markWatchRun+"/lines/"+n)
		lede := page[strings.Index(page, `<p class="ev-lede">`):]
		for view, got := range map[string]string{
			"the Logs row":  lastGroup(chip.FindStringSubmatch(row[strings.Index(row, `<span class="b b-`):])),
			"the line page": lastGroup(chip.FindStringSubmatch(lede)),
			"the CSV":       csvWord[n],
		} {
			if got != want {
				t.Errorf("line %d: %s says %q, want %q", seq, view, got, want)
			}
		}
		if !strings.Contains(panel, "<dt>Verdict</dt><dd>"+want) {
			t.Errorf("line %d: the row opened in place lacks the verdict %q:\n%s", seq, want, panel)
		}
		if tl := markRow(t, get(t, s, c, "/runs/"+markWatchRun), n); !strings.Contains(tl, want+"</span>") {
			t.Errorf("line %d: the timeline row lacks %q:\n%s", seq, want, tl)
		}
	}
}

// lastGroup is a match's last group, "" for no match.
func lastGroup(m []string) string {
	if len(m) == 0 {
		return ""
	}
	return m[len(m)-1]
}
