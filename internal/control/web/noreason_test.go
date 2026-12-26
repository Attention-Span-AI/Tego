// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"html"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/gaps"
	"github.com/attention-span-ai/tego/internal/control/linewords"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestReceiptTabSaysTheAgentGotNoReasonFileAndLostNothing: every run of a root launcher writes gap record/reason-unavailable.
// The Receipt tab said "1 gap in the record (counts are a minimum)" with a partial chip for it; it now says the
// run's coverage is complete and gives the note, and the Logs row says what the line means. A real loss beside it keeps
// its words, its count and its chip.
func TestReceiptTabSaysTheAgentGotNoReasonFileAndLostNothing(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	const noReason = `"what":"record","why":"reason-unavailable"`
	const loss = `"what":"record","why":"channel-full","count":3`
	note := gaps.ReasonUnavailableWords(1)
	for i, tc := range []struct {
		name string
		gaps []string
		loss bool
	}{
		{"only the missing reason file", []string{noReason}, false},
		{"with a real loss", []string{noReason, loss}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := "r-aaaaaaaa-00000000000b" + string(rune('0'+i)) + "-noreas"
			root := t.TempDir()
			ls := []string{line(run, "py", 0, t0, "run_start", `"tier":"cgroup","capture":"off","command":["agent"],"capabilities":{"record_exec_open_net":true}`)}
			for j, g := range tc.gaps {
				ls = append(ls, line(run, "py", j+1, t0.Add(time.Duration(j+1)*time.Second), "gap", g))
			}
			ls = append(ls, line(run, "py", len(tc.gaps)+1, t0.Add(9*time.Second), "run_end", `"reason":"exit","exit_code":0`))
			finishRun(t, root, run, ls...)
			s := newServer(t, root)
			c := login(t, s)
			page := html.UnescapeString(getRaw(t, s, c, "/runs/"+run+"/receipt"))
			if !strings.Contains(page, note) {
				t.Errorf("the Receipt tab lacks the note %q", note)
			}
			lossWords := upperFirst(gaps.MissedWords(1, 3))
			if got := strings.Contains(page, lossWords); got != tc.loss {
				t.Errorf("the Receipt tab says the loss: %v, want %v", got, tc.loss)
			}
			if !tc.loss && (strings.Contains(page, "counts are a minimum") || strings.Contains(page, "tego knows it missed")) {
				t.Errorf("the Receipt tab calls the missing reason file a loss:\n%s", page)
			}
			logs := html.UnescapeString(get(t, s, c, "/logs?run="+run+"&kind=gap"))
			if line := upperFirst(record.NoReasonFileLineWords); !strings.Contains(logs, line) {
				t.Errorf("the Logs row of the gap line lacks %q", line)
			}
			if strings.Contains(logs, "A gap in the record: record reason unavailable") {
				t.Error("the Logs row words the line as a fault")
			}
		})
	}
	if w, ok := linewords.GapWhy("reason-unavailable"); !ok || w != record.NoReasonFileLineWords {
		t.Errorf("the glossary's words for the gap line are %q (%v)", w, ok)
	}
}
