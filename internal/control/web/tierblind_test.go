// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"html"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/gaps"
	"github.com/attention-span-ai/tego/internal/control/linewords"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestReceiptTabWordsTheTierBlindSpotApart (public issue 97): the Receipt tab says a tier's declared blind spot in the one
// sentence every view says, with a "this tier" chip in place of the level, never "partial" and never "a gap in the record"
// for it; a real loss beside it keeps its words and its level and comes first.
func TestReceiptTabWordsTheTierBlindSpotApart(t *testing.T) {
	t0 := time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)
	const blind = `"what":"record","why":"unprivileged-tier"`
	const loss = `"what":"record","why":"channel-full","count":3`
	tier := upperFirst(gaps.TierBlindWordsFor(false))
	lossWords := upperFirst(gaps.MissedWords(1, 3))
	chip := `<span class="b b-neutral rc-lvl" data-number-exclude-text="run.coverage-level" title="` + receiptspec.ClassWords(receiptspec.ClassDeclaredTierLimit) + `">this tier</span>`
	partial := `<span class="b b-neutral rc-lvl" data-number-exclude-text="run.coverage-level" title="` + receiptspec.LevelWords(receiptspec.LevelPartial) + `">partial</span>`
	for i, tc := range []struct {
		name    string
		gaps    []string
		decl    bool
		real    bool
		hasPart bool
	}{
		{"only the declared class", []string{blind}, true, false, false},
		{"only a real loss", []string{loss}, false, true, true},
		{"both", []string{blind, loss}, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := "r-aaaaaaaa-00000000000a" + string(rune('0'+i)) + "-tierbl"
			root := t.TempDir()
			ls := []string{line(run, "py", 0, t0, "run_start", `"tier":"landlock","capture":"uprobe","command":["agent"]`)}
			for j, g := range tc.gaps {
				ls = append(ls, line(run, "py", j+1, t0.Add(time.Duration(j+1)*time.Second), "gap", g))
			}
			ls = append(ls, line(run, "py", len(tc.gaps)+1, t0.Add(9*time.Second), "run_end", `"reason":"exit","exit_code":0`))
			finishRun(t, root, run, ls...)
			s := newServer(t, root)
			c := login(t, s)
			page := html.UnescapeString(getRaw(t, s, c, "/runs/"+run+"/receipt"))
			if got := strings.Contains(page, tier) && strings.Contains(page, chip); got != tc.decl {
				t.Errorf("the Receipt tab says the tier's blind spot with its chip: %v, want %v:\n%s", got, tc.decl, page)
			}
			if got := strings.Contains(page, lossWords); got != tc.real {
				t.Errorf("the Receipt tab says the loss: %v, want %v", got, tc.real)
			}
			if got := strings.Contains(page, partial); got != tc.hasPart {
				t.Errorf("the Receipt tab has a partial chip: %v, want %v", got, tc.hasPart)
			}
			if tc.decl && !tc.real && (strings.Contains(page, "in the record (counts are a minimum") || strings.Contains(page, ">partial<")) {
				t.Errorf("the declared class alone reads as a fault:\n%s", page)
			}
			if tc.decl && tc.real && strings.Index(page, lossWords) > strings.Index(page, tier) {
				t.Errorf("the tier's blind spot comes before the loss")
			}
			// The Logs row of the gap line itself, and the glossary, say it in the same words.
			logs := html.UnescapeString(get(t, s, c, "/logs?run="+run+"&kind=gap"))
			if line := upperFirst(record.UnprivilegedTierLineWords); tc.decl && !strings.Contains(logs, line) {
				t.Errorf("the Logs row of the tier's gap line lacks %q", line)
			}
			if strings.Contains(logs, "A gap in the record: record unprivileged tier") {
				t.Errorf("the Logs row words the tier's gap line as a fault")
			}
		})
	}
	if w, ok := linewords.GapWhy("unprivileged-tier"); !ok || w != record.UnprivilegedTierLineWords {
		t.Errorf("the glossary's words for the gap line are %q (%v)", w, ok)
	}
}
