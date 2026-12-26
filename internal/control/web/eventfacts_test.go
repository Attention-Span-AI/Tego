// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
)

// TestAskActWordsForAnAnsweredAskWithNoLine: an answered ask whose outcome is on no line (revision 43) says so, and does not say
// "once it is answered".
func TestAskActWordsForAnAnsweredAskWithNoLine(t *testing.T) {
	got := askActWords(&factsView{Ask: &askCard{AskFacts: &ledgerview.AskFacts{Answered: true, NoOutcomeLine: true}}})
	if !strings.Contains(got, "no line for what the answer decided") || strings.Contains(got, "Once it is answered") {
		t.Errorf("%q", got)
	}
}

// TestAskActWordsFollowWhatTheRecordShows is the panel's sentence over every case an answered ask can be in: it names the line
// the answer decided when the record has one, and gives a reason for having none only when the record shows it.
func TestAskActWordsFollowWhatTheRecordShows(t *testing.T) {
	yes, no := true, false
	ask := func(f ledgerview.AskFacts) *factsView {
		f.Answered = true
		return &factsView{Ask: &askCard{AskFacts: &f}}
	}
	for _, tc := range []struct {
		name string
		f    ledgerview.AskFacts
		want []string
		not  []string
	}{
		{"approved request that went on", ledgerview.AskFacts{Hold: "request", Op: "http_request", Approved: &yes, ConsequenceSeqs: []uint64{7},
			ConsequenceKind: "ssl_request"}, []string{"The request went on as line #7", "not made from the dashboard yet"}, []string{"record: off", "Make the rule from"}},
		{"approved request refused after the answer", ledgerview.AskFacts{Hold: "request", Op: "http_request", Approved: &yes, ConsequenceSeqs: []uint64{7},
			ConsequenceKind: "net", ConsequenceVerdict: "refused", ConsequenceRule: "limits.tokens"}, []string{"Approved, then refused by limits.tokens: line #7"}, []string{"went on", "record: off"}},
		{"denied request", ledgerview.AskFacts{Hold: "request", Op: "http_request", Approved: &no, ConsequenceSeqs: []uint64{7},
			ConsequenceKind: "net", ConsequenceVerdict: "refused", ConsequenceRule: "net.ask[x]"}, []string{"Refused: line #7"}, []string{"went on", "Approved"}},
		{"an MCP tool call", ledgerview.AskFacts{Hold: "request", Op: "mcp_tool", Approved: &yes, ConsequenceSeqs: []uint64{7}, ConsequenceKind: "mcp"},
			[]string{"The tool call's line is line #7"}, []string{"model request", "Make the rule"}},
		{"an approved file write", ledgerview.AskFacts{Hold: "open", Op: "write", Approved: &yes, ConsequenceSeqs: []uint64{7}, ConsequenceKind: "fs"},
			[]string{"Make the rule from line #7, the action its answer decided"}, []string{"model request"}},
		{"an older record's guess", ledgerview.AskFacts{Hold: "open", Approved: &yes, ConsequenceSeqs: []uint64{7}, ConsequenceGuessed: true},
			[]string{"most likely decided"}, nil},
		{"record: off", ledgerview.AskFacts{Approved: &yes, NoOutcomeLine: true, NoOutcomeWhy: ledgerview.NoOutcomeRecordOff},
			[]string{"recorded with record: off"}, nil},
		{"the run ended first", ledgerview.AskFacts{Approved: &no, NoOutcomeLine: true, NoOutcomeWhy: ledgerview.NoOutcomeRunEnded},
			[]string{"the run ending"}, []string{"record: off"}},
		{"the task left", ledgerview.AskFacts{Approved: &yes, NoOutcomeLine: true, NoOutcomeWhy: ledgerview.NoOutcomeNotRun},
			[]string{"ended before it ran"}, []string{"record: off"}},
		{"the record does not say", ledgerview.AskFacts{Approved: &yes, NoOutcomeLine: true},
			[]string{"no line for what the answer decided"}, []string{"record: off"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := askActWords(ask(tc.f))
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("%q lacks %q", got, w)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(got, w) {
					t.Errorf("%q has %q", got, w)
				}
			}
		})
	}
}
