// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/linewords"
)

// TestAStandingAnswerLineNamesWhatAnsweredIt: the line of a request that Tego answered from an earlier answer says whose answer
// it was: a person's "always" (once), and for the refusal a timeout left, no person. A standing alternate reads as an answer
// with another file.
func TestAStandingAnswerLineNamesWhatAnsweredIt(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name    string
		af      AskFacts
		want    []string
		notWant []string
	}{
		{"an allow", AskFacts{Answered: true, Approved: &yes, By: "standing:q-1", ByWords: linewords.StandingBy},
			[]string{"allowed by " + linewords.StandingBy}, []string{"by " + linewords.StandingBy + " by"}},
		{"a refusal a person gave", AskFacts{Answered: true, Approved: &no, By: "standing:q-1", ByWords: linewords.StandingBy, AnswerReason: "ask-denied"},
			[]string{"denied by " + linewords.StandingBy}, []string{"by " + linewords.StandingBy + " by"}},
		{"a refusal a timeout left", AskFacts{Answered: true, Approved: &no, By: "standing:q-1", ByWords: linewords.StandingBy, AnswerReason: "ask-timeout"},
			[]string{"no person answered it"}, []string{"a person gave always"}},
		{"an alternate", AskFacts{Answered: true, Approved: &no, By: "standing:q-1", ByWords: linewords.StandingBy, Alternate: "/srv/stand-in.md"},
			[]string{"answered with another file, /srv/stand-in.md"}, []string{"denied"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := answerWords(&c.af)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("%q does not say %q", got, w)
				}
			}
			for _, w := range c.notWant {
				if strings.Contains(got, w) {
					t.Errorf("%q says %q", got, w)
				}
			}
		})
	}
}
