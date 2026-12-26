// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/control/linewords"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
)

// TestNoWordSaysAnAlwaysAnswerEndsWithTheRun: a person's "always" answer stands past its run when the contract sets
// ask.remember, so no card, answer line or flash the person reads may say it ends with the run, with or without the key.
func TestNoWordSaysAnAlwaysAnswerEndsWithTheRun(t *testing.T) {
	ended := []string{"for this run", "until this run ends", "for the rest of this run", "for the rest of the run"}
	form := funcs["askForm"].(func(ledgerview.Ask, string) map[string]any)(ledgerview.Ask{Run: harmRun, AskID: testAsk, Op: "read", TS: time.Now()}, "csrf")
	pages, err := parsePages()
	if err != nil {
		t.Fatal(err)
	}
	var card strings.Builder
	if err := pages["approvals"].ExecuteTemplate(&card, "askform", form); err != nil {
		t.Fatal(err)
	}
	words := map[string]string{
		"the approvals card":      card.String(),
		"a standing answer's by":  who("standing:q-1"),
		"an allowed answer line":  answerPhrase(true, "", "uid:1000 pid:1 always", 3, ""),
		"a denied answer line":    answerPhrase(false, "", "uid:1000 pid:1 always", 3, ""),
		"a use of a standing one": answerPhrase(true, "", "standing:q-1", 0, ""),
	}
	for name, w := range words {
		for _, bad := range ended {
			if strings.Contains(w, bad) && !strings.Contains(w, "ask.remember") {
				t.Errorf("%s says %q without saying the answer can outlast the run: %q", name, bad, w)
			}
		}
		if strings.Contains(w, "for this run") || strings.Contains(w, "until this run ends") {
			t.Errorf("%s says an always answer is for this run: %q", name, w)
		}
	}
	if !strings.Contains(card.String(), "Allow always") || !strings.Contains(card.String(), "ask.remember") {
		t.Errorf("the card does not offer Allow always and say where it stands: %s", card.String())
	}
	// The words of an answer the broker kept for the agent's later runs name the span.
	d := askproto.Decision{Approved: true, Always: true, RememberS: int64((7 * 24 * time.Hour).Seconds())}
	if got := alwaysWhere(d); !strings.Contains(got, "later runs for up to 7 days") {
		t.Errorf("alwaysWhere = %q", got)
	}
	if got := alwaysWhere(askproto.Decision{Approved: true, Always: true}); got != "for the rest of this run" {
		t.Errorf("without ask.remember alwaysWhere = %q: it changed the words of every answer", got)
	}
	_ = linewords.AlwaysScope
}

// TestAnAnswerLineSaysWhoseAnswerRepeatedAndWhatAnAlternateIs: a request answered by the refusal a timeout left is not "an
// answer a person gave always"; an alternate given always is an answer with another file, not a refusal.
func TestAnAnswerLineSaysWhoseAnswerRepeatedAndWhatAnAlternateIs(t *testing.T) {
	if got := answerPhrase(false, "ask-timeout", "standing:q-1", 0, ""); strings.Contains(got, "a person gave always") || !strings.Contains(got, "no person answered it") {
		t.Errorf("a timeout's standing refusal reads %q", got)
	}
	if got := answerPhrase(false, "ask-denied", "standing:q-1", 0, ""); !strings.Contains(got, linewords.StandingBy) {
		t.Errorf("a person's standing refusal reads %q", got)
	}
	got := answerPhrase(false, "", "uid:1000 pid:1 always", 3, "/srv/stand-in.md")
	if !strings.HasPrefix(got, "answered with another file, /srv/stand-in.md") || strings.Contains(got, "denied") {
		t.Errorf("an alternate given always reads %q", got)
	}
	if got := answerPhrase(false, "", "uid:1000 pid:1", 3, "/srv/stand-in.md"); !strings.HasPrefix(got, "answered with another file") {
		t.Errorf("an alternate given once reads %q", got)
	}
}

// TestAlwaysWordsPromiseNoMoreThanASummaryKeeps: the words after an "always" with ask.remember say the answer may stand later,
// never that it will.
func TestAlwaysWordsPromiseNoMoreThanASummaryKeeps(t *testing.T) {
	got := alwaysWhere(askproto.Decision{Approved: true, Always: true, RememberS: int64((7 * 24 * time.Hour).Seconds())})
	if !strings.Contains(got, "may stand") || !strings.Contains(got, "up to 7 days") {
		t.Errorf("alwaysWhere = %q, want it to say the answer may stand for up to 7 days", got)
	}
	if !strings.Contains(got, "exact path or address") {
		t.Errorf("alwaysWhere = %q, want it to say what the answer names (an address may belong to someone else later)", got)
	}
}
