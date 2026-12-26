// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestAnAlwaysAnswerSaysWhereItStands: the word is true with and without ask.remember: it names the agent's later runs only
// for an answer the broker kept that way.
func TestAnAlwaysAnswerSaysWhereItStands(t *testing.T) {
	plain := ask.Decision{Approved: true, Always: true}
	kept := ask.Decision{Approved: true, Always: true, RememberS: int64((7 * 24 * time.Hour).Seconds())}
	if got := answerWord(plain, true); strings.Contains(got, "later runs") || !strings.HasSuffix(got, "in this run") {
		t.Errorf("without ask.remember: %q", got)
	}
	got := answerWord(kept, true)
	if !strings.Contains(got, "in this run, and it may stand in this agent's later runs for up to 7 days") || !strings.Contains(got, "tego ask forget") {
		t.Errorf("with ask.remember: %q", got)
	}
	if got := alternateWord(ask.Decision{Always: true, Alternate: "/x"}, true); strings.Contains(got, "later runs") {
		t.Errorf("an alternate is never kept across restarts: %q", got)
	}
}

func TestSpanWords(t *testing.T) {
	for d, want := range map[time.Duration]string{time.Minute: "1 minute", 90 * time.Minute: "90 minutes", time.Hour: "1 hour", 36 * time.Hour: "36 hours", 30 * 24 * time.Hour: "30 days"} {
		if got := askproto.SpanWords(d); got != want {
			t.Errorf("SpanWords(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestAskForgetNeedsAnIdOrARunAndAll(t *testing.T) {
	id := "q-" + strings.Repeat("a", 32)
	for name, c := range map[string]struct {
		ref, id string
		all     bool
	}{"nothing": {}, "all without a run": {all: true}, "both": {ref: "r-00000000-000000000000a-aaaaaa", id: id, all: true}, "a bad id": {id: "q-1"}} {
		var out, errs bytes.Buffer
		if code := runAskForget(context.Background(), c.ref, c.id, c.all, &out, &errs); code != identity.ExitUsage {
			t.Errorf("%s: exit %d (%s), want usage", name, code, errs.String())
		}
	}
}

func TestAskStandingAgentSaysHowToStartWithNone(t *testing.T) {
	var out bytes.Buffer
	if code := writeStartWithNone(&out, "retriever"); code != identity.ExitOK || !strings.Contains(out.String(), "revision") || !strings.Contains(out.String(), "tego ask forget <run> --all") {
		t.Fatalf("exit %d, %q", code, out.String())
	}
}

func TestAKeptAnswersLineNamesWhereTheyCameFromAndHowToTakeThemBack(t *testing.T) {
	s := tegoruntime.StartedRun{ID: "r-00000000-000000000000b-bbbbbb", Kept: 2, KeptFrom: "r-00000000-000000000000a-aaaaaa", KeptFor: 7 * 24 * time.Hour}
	got := keptAnswersLine("tego run", s, false)
	for _, want := range []string{"starts with 2 standing answers", "ask.remember 7 days", "r-00000000-000000000000a-aaaaaa", "tego ask standing " + string(s.ID), "tego ask forget " + string(s.ID)} {
		if !strings.Contains(got, want) {
			t.Errorf("the line %q lacks %q", got, want)
		}
	}
	if !strings.HasSuffix(got, "\n") || strings.Count(got, "\n") != 1 {
		t.Errorf("the line is not one line: %q", got)
	}
	old := namedSelf
	namedSelf = func() (string, string) { return "/opt/tego/tego", "" }
	t.Cleanup(func() { namedSelf = old })
	for _, want := range []string{"sudo /opt/tego/tego ask standing " + string(s.ID), "sudo /opt/tego/tego ask forget " + string(s.ID)} {
		if got := keptAnswersLine("tego run", s, true); !strings.Contains(got, want) {
			t.Errorf("a run of root's: the line %q lacks %q", got, want)
		}
	}
}

// TestTheListSaysWhichStandingAnswersAForgetLeaves: a timeout's refusal and an alternate file are listed, with the words that a
// forget does not take them back; a person's own answer has no such clause.
func TestTheListSaysWhichStandingAnswersAForgetLeaves(t *testing.T) {
	base := askproto.StandingItem{AskID: "q-" + strings.Repeat("a", 32), Op: "open", Rule: "fs.ask[0]", Target: "/srv/in/a.md"}
	for kind, want := range map[string]bool{askproto.StandingAnswer: false, askproto.StandingAlternate: true, askproto.StandingTimeout: true} {
		it := base
		it.Kind = kind
		if got := strings.Contains(standingLine(it), "does not take it back"); got != want {
			t.Errorf("%s: %q says a forget leaves it = %v, want %v", kind, standingLine(it), got, want)
		}
	}
}

// TestAStandingAnswerNamesTheHost: an answer about a connection names the host its rule names beside the address.
func TestAStandingAnswerNamesTheHost(t *testing.T) {
	got := standingLine(askproto.StandingItem{AskID: "q-" + strings.Repeat("a", 32), Kind: askproto.StandingAnswer, Approved: true,
		Op: "connect", Rule: "net[tcp://api.example.com:443]", Target: "192.0.2.7:443"})
	if !strings.Contains(got, "api.example.com:443 (192.0.2.7)") || strings.Contains(got, "192.0.2.7:443") {
		t.Errorf("%q does not name the host with its address", got)
	}
}

// TestAForgetThatGotNoReplyDoesNotSayTheAnswerStands: the run's broker may still take the answer back after the command gave
// up waiting, so the words say it may be taken back and where to look; a reply that refused says what it says.
func TestAForgetThatGotNoReplyDoesNotSayTheAnswerStands(t *testing.T) {
	id := "q-" + strings.Repeat("a", 32)
	var out, errs bytes.Buffer
	if code := finishForget("r-00000000-000000000000a-aaaaaa", id, 0, context.DeadlineExceeded, &out, &errs); code != identity.ExitError {
		t.Fatalf("exit %d", code)
	}
	if got := errs.String(); strings.Contains(got, "still stands") || !strings.Contains(got, "may still be taken back") || !strings.Contains(got, "tego ask standing") {
		t.Errorf("no reply in time: %q", got)
	}
	errs.Reset()
	finishForget("r-00000000-000000000000a-aaaaaa", id, 0, ask.ErrForgetBusy, &out, &errs)
	if !strings.Contains(errs.String(), "still stands") {
		t.Errorf("a busy refusal from the run: %q", errs.String())
	}
}
