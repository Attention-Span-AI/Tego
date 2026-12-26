// SPDX-License-Identifier: AGPL-3.0-only

package gaps

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestReasonUnavailableIsItsOwnClass: the gap every run of a root launcher writes (the agent gets no reason file) lost no
// action, so it is not Missed; the same why under another what is not it, and an unknown reader's default stays Missed.
func TestReasonUnavailableIsItsOwnClass(t *testing.T) {
	if got := Classify(record.GapRecord, record.GapReasonUnavailable); got != ReasonUnavailable {
		t.Errorf("Classify(record, reason-unavailable) = %d, want ReasonUnavailable", got)
	}
	if got := Classify(record.GapEnforce, record.GapReasonUnavailable); got != Missed {
		t.Errorf("the same why under what=enforce = %d, want Missed", got)
	}
	// ClassifyLine only narrows the declared tier limit; a line of this class stays in its class.
	if got := ClassifyLine(record.GapRecord, record.GapReasonUnavailable, "", 0, "cgroup"); got != ReasonUnavailable {
		t.Errorf("ClassifyLine = %d, want ReasonUnavailable", got)
	}
}

// TestReasonUnavailableIsNamedNotCounted: the gap line stays on the status line as the record spells it, with the
// class's words and none of a loss's; the kind is not listed among the gaps that lost actions.
func TestReasonUnavailableIsNamedNotCounted(t *testing.T) {
	cs := tallyOf(t, record.GapPayload{What: record.GapRecord, Why: record.GapReasonUnavailable})
	if got := Line(cs); got != "record/reason-unavailable x1" {
		t.Errorf("Line = %q", got)
	}
	if got := KindsOf(cs, Missed); len(got) != 0 {
		t.Errorf("KindsOf(Missed) = %+v, want none", got)
	}
	words := Words(cs, false)
	if strings.Contains(words, "counts are a minimum") || !strings.Contains(words, "no action known to be missing") {
		t.Errorf("Words = %q", words)
	}
	if got := ReasonUnavailableWords(1); !strings.HasPrefix(words, "no action known to be missing; "+got) {
		t.Errorf("Words = %q does not hold ReasonUnavailableWords(1) = %q", words, got)
	}
	if cs[0].Class() != "" {
		t.Errorf("machine class %q: the class has no name of its own in the JSON views, as Restored has none", cs[0].Class())
	}
}
