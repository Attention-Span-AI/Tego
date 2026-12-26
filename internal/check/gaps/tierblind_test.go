// SPDX-License-Identifier: AGPL-3.0-only

package gaps

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// tierBlind is the one line an unprivileged tier writes for its declared blind spot (issue 97).
var tierBlind = Count{What: record.GapRecord, Why: record.GapUnprivilegedTier, Events: 1}

// TestTierBlindIsItsOwnClass: the gap is classified apart from a loss, and no other gap is.
func TestTierBlindIsItsOwnClass(t *testing.T) {
	if got := Classify(record.GapRecord, record.GapUnprivilegedTier); got != TierBlind {
		t.Errorf("record/unprivileged-tier is class %d, want TierBlind", got)
	}
	for _, c := range []struct{ what, why string }{
		{record.GapEnforce, record.GapUnprivilegedTier}, // a why of another what is not the tier's line
		{record.GapRecord, "channel-full"},
		{record.GapRecord, "unprivileged-tier-x"},
	} {
		if Classify(c.what, c.why) == TierBlind {
			t.Errorf("%s/%s is classed as the tier's blind spot", c.what, c.why)
		}
	}
	if tierBlind.Class() != TierBlindClass || (Count{What: record.GapRecord, Why: "channel-full"}).Class() != "" {
		t.Errorf("Class() = %q for the tier's line, %q for a loss", tierBlind.Class(), (Count{What: record.GapRecord, Why: "channel-full"}).Class())
	}
}

// TestTierBlindWordsAreCalmAndTrue: the sentence names the count that is short and what lists the reads, and has none
// of the words that read as a fault. It is the record package's one sentence.
func TestTierBlindWordsAreCalmAndTrue(t *testing.T) {
	w := TierBlindWordsFor(false)
	if w != record.UnprivilegedTierWords {
		t.Errorf("TierBlindWords is not the record's sentence: %q", w)
	}
	for _, bad := range []string{"gap", "partial", "minimum", "lost", "missed", "failed"} {
		for _, w := range []string{w, TierBlindWordsFor(true), record.UnprivilegedTierLineWords} {
			if strings.Contains(w, bad) {
				t.Errorf("%q reads as a fault: it says %q", w, bad)
			}
		}
	}
	// An observe run refuses nothing: its sentence says a read the rules would refuse, and is otherwise the same.
	if o := TierBlindWordsFor(true); !strings.Contains(o, "a read the rules would refuse") || strings.Contains(o, "rules refuse") ||
		strings.ReplaceAll(o, "would refuse", "refuse") != w {
		t.Errorf("the observe sentence is %q", o)
	}
	for _, want := range []string{"reads of protected or watched files", "one by one", "refusal count", "--record full"} {
		if !strings.Contains(w, want) {
			t.Errorf("%q does not say %q", w, want)
		}
	}
	// Nothing a record mode could make false: record: off keeps refusals only, so the sentence never says what else is kept.
	for _, bad := range []string{"every write", "program start", "every other"} {
		if strings.Contains(w, bad) {
			t.Errorf("%q claims %q, which record: off does not keep", w, bad)
		}
	}
}

// TestWordsOfTheTierBlindSpot: the three cases of issue 97 (only the declared class, only a real loss, both), and the
// run with no run_end.
func TestWordsOfTheTierBlindSpot(t *testing.T) {
	real := Count{What: record.GapRecord, Why: "channel-full", Events: 2, Lost: 12}
	const lossWords = "2 gaps in the record (counts are a minimum, 12 events lost)"
	cases := []struct {
		name   string
		in     []Count
		cutOff bool
		want   string
	}{
		{"only the declared class", []Count{tierBlind}, false, record.UnprivilegedTierWords},
		{"only a real loss keeps today's words", []Count{real}, false, lossWords},
		{"both: the loss first, the tier second", []Count{tierBlind, real}, false, lossWords + "; " + record.UnprivilegedTierWords},
		{"both, listed the other way round", []Count{real, tierBlind}, false, lossWords + "; " + record.UnprivilegedTierWords},
		{"a capture gap beside it", []Count{tierBlind, {What: record.GapCapture, Why: "no-openssl", Events: 1}}, false,
			record.UnprivilegedTierWords + "; token counts may be low (1 capture gap)"},
		{"a run cut off: its own words first, then the tier's", []Count{tierBlind}, true,
			"the record has no end, so it may stop short of what the run did; " + record.UnprivilegedTierWords},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Words(c.in, c.cutOff)
			if got != c.want {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
			if c.name == "only the declared class" {
				for _, bad := range []string{"gap", "partial", "minimum", "no action known to be missing"} {
					if strings.Contains(got, bad) {
						t.Errorf("the declared class reads %q, which says %q", got, bad)
					}
				}
			}
		})
	}
}

// TestTheTierBlindLineStaysAGapLine: Split keeps it among the gaps, and Line spells it as the record does, so a script
// that counts gap lines counts it.
func TestTheTierBlindLineStaysAGapLine(t *testing.T) {
	g, live := Split([]Count{tierBlind})
	if len(g) != 1 || len(live) != 0 {
		t.Errorf("Split put the tier's line among %d gaps and %d live changes", len(g), len(live))
	}
	if got := Line([]Count{tierBlind}); got != "record/unprivileged-tier x1" {
		t.Errorf("Line = %q", got)
	}
}

// runStartAt is a run_start line of the tier given.
func runStartAt(t *testing.T, tier string) *record.Event {
	t.Helper()
	e := &record.Event{Kind: record.KindRunStart}
	if err := e.SetPayload(record.RunStartPayload{Tier: tier}); err != nil {
		t.Fatal(err)
	}
	return e
}

// TestOnlyTheLineTegoWritesIsTheDeclaredTierLimit: the calm class is the exact line the runtime writes (count 0, no
// binary, at tier landlock or in an observe run). The same what and why with a count of lost events, with a binary, at a
// root tier or with no run_start to say the tier is read as a loss, in today's strict words.
func TestOnlyTheLineTegoWritesIsTheDeclaredTierLimit(t *testing.T) {
	const (
		what = record.GapRecord
		why  = record.GapUnprivilegedTier
	)
	for _, c := range []struct {
		name string
		tier string // "" writes no run_start
		p    record.GapPayload
		want string
		kind Class
	}{
		{"the line tego writes, at landlock", "landlock", record.GapPayload{What: what, Why: why}, record.UnprivilegedTierWords, TierBlind},
		{"the line tego writes, in an observe run", "observe", record.GapPayload{What: what, Why: why}, record.UnprivilegedTierObserveWords, TierBlind},
		{"a count of lost events", "landlock", record.GapPayload{What: what, Why: why, Count: 5},
			"1 gap in the record (counts are a minimum, 5 events lost)", Missed},
		{"a binary", "landlock", record.GapPayload{What: what, Why: why, Binary: "/usr/bin/curl"},
			"1 gap in the record (counts are a minimum)", Missed},
		{"a root tier, which never writes it", "cgroup", record.GapPayload{What: what, Why: why},
			"1 gap in the record (counts are a minimum)", Missed},
		{"a root tier at bpflsm", "bpflsm", record.GapPayload{What: what, Why: why},
			"1 gap in the record (counts are a minimum)", Missed},
		{"no run_start, so no tier", "", record.GapPayload{What: what, Why: why},
			"1 gap in the record (counts are a minimum)", Missed},
	} {
		t.Run(c.name, func(t *testing.T) {
			var tl Tally
			if c.tier != "" {
				tl.Add(runStartAt(t, c.tier))
			}
			tl.Add(gap(t, c.p))
			cs := tl.Counts()
			if got := Words(cs, false); got != c.want {
				t.Errorf("Words = %q, want %q", got, c.want)
			}
			if (cs[0].Class() == TierBlindClass) != (c.kind == TierBlind) {
				t.Errorf("Class() = %q", cs[0].Class())
			}
			if got := ClassifyLine(c.p.What, c.p.Why, c.p.Binary, c.p.Count, c.tier); got != c.kind {
				t.Errorf("ClassifyLine = %d, want %d", got, c.kind)
			}
		})
	}
	// The hostile line beside the real one makes the entry a loss: the tally keeps one entry per what and why.
	var tl Tally
	tl.Add(runStartAt(t, "landlock"))
	tl.Add(gap(t, record.GapPayload{What: what, Why: why}))
	tl.Add(gap(t, record.GapPayload{What: what, Why: why, Count: 7}))
	if got := Words(tl.Counts(), false); !strings.Contains(got, "7 events lost") || strings.Contains(got, record.UnprivilegedTierWords) {
		t.Errorf("a counted line beside the real one reads %q", got)
	}
	// Merging runs keeps it.
	merged := Merge(tl.Counts(), []Count{{What: what, Why: why, Events: 1}})
	if got := Words(merged, false); !strings.Contains(got, "7 events lost") {
		t.Errorf("Merge lost the strict reading: %q", got)
	}
}
