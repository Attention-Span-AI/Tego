// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // a machine with no zone database still has America/New_York

	"github.com/attention-span-ai/tego/internal/check/gaps"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// pausedAndBlockedRun is an enforced run with a refusal, two pause and resume cycles and one live block: a person's
// own actions, written as gap what=enforce lines, none of which lost an action (PW-2).
func pausedAndBlockedRun(extra ...line) []line {
	ctl := func(at time.Duration, why string) line {
		return line{kind: record.KindGap, at: at, payload: record.GapPayload{What: record.GapEnforce, Why: why}}
	}
	lines := []line{
		start("off", true),
		{kind: record.KindNet, at: time.Second, verdict: record.VerdictRefused, rule: "unmatched", reason: record.ReasonNetNotAllowed,
			payload: record.NetPayload{Proto: "tcp", Dst: "127.0.0.1:9722"}},
		{kind: record.KindFS, at: 2 * time.Second, verdict: record.VerdictAllow, rule: "w",
			payload: record.FSPayload{Op: record.FSOpen, Path: "/p/out.txt", Flags: 0o1101}},
		ctl(3*time.Second, record.GapRunPaused), ctl(4*time.Second, record.GapRunResumed),
		ctl(5*time.Second, record.GapRunPaused), ctl(6*time.Second, record.GapRunResumed),
		ctl(7*time.Second, record.GapLiveBlockAdded),
	}
	lines = append(lines, extra...)
	return append(lines, end(10*time.Second, 0))
}

func coverageFields(rc *Receipt) map[string]string {
	m := map[string]string{}
	for _, g := range rc.Coverage.Gaps {
		m[g.Field] = g.Why
	}
	return m
}

func TestControlGapsAreNoLostActions(t *testing.T) {
	rc := compute(t, pausedAndBlockedRun(), Options{})
	f := coverageFields(rc)
	if _, ok := f["record"]; ok {
		t.Errorf("pause, resume and a live block count as lost actions: %+v", rc.Coverage)
	}
	if rc.Refusals.Total != 1 {
		t.Errorf("refusals = %d, want 1", rc.Refusals.Total)
	}
	// Capture off leaves tokens unrecorded and the stall partial; those notes are the only gaps.
	if len(f) != 2 || f["tokens"] == "" || f["stall"] == "" {
		t.Errorf("coverage = %+v", rc.Coverage)
	}

	// With tokens recorded (capture on, no model call) and no other gap, the receipt is complete.
	lines := pausedAndBlockedRun()
	lines[0] = start("forwarder", true)
	if rc = compute(t, lines, Options{}); !rc.Coverage.Complete {
		t.Errorf("a paused and blocked run is not complete: %+v", rc.Coverage)
	}
}

// TestEveryLiveChangeIsNoLostAction: the receipt and tego status read a gap one way (gaps.Classify), so an MCP tool's
// or a model route's live change is a person's act here too, not "tego knows it missed some actions".
func TestEveryLiveChangeIsNoLostAction(t *testing.T) {
	for _, why := range []string{record.GapMCPToolChanged, record.GapModelRouteChanged, record.GapLiveRuleLifted} {
		g := record.GapPayload{What: record.GapEnforce, Why: why}
		rc := compute(t, pausedAndBlockedRun(line{kind: record.KindGap, at: 8 * time.Second, payload: g}), Options{})
		if got, ok := coverageFields(rc)["record"]; ok {
			t.Errorf("%s reads as a lost action: %q", why, got)
		}
	}
}

// TestRestoredModesAreANoteNotALostAction: the lines a run writes for the modes of tego's own files it gave back to
// their owner (an agent can chmod what its user owns) lost no action, so the receipt says so in a note and keeps its
// counts whole. Read as lost actions, every run after an agent's chmod said "tego knows it missed some actions".
func TestRestoredModesAreANoteNotALostAction(t *testing.T) {
	restored := func(at time.Duration, path string) line {
		return line{kind: record.KindGap, at: at, payload: record.GapPayload{What: record.GapRecord,
			Why: record.GapOwnStateModeRestored, Binary: path}}
	}
	lines := pausedAndBlockedRun(restored(8*time.Second, "/home/u/.tego"), restored(9*time.Second, "/home/u/.tego/chain.log"))
	lines[0] = start("forwarder", true)
	rc := compute(t, lines, Options{})
	if !rc.Coverage.Complete {
		t.Errorf("restored modes make the receipt partial: %+v", rc.Coverage)
	}
	const note = "tego restored the modes of 2 of its own files, which something had taken from their owner; no action went unrecorded"
	if len(rc.Notes) != 1 || rc.Notes[0] != note {
		t.Errorf("notes = %q, want [%q]", rc.Notes, note)
	}
	var text bytes.Buffer
	if err := rc.Text(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "\nNote: tego restored the modes of 2 of its own files") ||
		strings.Contains(text.String(), "missed some actions") {
		t.Errorf("the text does not say what tego restored, or calls it a lost action:\n%s", text.String())
	}
	// Beside a gap that did lose actions, that gap alone makes the counts a floor.
	lines = pausedAndBlockedRun(restored(8*time.Second, "/home/u/.tego"),
		line{kind: record.KindGap, at: 9 * time.Second, payload: record.GapPayload{What: record.GapRecord, Why: "channel-full"}})
	if got := coverageFields(compute(t, lines, Options{}))["record"]; got != gaps.MissedWords(1, 0) {
		t.Errorf("record = %q, want the one lost-action line", got)
	}
}

// TestNoReasonFileIsANoteNotALostAction: every run of a root launcher writes gap record/reason-unavailable (its agent got
// no reason file), and no action of such a run went unrecorded. The receipt names it in a note, keeps its counts whole
// and its coverage as the rest of the record leaves it; read as a lost action it said "counts are a minimum" of every
// root-level run (and set the dev-shell line that follows the receipt's reading: TestReasonUnavailableDevShell).
func TestNoReasonFileIsANoteNotALostAction(t *testing.T) {
	noReason := line{kind: record.KindGap, at: 8 * time.Second, payload: record.GapPayload{What: record.GapRecord, Why: "reason-unavailable"}}
	lines := pausedAndBlockedRun(noReason)
	lines[0] = start("forwarder", true)
	rc := compute(t, lines, Options{})
	if !rc.Coverage.Complete {
		t.Errorf("a run with no reason file makes the receipt partial: %+v", rc.Coverage)
	}
	if len(rc.Coverage.Gaps) != 0 {
		t.Errorf("coverage gaps %+v for a run that lost nothing", rc.Coverage.Gaps)
	}
	want := gaps.ReasonUnavailableWords(1)
	if len(rc.Notes) != 1 || rc.Notes[0] != want {
		t.Errorf("notes = %q, want [%q]", rc.Notes, want)
	}
	if rc.ReasonUnavailableNote() != want {
		t.Errorf("ReasonUnavailableNote = %q, want %q", rc.ReasonUnavailableNote(), want)
	}
	var text bytes.Buffer
	if err := rc.Text(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "\nNote: the agent was not given the reasons for its refusals") ||
		strings.Contains(text.String(), "counts are a minimum") {
		t.Errorf("the text does not name the missing reason file, or calls it a lost action:\n%s", text.String())
	}
	// Beside a gap that did lose actions: that gap alone is the coverage's record entry, with its words and count as
	// before, and the note stays; the dev-shell reading follows the real loss.
	lines = pausedAndBlockedRun(noReason,
		line{kind: record.KindGap, at: 9 * time.Second, payload: record.GapPayload{What: record.GapRecord, Why: "channel-full", Count: 4}})
	rc = compute(t, lines, Options{})
	if got := coverageFields(rc)["record"]; got != gaps.MissedWords(1, 4) {
		t.Errorf("record = %q, want %q", got, gaps.MissedWords(1, 4))
	}
	if rc.GapKinds[CodeMissedActions] != gaps.KindsWords([]gaps.KindCount{{Why: "channel-full", N: 1}}) {
		t.Errorf("the kinds of the lost actions name %q", rc.GapKinds[CodeMissedActions])
	}
	if len(rc.Notes) != 1 || rc.Notes[0] != want {
		t.Errorf("notes = %q, want the missing-reason note beside the loss", rc.Notes)
	}
}

func TestLostActionsStillCount(t *testing.T) {
	cases := []struct {
		name string
		gap  record.GapPayload
	}{
		{"channel full", record.GapPayload{What: record.GapRecord, Why: "channel-full"}},
		{"live block lost", record.GapPayload{What: record.GapEnforce, Why: record.GapLiveBlockLost}},
		{"live block unreadable", record.GapPayload{What: record.GapEnforce, Why: record.GapLiveBlockUnreadable}},
		{"unknown", record.GapPayload{What: "plane", Why: "plane-down"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rc := compute(t, pausedAndBlockedRun(line{kind: record.KindGap, at: 8 * time.Second, payload: c.gap}), Options{})
			if got := coverageFields(rc)["record"]; got != gaps.MissedWords(1, 0) {
				t.Errorf("record = %q, coverage %+v", got, rc.Coverage)
			}
		})
	}
	// A gap line whose payload does not decode counts, the conservative reading.
	rc := compute(t, pausedAndBlockedRun(line{kind: record.KindGap, at: 8 * time.Second, payload: map[string]any{"what": 7}}), Options{})
	if coverageFields(rc)["record"] != gaps.MissedWords(1, 0) {
		t.Errorf("an undecodable gap is not counted: %+v", rc.Coverage)
	}
}

func TestPriceGapIsACostNote(t *testing.T) {
	// A model response that carried no token counts: a model call with no cost the receipt could compute.
	call := line{kind: record.KindSSLResponse, at: 8 * time.Second, payload: map[string]any{"request_seq": 1, "status": 200,
		"parser_version": "1", "model": "m", "latency_ms": 1}}
	for _, why := range []string{record.GapNoPriceTable, record.GapPriceTableVersion} {
		gap := line{kind: record.KindGap, at: 8 * time.Second, payload: record.GapPayload{What: record.GapRecord, Why: why}}
		lines := pausedAndBlockedRun(gap, call)
		lines[0] = start("forwarder", true)
		f := coverageFields(compute(t, lines, Options{}))
		if _, ok := f["record"]; ok || f["tokens.est_cost_usd"] != gaps.PriceWords(true) {
			t.Errorf("%s: coverage = %v", why, f)
		}
		// With prices of its own the receipt prices what it can, so the run's missing table is no cost note.
		if f = coverageFields(compute(t, lines, Options{Prices: flatPrices{}})); f["tokens.est_cost_usd"] != "" || f["record"] != "" {
			t.Errorf("%s with prices: coverage = %v", why, f)
		}
		// No model call, or capture off: nothing to price, so no cost note, and no lost action either.
		lines = pausedAndBlockedRun(gap)
		lines[0] = start("forwarder", true)
		if f = coverageFields(compute(t, lines, Options{})); len(f) != 0 {
			t.Errorf("%s without a model call: coverage = %v", why, f)
		}
		if f = coverageFields(compute(t, pausedAndBlockedRun(gap), Options{})); f["tokens.est_cost_usd"] != "" || f["record"] != "" {
			t.Errorf("%s with capture off: coverage = %v", why, f)
		}
	}
	// An unpriced model's gap is neither a lost action nor a second cost note.
	lines := pausedAndBlockedRun(line{kind: record.KindGap, at: 8 * time.Second,
		payload: record.GapPayload{What: record.GapRecord, Why: record.GapUnpricedModel}})
	lines[0] = start("forwarder", true)
	if f := coverageFields(compute(t, lines, Options{Prices: flatPrices{}})); len(f) != 0 {
		t.Errorf("unpriced-model: coverage = %v", f)
	}
}

func TestCaptureGapMakesTokensAFloor(t *testing.T) {
	gap := line{kind: record.KindGap, at: 8 * time.Second, payload: record.GapPayload{What: record.GapCapture, Why: "no-openssl", Binary: "/usr/bin/gh"}}
	lines := pausedAndBlockedRun(gap)
	lines[0] = start("forwarder", true)
	f := coverageFields(compute(t, lines, Options{}))
	if _, ok := f["record"]; ok || f["tokens.capture"] != gaps.CaptureWords(1) {
		t.Errorf("coverage = %v", f)
	}
	// Tokens not recorded: the tokens note already says so, and no capture note repeats it.
	f = coverageFields(compute(t, pausedAndBlockedRun(gap), Options{}))
	if _, ok := f["tokens.capture"]; ok || f["tokens"] == "" {
		t.Errorf("capture off: coverage = %v", f)
	}
}

// TestTextNamesTheZoneOfTheTimesItLists: a zone's name belongs to an instant, so a receipt read after a daylight-saving
// change said EST over the EDT times of a run from before it, and one that crossed the change had one word for two
// offsets. The dates are fixed, so one of the two cases fails on any day the heading reads the clock.
func TestTextNamesTheZoneOfTheTimesItLists(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	saved := receiptClock
	t.Cleanup(func() { receiptClock = saved })
	receiptClock = func() *time.Location { return ny }
	text := func(stamps ...time.Time) string {
		t.Helper()
		rc := &Receipt{V: Version, Run: "r-x", Ended: true}
		rc.Refusals.Total = len(stamps)
		for _, ts := range stamps {
			rc.Refusals.List = append(rc.Refusals.List, Refusal{TS: ts, Op: "connect", Target: "127.0.0.1:9722", Rule: "unmatched", Reason: "net-not-allowed"})
			rc.Asks.List = append(rc.Asks.List, Ask{TS: ts, Op: "read", Target: "/p/token", Answer: "approved"})
		}
		rc.Asks.Asked, rc.Asks.Approved = len(stamps), len(stamps)
		var b bytes.Buffer
		if err := rc.Text(&b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for _, tc := range []struct {
		at   time.Time
		zone string
	}{{time.Date(2026, 7, 1, 16, 0, 0, 0, time.UTC), "EDT"}, {time.Date(2026, 1, 15, 17, 0, 0, 0, time.UTC), "EST"}} {
		out := text(tc.at)
		for _, want := range []string{"\nRefused actions (times in " + tc.zone + ")\n", "\nTimes it asked you (times in " + tc.zone + ")\n", "    12:00:00  connect"} {
			if !strings.Contains(out, want) {
				t.Errorf("a run at %s lacks %q:\n%s", tc.at, want, out)
			}
		}
	}
	// 01:59:59 EDT, then 01:00:01 EST two seconds later.
	out := text(time.Date(2026, 11, 1, 5, 59, 59, 0, time.UTC), time.Date(2026, 11, 1, 6, 0, 1, 0, time.UTC))
	for _, want := range []string{"\nRefused actions (times in EDT)\n", "    01:59:59  connect", "    01:00:01 EST  connect", "    01:00:01 EST  read"} {
		if !strings.Contains(out, want) {
			t.Errorf("a run across the change lacks %q:\n%s", want, out)
		}
	}
}

func TestTextPrintsTimesInTheReadersZone(t *testing.T) {
	saved := receiptClock
	t.Cleanup(func() { receiptClock = saved })
	edt := time.FixedZone("EDT", -4*3600)
	receiptClock = func() *time.Location { return edt }

	at := time.Date(2026, 10, 27, 13, 49, 3, 0, time.UTC)
	rc := &Receipt{V: Version, Run: "r-x", Ended: true}
	rc.Refusals.Total = 1
	rc.Refusals.ByRule = []RuleCount{{Rule: "unmatched", Reason: "net-not-allowed", Count: 1}}
	rc.Refusals.List = []Refusal{{TS: at, Op: "connect", Target: "127.0.0.1:9722", Rule: "unmatched", Reason: "net-not-allowed"}}
	rc.Asks.Asked, rc.Asks.Approved = 1, 1
	rc.Asks.List = []Ask{{TS: at, Op: "read", Target: "/p/token", Answer: "approved"}}
	var b bytes.Buffer
	if err := rc.Text(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"\nRefused actions (times in EDT)\n", "\nTimes it asked you (times in EDT)\n",
		"    09:49:03  connect 127.0.0.1:9722", "    09:49:03  read /p/token"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "13:49:03") {
		t.Errorf("text prints UTC:\n%s", out)
	}
	// The JSON keeps the ledger's UTC.
	b.Reset()
	if err := rc.JSON(&b); err != nil || !strings.Contains(b.String(), "2026-10-27T13:49:03Z") {
		t.Errorf("json: %v\n%s", err, b.String())
	}
}

// TestUnreadableModelRoutesAreNotAMissedAction: the forwarder keeps the routes it read last when it cannot
// read the overlay, so no action went unrecorded; the receipt says what happened and does not call it a missed action.
func TestUnreadableModelRoutesAreNotAMissedAction(t *testing.T) {
	gap := line{kind: record.KindGap, at: 8 * time.Second, payload: record.GapPayload{What: record.GapEnforce, Why: record.GapModelRouteUnreadable}}
	rc := compute(t, pausedAndBlockedRun(gap), Options{})
	var got string
	for _, g := range rc.Coverage.Gaps {
		switch g.Field {
		case "record":
			t.Errorf("an unreadable route overlay reads as a missed action: %+v", g)
		case "record.routes":
			if g.Code != CodeModelRoutesKept {
				t.Errorf("code %q", g.Code)
			}
			got = g.Why
		}
	}
	for _, want := range []string{"model routes", "read last", "not applied", "no action went unrecorded"} {
		if !strings.Contains(got, want) {
			t.Errorf("coverage %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "missed") {
		t.Errorf("coverage %q says missed", got)
	}
}

// TestGapKindsAreNotInTheReceiptJSON: the kinds are display only, so the JSON is the same bytes with or without them.
func TestGapKindsAreNotInTheReceiptJSON(t *testing.T) {
	h2 := line{kind: record.KindGap, at: 8 * time.Second, payload: record.GapPayload{What: record.GapCapture, Why: "h2"}}
	lines := pausedAndBlockedRun(h2, line{kind: record.KindGap, at: 9 * time.Second, payload: record.GapPayload{What: record.GapRecord, Why: "channel-full", Count: 4}})
	lines[0] = start("forwarder", true)
	rc := compute(t, lines, Options{})
	if rc.GapKinds[CodeMissedActions] == "" {
		t.Fatal("the fixture has no kinds to leave out")
	}
	with, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	kinds := rc.GapKinds
	rc.GapKinds = nil
	without, err := json.Marshal(rc)
	rc.GapKinds = kinds
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(with, without) || bytes.Contains(with, []byte("pipeline fell behind")) {
		t.Errorf("the kinds change the receipt's JSON:\n%s\n%s", with, without)
	}
}

// TestTheClosingLineSaysWhatKindOfGap: "1 gap in the record" alone left a person to read the record. The receipt keeps, for
// the coverage lines of lost actions and of model traffic tego could not read, each kind of gap in words from the gap's
// own reason, which the run's closing line and the text receipt say; the JSON's sentence stays as the releases wrote it.
func TestTheClosingLineSaysWhatKindOfGap(t *testing.T) {
	h2 := line{kind: record.KindGap, at: 8 * time.Second, payload: record.GapPayload{What: record.GapCapture, Why: "h2"}}
	lines := pausedAndBlockedRun(h2, h2,
		line{kind: record.KindGap, at: 9 * time.Second, payload: record.GapPayload{What: record.GapRecord, Why: "channel-full", Count: 4}})
	lines[0] = start("forwarder", true)
	rc := compute(t, lines, Options{})
	for code, want := range map[string]string{
		CodeCaptureGap:    "an HTTP/2 exchange that capture cannot read (h2, 2 times)",
		CodeMissedActions: "events lost, the pipeline fell behind (channel-full)",
	} {
		if got := rc.GapKinds[code]; got != want {
			t.Errorf("GapKinds[%s] = %q, want %q", code, got, want)
		}
	}
	if rc.GapKinds[CodeNoRunEnd] != "" {
		t.Error("a code that counts no gap lines has kinds")
	}
	var text bytes.Buffer
	if err := rc.Text(&text); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		gaps.MissedWords(1, 4) + ": events lost, the pipeline fell behind (channel-full).",
		gaps.CaptureWords(2) + ": an HTTP/2 exchange that capture cannot read (h2, 2 times).",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the text receipt lacks %q:\n%s", want, text.String())
		}
	}
	// The JSON sentence is unchanged.
	if got := coverageFields(rc)["record"]; got != gaps.MissedWords(1, 4) {
		t.Errorf("the JSON's coverage sentence changed: %q", got)
	}
}

// TestStandingAnswerGapsAreNoLostAction: the three lines a run writes about the answers it kept across a restart, the
// ones it did not, and one a person took back say what was decided, not what went unrecorded. Read as lost actions
// they would put "tego knows it missed some actions" on every run whose contract asks to keep answers.
func TestStandingAnswerGapsAreNoLostAction(t *testing.T) {
	for _, g := range []record.GapPayload{
		{What: record.GapEnforce, Why: record.GapStandingCarried},
		{What: record.GapEnforce, Why: record.GapStandingNotCarried},
		{What: record.GapEnforce, Why: record.GapStandingForgotten},
	} {
		lines := pausedAndBlockedRun(line{kind: record.KindGap, at: 8 * time.Second, payload: g})
		lines[0] = start("forwarder", true)
		rc := compute(t, lines, Options{})
		if got, ok := coverageFields(rc)["record"]; ok {
			t.Errorf("%s reads as a lost action: %q", g.Why, got)
		}
		if !rc.Coverage.Complete {
			t.Errorf("a run with a %s line is not complete: %+v", g.Why, rc.Coverage)
		}
	}
}

// TestAReceiptNamesTheRunAStandingAnswerWasGivenIn: a use of an answer carried from the agent's earlier run says which run,
// and the run says how many it started with and where from; a run that started with none has neither key.
func TestAReceiptNamesTheRunAStandingAnswerWasGivenIn(t *testing.T) {
	const from = "r-0123abcd-0123456789abc-abc123"
	lines := []line{
		start("forwarder", true),
		{kind: record.KindGap, at: time.Second, payload: record.GapPayload{What: record.GapEnforce, Why: record.GapStandingCarried,
			Standing: &record.StandingChange{Run: from, Head: strings.Repeat("d", 64), Count: 2}}},
		{kind: record.KindAsk, at: 2 * time.Second, payload: map[string]any{"ask_id": "q-1", "op": "read", "target": "/data/f"}},
		{kind: record.KindAnswer, at: 2 * time.Second, payload: map[string]any{"ask_id": "q-1", "by": "standing:q-0", "approved": true, "standing_run": from}},
		end(10*time.Second, 0),
	}
	rc := compute(t, lines, Options{})
	if rc.Asks.Carried == nil || rc.Asks.Carried.Count != 2 || rc.Asks.Carried.FromRun != from {
		t.Fatalf("carried = %+v", rc.Asks.Carried)
	}
	if len(rc.Asks.List) != 1 || rc.Asks.List[0].StandingRun != from {
		t.Fatalf("asks = %+v, want the use to name %s", rc.Asks.List, from)
	}
	var text strings.Builder
	if err := rc.Text(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rc.Summary(), "asked you 0 times") || !strings.Contains(text.String(), "  1 of them took an answer given for always, so nobody was asked again.\n") {
		t.Errorf("an answer given for always counts as a question: %s\n%s", rc.Summary(), text.String())
	}
	b, err := json.Marshal(compute(t, []line{start("forwarder", true), end(10*time.Second, 0)}, Options{}))
	if err != nil || bytes.Contains(b, []byte("carried")) || bytes.Contains(b, []byte("standing_run")) {
		t.Fatalf("a run that started with none names carried answers: %v %s", err, b)
	}
}

// TestAReceiptSaysWhatAYesCovered: a receipt lists the question about a removal with what a yes to it covers, and its text
// says so under a yes alone.
func TestAReceiptSaysWhatAYesCovered(t *testing.T) {
	asked := func(id string, covers bool) line {
		p := map[string]any{"ask_id": id, "hold": "mutation", "op": record.FSUnlink, "target": "/p/" + id}
		if covers {
			p["covers_create"] = true
		}
		return line{kind: record.KindAsk, at: time.Second, payload: p}
	}
	answered := func(id, no string) line {
		return line{kind: record.KindAnswer, at: 2 * time.Second, payload: map[string]any{"ask_id": id, "by": "uid:1000 pid:9", "approved": no == "", "answer_reason": no}}
	}
	rc := compute(t, []line{start("forwarder", true),
		asked("q-1", true), answered("q-1", ""),
		asked("q-2", true), answered("q-2", "ask-denied"),
		asked("q-3", false), answered("q-3", ""),
		end(10*time.Second, 0)}, Options{})
	if l := rc.Asks.List; len(l) != 3 || !l[0].CoversCreate || !l[1].CoversCreate || l[2].CoversCreate {
		t.Fatalf("asks = %+v", l)
	}
	var b bytes.Buffer
	if err := rc.Text(&b); err != nil {
		t.Fatal(err)
	}
	sentence := record.CoversCreateWords(record.FSUnlink, true)
	before, after, _ := strings.Cut(b.String(), sentence)
	if after == "" || strings.Contains(after, sentence) || !strings.Contains(before, "q-1") || strings.Contains(before, "q-2") {
		t.Fatalf("the text should say %q once, under q-1:\n%s", sentence, b.String())
	}
}
