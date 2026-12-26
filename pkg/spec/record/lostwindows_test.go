// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"encoding/json"
	"testing"
	"time"
)

// lostGap is the gap line the recorder writes for the records it lost, with the windows it placed them in
// (GapPayload.LostWindows).
func lostGap(t *testing.T, f func(*Event, map[string]any)) *Event {
	t.Helper()
	p := map[string]any{"what": GapRecord, "why": DecisionLostRingbufFull, "count": 7, "lost_windows": []LostWindow{
		{FromMonoNS: 1000, ToMonoNS: 2000, Count: 3}, {FromMonoNS: 5000, ToMonoNS: 5100, Count: 4}}}
	e := &Event{V: Version, Kind: KindGap, Source: SourceSupervisor, Run: "r-00000000-000000000000a-aaaaaa", Agent: "retriever",
		TS: time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)}
	if f != nil {
		f(e, p)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	e.Payload = b
	if err := e.Validate(); err != nil {
		t.Fatalf("the envelope is not valid: %v", err)
	}
	return e
}

// TestGapLostWindows (record_minor 42): a gap of the records the recorder lost may say when, in windows. It is refused
// below revision 42 [below-minor] and, at 42, [lost-windows] when it is on any other gap, empty, over the bound, out of
// order, reversed, holding a window of no records, holding more records than the gap counts, or naming a process
// where only a fragment's window may.
func TestGapLostWindows(t *testing.T) {
	win := func(ws ...LostWindow) func(*Event, map[string]any) {
		return func(_ *Event, p map[string]any) { p["lost_windows"] = ws }
	}
	many := make([]LostWindow, MaxLostWindows+1)
	for i := range many {
		many[i] = LostWindow{FromMonoNS: uint64(i + 1), ToMonoNS: uint64(i + 2), Count: 1}
	}
	for _, c := range []struct {
		name  string
		minor int
		f     func(*Event, map[string]any)
		code  string
	}{
		{"ring loss at 42", MinorAttemptMarks, nil, ""},
		{"at 41, the revision of the first release candidates", MinorEveryLaunch, nil, "below-minor"},
		{"at 40", MinorAppliedLimits, nil, "below-minor"},
		{"at 31", MinorLearn, nil, "below-minor"},
		{"a window with no start", MinorAttemptMarks, win(LostWindow{ToMonoNS: 90, Count: 7}), ""},
		{"a window with no end", MinorAttemptMarks, win(LostWindow{FromMonoNS: 90, Count: 7}), ""},
		{"a window with no bounds", MinorAttemptMarks, win(LostWindow{Count: 7}), ""},
		{"fewer records than the gap counts", MinorAttemptMarks, win(LostWindow{FromMonoNS: 1, ToMonoNS: 2, Count: 3}), ""},
		{"a fragment's process and moment", MinorAttemptMarks, func(_ *Event, p map[string]any) {
			p["why"], p["count"] = DecisionLostFragmentOverflow, 1
			p["lost_windows"] = []LostWindow{{FromMonoNS: 9, ToMonoNS: 9, Count: 1, PID: 4242, StartNS: 1000}}
		}, ""},
		{"a sample that could not be decoded", MinorAttemptMarks, func(_ *Event, p map[string]any) {
			p["why"], p["count"] = DecisionUnreadMalformed, 5
			p["lost_windows"] = []LostWindow{{ToMonoNS: 9, Count: 1}}
		}, ""},
		{"the bound", MinorAttemptMarks, func(_ *Event, p map[string]any) {
			p["lost_windows"], p["count"] = many[:MaxLostWindows], MaxLostWindows
		}, ""},
		{"over the bound", MinorAttemptMarks, func(_ *Event, p map[string]any) { p["lost_windows"], p["count"] = many, len(many) }, "lost-windows"},
		{"empty", MinorAttemptMarks, win(), "lost-windows"},
		{"another gap", MinorAttemptMarks, func(_ *Event, p map[string]any) { p["why"] = "dropped" }, "lost-windows"},
		{"a gap of another what", MinorAttemptMarks, func(_ *Event, p map[string]any) { p["what"] = GapEnforce }, "lost-windows"},
		{"no count", MinorAttemptMarks, func(_ *Event, p map[string]any) { delete(p, "count") }, "lost-windows"},
		{"a window of no records", MinorAttemptMarks, win(LostWindow{FromMonoNS: 1, ToMonoNS: 2, Count: 0}), "lost-windows"},
		{"reversed", MinorAttemptMarks, win(LostWindow{FromMonoNS: 9, ToMonoNS: 2, Count: 7}), "lost-windows"},
		{"out of order", MinorAttemptMarks, win(LostWindow{FromMonoNS: 9, ToMonoNS: 10, Count: 3}, LostWindow{FromMonoNS: 2, ToMonoNS: 3, Count: 4}), "lost-windows"},
		{"more records than the gap counts", MinorAttemptMarks, win(LostWindow{FromMonoNS: 1, ToMonoNS: 2, Count: 8}), "lost-windows"},
		{"a pid with no start time", MinorAttemptMarks, func(_ *Event, p map[string]any) {
			p["why"], p["count"] = DecisionLostFragmentOverflow, 1
			p["lost_windows"] = []LostWindow{{FromMonoNS: 9, ToMonoNS: 9, Count: 1, PID: 4242}}
		}, "lost-windows"},
		{"a process on a ring window", MinorAttemptMarks, win(LostWindow{FromMonoNS: 1, ToMonoNS: 2, Count: 7, PID: 4242, StartNS: 1000}), "lost-windows"},
		{"a string", MinorAttemptMarks, func(_ *Event, p map[string]any) { p["lost_windows"] = "1-2" }, "lost-windows"},
		{"a key spelt otherwise", MinorAttemptMarks, func(_ *Event, p map[string]any) {
			p["Lost_Windows"] = p["lost_windows"]
			delete(p, "lost_windows")
		}, "field-case"},
	} {
		if got := FieldCode(lostGap(t, c.f).ValidateAt(c.minor)); got != c.code {
			t.Errorf("%s: [%s], want [%s]", c.name, got, c.code)
		}
	}
}

// TestLostWindowsAreKeptOnTheLine: the Writer never moves the field to a blob, and a gap without it validates as before at
// every revision (an older recorder writes none).
func TestLostWindowsAreKeptOnTheLine(t *testing.T) {
	if !IsMVPField(KindGap, "lost_windows") || !IsMVPField(KindGap, "Lost_Windows") || IsMVPField(KindExec, "lost_windows") {
		t.Fatal("lost_windows is a gap line's reserved field and no other kind's")
	}
	e := lostGap(t, func(_ *Event, p map[string]any) { delete(p, "lost_windows") })
	for _, m := range []int{MinorLearn, MinorAppliedLimits, MinorAttemptMarks} {
		if err := e.ValidateAt(m); err != nil {
			t.Errorf("a ringbuf-full gap without lost_windows at %d: %v", m, err)
		}
	}
}

// TestLostWindowsKeysFrozen pins the window's keys (docs/VERSIONING.md section 2: only additions within v1).
func TestLostWindowsKeysFrozen(t *testing.T) {
	if got := jsonNames(LostWindow{}); len(got) != 5 || got[0] != "from_mono_ns" || got[1] != "to_mono_ns" || got[2] != "count" || got[3] != "pid" || got[4] != "start_ns" {
		t.Fatalf("LostWindow keys %v", got)
	}
}
