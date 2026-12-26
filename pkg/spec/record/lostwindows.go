// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	jsonv2 "encoding/json/v2"
	"slices"
)

// lostWindowWhys are the gaps whose records an exec line's decision_lost or decision_unread is decided against, so the
// gaps that may carry lost_windows: the ring's lost counter, the recorder's dropped decision fragments and the samples it
// could not decode.
var lostWindowWhys = [...]string{DecisionLostRingbufFull, DecisionLostFragmentOverflow, DecisionUnreadMalformed}

// validateLostWindows checks a gap's lost_windows (GapPayload.LostWindows), raw, on a line of a ledger at revision minor.
// It is added at revision 42 (MinorAttemptMarks), so a ledger below it is refused [below-minor]. It stands on a gap
// what=record of one of the three whys above and only there, with a count; it holds one to MaxLostWindows windows, each
// with a count of 1 or more, a start no later than its end when both are given, sorted by start, and together no more
// records than the gap's count; the process of a window (pid with start_ns, both or neither) is on a window
// of dropped records of one process alone (exec-fragment-overflow, malformed-record), never on the ring's. A reader that does not know the field ignores it (docs/VERSIONING.md section 2).
func (e *Event) validateLostWindows(minor int, fields []field, raw []byte) error {
	const f = "gap.lost_windows"
	if err := belowMinor(f, true, minor, MinorAttemptMarks); err != nil {
		return err
	}
	var what, why string
	var count int
	for _, fl := range fields {
		switch fl.key {
		case "what":
			_ = jsonv2.Unmarshal(fl.val, &what)
		case "why":
			_ = jsonv2.Unmarshal(fl.val, &why)
		case "count":
			_ = jsonv2.Unmarshal(fl.val, &count)
		}
	}
	var ws []LostWindow
	if err := decodeField(f, raw, &ws); err != nil {
		return err
	}
	switch {
	case what != GapRecord || !slices.Contains(lostWindowWhys[:], why):
		return fieldErr("lost-windows", f, "on a gap what %q why %q, not on a record gap of %v", what, why, lostWindowWhys)
	case len(ws) == 0 || len(ws) > MaxLostWindows:
		return fieldErr("lost-windows", f, "%d windows, want 1 to %d", len(ws), MaxLostWindows)
	}
	sum := 0
	for i, w := range ws {
		at := f
		switch {
		case w.Count < 1:
			return fieldErr("lost-windows", at+".count", "window %d counts %d records, want 1 or more", i, w.Count)
		case w.ToMonoNS != 0 && w.FromMonoNS > w.ToMonoNS:
			return fieldErr("lost-windows", at, "window %d starts at %d, after it ends at %d", i, w.FromMonoNS, w.ToMonoNS)
		case i > 0 && w.FromMonoNS < ws[i-1].FromMonoNS:
			return fieldErr("lost-windows", at, "window %d starts before window %d: the list is not sorted by start", i, i-1)
		case (w.PID != 0) != (w.StartNS != 0) || w.PID < 0:
			return fieldErr("lost-windows", at+".pid", "window %d names a process by pid and start_ns together or not at all", i)
		case w.PID != 0 && why == DecisionLostRingbufFull:
			return fieldErr("lost-windows", at+".pid", "window %d names a process on a gap why %q, not on one of dropped records", i, why)
		}
		sum += w.Count
	}
	if count < 1 || sum > count {
		return fieldErr("lost-windows", f, "the windows hold %d records, the gap counts %d", sum, count)
	}
	return nil
}
