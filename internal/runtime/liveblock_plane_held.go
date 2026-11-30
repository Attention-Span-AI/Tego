// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A held unblock (ADR 0124, amendment 2026-11-21, and its note of 2026-11-26). The kernel refuses more than an unblock for
// a while lifts in three ways, never less:
//   - the row of an object is shared with another block, and the row holds one instant for all its classes
//     (blockRow.collapse): the kernel refuses a lifted block's class from the earliest instant of the row, which is now when
//     a block is in force there and later when another block comes back sooner;
//   - a class is refused whole for the run (the state's overflow bits: a walk that could not key a block, a full map, the
//     ids given out, the chase), which covers every lifted block's objects of that class;
//   - the launcher cannot give the kernel the instant at all (its clock is not mapped), so every class of every object is
//     refused.
//
// The record says so rather than leaving "lifted" standing: one gap live-unblock-held per time limit, hold and start, and
// one gap live-unblock-held-ended when a hold that was said ends before its time limit does.

// The classes of a held report (bits of heldReport.classes).
const (
	heldRead uint8 = 1 << iota
	heldWrite
	heldGuard
)

// heldWhy is why the kernel keeps refusing what an unblock lifts.
type heldWhy uint8

const (
	// heldShared: another block's row shares the object, in force now.
	heldShared heldWhy = iota
	// heldSooner: another block's row shares the object and comes back in force sooner than this one.
	heldSooner
	// heldClock: this launcher cannot read its time namespace's boot offset, so no instant is given to the kernel.
	heldClock
	// heldInstant: the launcher could not give the kernel this limit's instant (none pinned, or not a limit to come).
	heldInstant
	// heldWhole: a class is refused whole for the run while a block's objects cannot be keyed.
	heldWhole
)

// heldReport is one unblock for a while whose objects the kernel keeps refusing in part until its time ends.
type heldReport struct {
	// key is the block's Entry.Key, deadlineKey its limit's DeadlineKey.
	key, deadlineKey string
	value            string
	until            time.Time
	// start is when the refusal begins, when that is later than now (another block comes back in force then); zero:
	// the kernel refuses already.
	start   time.Time
	classes uint8
	// objects counts the block's objects held when the line was written (0: not counted, the block's every object).
	objects int
	why     heldWhy
}

// said names the hold a line is written for: the block's value and limit, why and from when. It is what a launcher that
// starts again reads back from the record (parseHeld) to know what was said, so it holds only what the text holds.
func (h heldReport) said() string {
	return strings.Join([]string{h.value, h.until.UTC().Format(time.RFC3339), strconv.Itoa(int(h.why)), h.start.UTC().Format(time.RFC3339)}, "\x00")
}

// heldReports works out, for each block lifted for a while that has not begun, what the kernel still refuses of what
// it lifts, from the state the pass ended in: rows are the rows the pass handed the fill, by key, held each block's own
// rows, and over the classes the state refuses whole (bpf.PlaneBlockRead, bpf.PlaneBlockWrite), which the fill's failures
// and the walks that gave up are in. A block's class c at an object is held by a shared row when the merged row's instant
// for c is this block's (so no other block justifies the refusal) and the row's one collapsed instant is earlier (the kernel
// refuses all its classes from then; objects are grouped by that instant). A block whose rows were not given the kernel an
// instant at all (fromOf 0 while it has not begun) is held wholly, and a class refused whole is held for every lifted
// block that asks it.
func (p *planeBlocks) heldReports(entries []liveblock.Entry, held map[string]map[blockKey]blockRow, rows map[blockKey]*blockObj,
	over uint32, pins map[string]time.Duration, now liveblock.Clock) []heldReport {
	// startOf names the wall time each lifted block's kernel instant stands for, to say from when a row refuses.
	startOf := map[uint64]time.Time{}
	for _, e := range entries {
		if fsBlock(e) && !e.From.IsZero() {
			if k := p.fromOf(e, pins, now); k != 0 {
				startOf[k] = e.From
			}
		}
	}
	var out []heldReport
	for _, e := range entries {
		if !fsBlock(e) || e.From.IsZero() {
			continue
		}
		dk := liveblock.DeadlineKey(e.Key(), e.From)
		pin, ok := pins[dk]
		if liveblock.Begun(e.From, pin, ok, now) {
			continue
		}
		own := held[e.Key()]
		base := heldReport{key: e.Key(), deadlineKey: dk, value: e.Value, until: e.From}
		from := p.fromOf(e, pins, now)
		if from == 0 {
			// Nothing was lifted in the kernel: every class of every object is refused.
			r := base
			r.why, r.objects = heldInstant, len(own)
			if !p.bootMapped {
				r.why = heldClock
			}
			for _, row := range own {
				r.classes |= classBits(row.read, row.write, row.guard)
			}
			if r.classes == 0 { // a block whose walk keyed nothing: its kind's classes are refused whole
				r.classes = heldGuard | kindBits(e.Kind)
			}
			out = append(out, r)
			continue
		}
		// A class refused whole for the run: every action of it, on every file, whatever the rows say.
		var whole uint8
		if over&bpf.PlaneBlockRead != 0 && kindBits(e.Kind)&heldRead != 0 {
			whole |= heldRead
		}
		if over&bpf.PlaneBlockWrite != 0 {
			whole |= (kindBits(e.Kind) & heldWrite) | heldGuard
		}
		if whole != 0 {
			r := base
			r.why, r.classes = heldWhole, whole
			out = append(out, r)
		}
		groups := map[time.Time]*heldReport{}
		for key, row := range own {
			o, ok := rows[key]
			if !ok {
				continue
			}
			m := o.row
			collapsed := m.collapse()
			var bits uint8
			for _, c := range [...]struct {
				bit  uint8
				id   uint16
				from uint64
			}{{heldRead, row.read, m.fromRead}, {heldWrite, row.write, m.fromWrite}, {heldGuard, row.guard, m.fromGuard}} {
				if c.id != 0 && c.from == from && collapsed < from {
					bits |= c.bit
				}
			}
			bits &^= whole
			if bits == 0 {
				continue
			}
			var start time.Time
			why := heldShared
			if collapsed != 0 {
				var ok bool
				if start, ok = startOf[collapsed]; !ok {
					continue // not a block's instant: nothing this block can say about it
				}
				why = heldSooner
			}
			g := groups[start]
			if g == nil {
				r := base
				r.start, r.why = start, why
				g = &r
				groups[start] = g
			}
			g.classes |= bits
			g.objects++
		}
		for _, g := range groups {
			out = append(out, *g)
		}
	}
	slices.SortFunc(out, func(a, b heldReport) int { return strings.Compare(a.said(), b.said()) })
	return out
}

// kindBits are the held bits of the classes a block of kind k asks for (its guard class apart).
func kindBits(k liveblock.Kind) uint8 {
	var b uint8
	if k.Access()&liveblock.AccessRead != 0 {
		b |= heldRead
	}
	if k.Access()&liveblock.AccessWrite != 0 {
		b |= heldWrite
	}
	return b
}

// classBits are the held bits of the classes that have an id.
func classBits(read, write, guard uint16) uint8 {
	var b uint8
	if read != 0 {
		b |= heldRead
	}
	if write != 0 {
		b |= heldWrite
	}
	if guard != 0 {
		b |= heldGuard
	}
	return b
}

// classWords names the classes as the refusals they are: reads, writes, and moves (a delete, rename or link of the
// object, which every block's guard class refuses).
func classWords(classes uint8) string {
	var w []string
	if classes&heldRead != 0 {
		w = append(w, "reads")
	}
	if classes&heldWrite != 0 {
		w = append(w, "writes")
	}
	if classes&heldGuard != 0 {
		w = append(w, "moves")
	}
	switch len(w) {
	case 0:
		return ""
	case 1:
		return w[0]
	}
	return strings.Join(w[:len(w)-1], ", ") + " and " + w[len(w)-1]
}

// reasonWords is the end of a held line: why the kernel keeps refusing. start is the instant another block comes back
// in force (heldSooner), which the line gives before it.
func reasonWords(why heldWhy) string {
	switch why {
	case heldShared:
		return "another block in force shares them"
	case heldSooner:
		return "another block that comes back in force sooner shares them"
	case heldClock:
		return "this run's launcher cannot read its time namespace's boot offset"
	case heldWhole:
		return "a block of this run cannot be keyed whole, so the kernel refuses that class for the whole run"
	case heldInstant:
	}
	return "this run's launcher could not give the kernel this limit's instant"
}

// scope is the part of a held line that says on what: the block's objects counted, or every file of the run for a class
// refused whole.
func (h heldReport) scope() string {
	switch {
	case h.why == heldWhole:
		return "on every file of the run"
	case h.objects > 0:
		return "on " + strconv.Itoa(h.objects) + " of the block's objects"
	}
	return "on the block's objects"
}

// from is " from <start>" when the refusal begins later than now, else nothing.
func (h heldReport) from() string {
	if h.start.IsZero() {
		return ""
	}
	return " from " + h.start.UTC().Format(time.RFC3339)
}

// text is the line's binary: the block's value, then what the kernel keeps refusing, on what, from when (when later than
// now) until when, and why.
func (h heldReport) text() string {
	return record.Printable(h.value + ": the kernel keeps refusing " + classWords(h.classes) + " " + h.scope() + h.from() +
		" until " + h.until.UTC().Format(time.RFC3339) + ": " + reasonWords(h.why))
}

// endedText is the binary of the line that ends a hold before its time limit: the classes that are no longer refused
// beyond what the block's own limit says, written as the line it ends is (same value, start, limit and reason), so a
// reader pairs them and a launcher that starts again can tell which holds are over.
func (h heldReport) endedText(released uint8) string {
	return record.Printable(h.value + ": the kernel no longer keeps refusing " + classWords(released) + " " + h.scope() + h.from() +
		" before " + h.until.UTC().Format(time.RFC3339) + ": " + reasonWords(h.why))
}

var (
	heldRE = regexp.MustCompile(`^(.*?): the kernel (keeps|no longer keeps) refusing (.+?) on (?:\d+ of )?(?:the block's objects|every file of the run)` +
		`(?: from (\S+))? (?:until|before) (\S+): (.*)$`)
	reasons = []heldWhy{heldShared, heldSooner, heldClock, heldWhole, heldInstant}
)

// parseHeld reads a live-unblock-held line's text (ended false) or a live-unblock-held-ended line's (ended true) back: the
// report it names with the classes the line carries, ok false for any text this build did not write.
func parseHeld(text string, ended bool) (h heldReport, ok bool) {
	m := heldRE.FindStringSubmatch(text)
	if m == nil || (m[2] == "no longer keeps") != ended {
		return heldReport{}, false
	}
	h.value = m[1]
	for _, c := range []struct {
		word string
		bit  uint8
	}{{"reads", heldRead}, {"writes", heldWrite}, {"moves", heldGuard}} {
		if strings.Contains(m[3], c.word) {
			h.classes |= c.bit
		}
	}
	var err error
	if m[4] != "" {
		if h.start, err = time.Parse(time.RFC3339, m[4]); err != nil {
			return heldReport{}, false
		}
	}
	if h.until, err = time.Parse(time.RFC3339, m[5]); err != nil {
		return heldReport{}, false
	}
	for _, w := range reasons {
		if reasonWords(w) == m[6] {
			h.why = w
			return h, h.classes != 0
		}
	}
	return heldReport{}, false
}
