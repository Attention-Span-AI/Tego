// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"fmt"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A start that fails with permission denied is marked decision_lost only when a loss the run stated could have held its
// decision (public issue 65). judgeLostNarrowing holds a run's ledger to that on a real overrun: the agent starts the probe
// (out/nx/git: a program the command rules match, which the file's own access list refuses the agent: EACCES from the file,
// not from Tego) once before the storm, over and over during it, and once more long after it. The probe is chosen so that the
// kernel owns its result line: a file with no execute bit is refused by the supervisor itself (execRefused, reached because the
// run has command rules), which writes a line with no errno and drops the kernel's result, so such a start is never a
// permission-denied line of the record. The first and the last start are far from every loss and must carry no mark; every
// start whose result time lies inside a loss window carries it; a start far from every window carries none.

// lostNarrowMinWindowRecords is the records the ring must have lost, in windows that meet the storm's starts, before a
// storm start without the mark is a failure: a burst of a few records can fall between two starts and leave every one of them
// rightly unmarked.
const lostNarrowMinWindowRecords = 50

// narrowVerdict is the judgement: the problems that fail the cell, the notes it logs, and whether the ring really lost records
// (without it the narrowing was not exercised on a real loss, which the cell reports and does not claim).
type narrowVerdict struct {
	problems, notes []string
	exercised       bool
}

// lostNarrowFarNS is the recorder's flush interval (5 s) plus a margin: a start further than this from every loss window
// has no loss that could have held its decision.
const lostNarrowFarNS = 7e9

// isProbeStart reports whether a line is a failed start of the probe.
func isProbeStart(e map[string]any) bool {
	if e["kind"] != "exec" || e["syscall_ret"] != float64(-13) {
		return false
	}
	for _, k := range []string{"path", "attempt_path"} {
		if p, _ := e[k].(string); strings.HasSuffix(p, "out/nx/git") {
			return true
		}
	}
	return false
}

func namesGap(e map[string]any, why string) bool {
	list, _ := e["decision_lost"].([]any)
	return slices.Contains(list, any(why))
}

// judgeLostNarrowing decides one run's ledger, whose exec lines are in the order the ledger holds them.
func judgeLostNarrowing(events []map[string]any) narrowVerdict {
	var v narrowVerdict
	var starts []map[string]any
	for _, e := range events {
		if isProbeStart(e) {
			starts = append(starts, e)
		}
	}
	if len(starts) < 3 {
		v.problems = append(v.problems, fmt.Sprintf("%d starts of out/nx/git failed with permission denied in the ledger, want an early one, some during the storm and a late one", len(starts)))
		return v
	}
	early, late, storm := starts[0], starts[len(starts)-1], starts[1:len(starts)-1]
	windows := gapWindows(events)["ringbuf-full"]
	lost := gapCounts(events)["ringbuf-full"]
	if lost == 0 {
		v.notes = append(v.notes, fmt.Sprintf("the ring lost no record in this run (%d starts of out/nx/git): the narrowing was NOT exercised by a real loss", len(starts)))
		for _, s := range starts {
			if namesGap(s, "ringbuf-full") {
				v.problems = append(v.problems, fmt.Sprintf("a start names ringbuf-full in a run with no such gap: %v", s))
			}
		}
		return v
	}
	v.exercised = true
	if len(windows) == 0 {
		v.problems = append(v.problems, "the run lost records and its ringbuf-full gap line carries no lost_windows")
	}
	if namesGap(early, "ringbuf-full") {
		v.problems = append(v.problems, fmt.Sprintf("the start before the storm carries ringbuf-full: %v", early))
	}
	if namesGap(late, "ringbuf-full") {
		v.problems = append(v.problems, fmt.Sprintf("the start after the storm (long after the last loss) carries ringbuf-full: %v", late))
	}
	marked := 0
	for _, s := range storm {
		if namesGap(s, "ringbuf-full") {
			marked++
		}
	}
	first, _ := storm[0]["mono_ns"].(float64)
	last, _ := storm[len(storm)-1]["mono_ns"].(float64)
	inStorm := 0.0
	for _, w := range windows {
		if (w[0] == 0 || w[0] <= last) && (w[1] == 0 || w[1] >= first) {
			inStorm++
		}
	}
	v.notes = append(v.notes, fmt.Sprintf("the ring lost %d records in %d windows (%v of them meet the storm's starts); %d of %d starts inside the storm carry ringbuf-full; the first and the last start carry none", lost, len(windows), inStorm, marked, len(storm)))
	// The check a reader can make from the record alone (spec/record/v1/README.md): a start whose result time (its mono_ns) lies
	// inside a bounded ringbuf-full window carries the mark. It is exact while no window was joined (fewer than the bound) and
	// every window is bounded; a joined or open window may cover a start that was rightly left unmarked, and the weaker rule stays.
	exact := len(windows) > 0 && len(windows) < record.MaxLostWindows
	for _, w := range windows {
		exact = exact && w[0] != 0 && w[1] != 0
	}
	// Every start is placed against the windows, joined or not: a joined window spans both the windows it joined, so the union
	// of the windows always covers every loss, and a start far from the union has no loss that could have held its decision.
	inside, insideMarked, near, nearMarked, far, farMarked := 0, 0, 0, 0, 0, 0
	maxLag := 0.0
	for _, s := range starts {
		at, _ := s["mono_ns"].(float64)
		in, close := false, false
		dist := -1.0 // the distance to the nearest window, of a start outside all
		for _, w := range windows {
			lo, hi := w[0], w[1]
			if lo == 0 {
				lo = at
			}
			if hi == 0 {
				hi = at
			}
			if lo <= at && at <= hi {
				in = true
			}
			d := 0.0
			if at < lo {
				d = lo - at
			} else if at > hi {
				d = at - hi
			}
			if dist < 0 || d < dist {
				dist = d
			}
		}
		close = dist >= 0 && dist <= lostNarrowFarNS
		marked := namesGap(s, "ringbuf-full")
		switch {
		case in:
			inside++
			if marked {
				insideMarked++
			} else if exact {
				v.problems = append(v.problems, fmt.Sprintf("a start whose result time %.0f lies inside a ringbuf-full window carries no ringbuf-full (windows %v): %v", at, windows, s))
			}
		case close:
			near++
			if marked {
				nearMarked++
				maxLag = max(maxLag, dist)
			}
		default:
			far++
			if marked {
				farMarked++
				v.problems = append(v.problems, fmt.Sprintf("a start whose result time %.0f lies more than 7 s from every ringbuf-full window carries ringbuf-full (windows %v): %v", at, windows, s))
			}
		}
	}
	v.notes = append(v.notes, fmt.Sprintf("%d starts of out/nx/git in all (windows exact: %v): %d inside a window (%d marked, %d not), %d outside but within 7 s of one (%d marked, at most %.0f ms from it), %d farther (%d marked)",
		len(starts), exact, inside, insideMarked, inside-insideMarked, near, nearMarked, maxLag/1e6, far, farMarked))
	if exact {
		if inside == 0 {
			v.exercised = false
			v.notes = append(v.notes, "no start of out/nx/git met a loss window: the mark on a start inside a loss was NOT exercised")
		}
		return v
	}
	v.notes = append(v.notes, "a window is joined or open: the exact check is not made, only that a sustained loss marks a start")
	switch {
	case marked == 0 && inStorm > 0 && lost >= lostNarrowMinWindowRecords:
		v.problems = append(v.problems, fmt.Sprintf("the ring lost %d records during the storm and no start inside it carries ringbuf-full", lost))
	case marked == 0:
		v.notes = append(v.notes, "no start inside the storm carries the mark and the loss was small: not a failure")
	}
	return v
}
