// SPDX-License-Identifier: AGPL-3.0-only

package observe

import (
	"slices"

	"github.com/attention-span-ai/tego/pkg/spec/record"
	"golang.org/x/sys/unix"
)

// A failed start (an exec result with EACCES) whose decision record is missing names the losses that could have held it
// (record.ExecPayload.DecisionLost, DecisionUnread). A loss could have held the decision of an attempt only when it
// happened while the attempt was under way: from the supervisor's stamp before it let the exec continue (the attempt's
// first evidence) to the exec's result, whose sample the kernel reserves after the decision's. So the recorder places each
// loss in time, as a window, and the gap line says the same (record.GapPayload.LostWindows):
//
//   - the ring's lost counter (ringbuf-full) is one counter for the run's one ring, read by pollLost. The loss lies between
//     the instant of the previous reading and the instant of this one, and the instants lie inside the clock reads that
//     bracket each reading, so the window is from the earlier read's start to the later read's end: never narrower than the
//     truth. With no baseline (the counter could not be read at start) the first window has no start.
//   - a decision fragment the recorder overwrote (exec-fragment-overflow) is lost at the moment the kernel stamped it, in
//     the process that made it: the window is that moment, with the process.
//   - a sample that could not be decoded (malformed-record) has no readable header, so no time of its own: it lies
//     somewhere before it was read, and the window has no start.
//
// A window is open on a side (0) when the recorder cannot bound it there: it then covers every attempt on that side.

// lostWindow is the record's own window: the recorder keeps what it will write.
type lostWindow = record.LostWindow

// lossLog is one gap's windows, sorted by start and bounded by record.MaxLostWindows.
type lossLog struct {
	ws []lostWindow
}

// add puts w in its place by start. Past the bound the two windows nearest in time are joined into one spanning both, so
// the log only ever says a loss may have happened over longer.
func (l *lossLog) add(w lostWindow) {
	i, _ := slices.BinarySearchFunc(l.ws, w, func(a, b lostWindow) int {
		switch {
		case a.FromMonoNS < b.FromMonoNS:
			return -1
		case a.FromMonoNS > b.FromMonoNS:
			return 1
		}
		return 0
	})
	l.ws = slices.Insert(l.ws, i, w)
	for len(l.ws) > record.MaxLostWindows {
		l.joinNearest()
	}
}

// joinNearest joins the neighbouring pair with the least time between them (a pair that overlaps has none).
func (l *lossLog) joinNearest() {
	best, bestGap := 0, ^uint64(0)
	for i := 0; i+1 < len(l.ws); i++ {
		var gap uint64
		if a, b := l.ws[i], l.ws[i+1]; a.ToMonoNS != 0 && b.FromMonoNS > a.ToMonoNS {
			gap = b.FromMonoNS - a.ToMonoNS
		}
		if gap < bestGap {
			best, bestGap = i, gap
		}
	}
	a, b := l.ws[best], l.ws[best+1]
	j := lostWindow{FromMonoNS: min(a.FromMonoNS, b.FromMonoNS), Count: a.Count + b.Count}
	if a.FromMonoNS == 0 || b.FromMonoNS == 0 {
		j.FromMonoNS = 0
	}
	if a.ToMonoNS != 0 && b.ToMonoNS != 0 {
		j.ToMonoNS = max(a.ToMonoNS, b.ToMonoNS)
	}
	if a.PID == b.PID && a.StartNS == b.StartNS {
		j.PID, j.StartNS = a.PID, a.StartNS
	}
	l.ws[best] = j
	l.ws = slices.Delete(l.ws, best+1, best+2)
}

// couldHold reports whether a loss of w could have held the decision of an attempt of the process (pid, start) that began at
// from (0 when its start is not known) and failed at to. A window a side of which is open reaches over that side.
func couldHold(w lostWindow, pid uint32, start, from, to uint64) bool {
	if w.PID != 0 && (w.PID != int(pid) || w.StartNS != start) {
		return false
	}
	return (w.FromMonoNS == 0 || w.FromMonoNS <= to) && (w.ToMonoNS == 0 || w.ToMonoNS >= from)
}

// holds reports whether any window of the log could have held such a decision.
func (l *lossLog) holds(pid uint32, start, from, to uint64) bool {
	if l == nil {
		return false
	}
	return slices.ContainsFunc(l.ws, func(w lostWindow) bool { return couldHold(w, pid, start, from, to) })
}

// monoNow is CLOCK_MONOTONIC in nanoseconds, the clock of bpf_ktime_get_ns and of every sample's header, or 0 when it cannot
// be read (a window then stays open on that side). Options.Mono replaces it in tests.
func (r *Recorder) monoNow() uint64 {
	if r.opts.Mono != nil {
		return r.opts.Mono()
	}
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return uint64(ts.Nano())
}

// lose counts n records of the gap why and places them in the window w. It is the one way a gap that decisions are judged
// against is raised, so the count and its windows always agree.
func (r *Recorder) lose(why string, w lostWindow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gaps[why] += int64(w.Count)
	if r.losses == nil {
		r.losses = map[string]*lossLog{}
	}
	l := r.losses[why]
	if l == nil {
		l = &lossLog{}
		r.losses[why] = l
	}
	l.add(w)
}

// undecoded counts a sample of the ring that could not be decoded (a malformed-record gap) and places it: it was produced
// before this moment, and nothing else about it is readable.
func (r *Recorder) undecoded() {
	r.lose(GapMalformedRecord, lostWindow{ToMonoNS: r.monoNow(), Count: 1})
}

// lostWindowsOf returns a copy of the windows of the gap why, nil for a gap that has none.
func (r *Recorder) lostWindowsOf(why string) *[]record.LostWindow {
	l := r.losses[why]
	if l == nil || len(l.ws) == 0 {
		return nil
	}
	ws := slices.Clone(l.ws)
	return &ws
}

// decisionMarks names the losses that could have held the decision of the failed start whose result is rec, in the order of
// record.DecisionLostWhys and record.DecisionUnreadWhys: the first for the losses of records a decision could have been
// among, the second for samples that could not be read. attempt is the supervisor's stamp before it let the exec continue,
// the attempt's first evidence, 0 when the attempt's metadata did not join (the attempt may then have begun at any time).
// The counter is read first, so the ring's drop that came with this very exec, counted before its result was reserved, is in.
func (r *Recorder) decisionMarks(rec *Record, attempt uint64) (lost, unread []string) {
	r.pollLost()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, why := range record.DecisionLostWhys {
		if r.losses[why].holds(rec.PID, rec.StartNS, attempt, rec.MonoNS) {
			lost = append(lost, why)
		}
	}
	for _, why := range record.DecisionUnreadWhys {
		if r.losses[why].holds(rec.PID, rec.StartNS, attempt, rec.MonoNS) {
			unread = append(unread, why)
		}
	}
	return lost, unread
}
