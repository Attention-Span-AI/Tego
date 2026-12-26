// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"strings"
	"testing"
)

// TestJudgeLostNarrowing holds the guest cell's judgement on ledgers made to its cases.
func TestJudgeLostNarrowing(t *testing.T) {
	start := func(at float64, lost bool) map[string]any {
		e := map[string]any{"kind": "exec", "path": "/p/out/nx/git", "syscall_ret": float64(-13), "verdict": "observed", "mono_ns": at}
		if lost {
			e["decision_lost"] = []any{"ringbuf-full"}
		}
		return e
	}
	gap := func(count float64, ws ...[2]float64) map[string]any {
		var l []any
		for _, w := range ws {
			l = append(l, map[string]any{"from_mono_ns": w[0], "to_mono_ns": w[1], "count": count})
		}
		return map[string]any{"kind": "gap", "why": "ringbuf-full", "count": count * float64(len(ws)), "lost_windows": l}
	}
	joined := func() map[string]any { // 32 windows: the bound, so the nearest were joined and the exact check is not made
		var ws [][2]float64
		for i := 0; i < 32; i++ {
			ws = append(ws, [2]float64{90 + float64(i)*1000, 120 + float64(i)*1000})
		}
		return gap(10, ws...)
	}
	ledger := func(es ...map[string]any) []map[string]any { return es }
	for _, c := range []struct {
		name      string
		events    []map[string]any
		problem   string // "": none
		exercised bool
	}{
		{"loss in the storm, early and late unmarked", ledger(start(10, false), start(100, true), start(110, true), start(900, false),
			gap(100, [2]float64{90, 120})), "", true},
		{"the late start carries the mark (the run-wide rule)", ledger(start(10, false), start(100, true), start(900, true),
			gap(100, [2]float64{90, 120})), "after the storm", true},
		{"the early start carries the mark", ledger(start(10, true), start(100, true), start(900, false),
			gap(100, [2]float64{90, 120})), "before the storm", true},
		// the exact check: a start whose result time lies inside a bounded window carries the mark
		{"a start inside a window with no mark", ledger(start(10, false), start(100, true), start(110, false), start(900, false),
			gap(100, [2]float64{90, 120})), "lies inside a ringbuf-full window carries no", true},
		{"a start outside every window needs no mark", ledger(start(10, false), start(100, true), start(300, false), start(900, false),
			gap(100, [2]float64{90, 120})), "", true},
		{"an open window leaves only the weak rule", ledger(start(10, false), start(100, true), start(110, false), start(900, false),
			gap(100, [2]float64{0, 120})), "", true},
		{"a sustained loss and no storm start marked", ledger(start(10, false), start(100, false), start(110, false), start(900, false),
			gap(100, [2]float64{0, 120})), "no start inside it carries", true},
		{"joined windows: an unmarked start inside one is not a failure", ledger(start(10, false), start(100, true), start(1110, false), start(900e6, false),
			joined()), "", true},
		{"joined windows: a mark far from the union fails", ledger(start(10, false), start(100, true), start(60e9, true), start(90e9, false),
			joined()), "more than 7 s from every", true},
		{"a small loss and no storm start marked", ledger(start(10, false), start(100, false), start(110, false), start(900, false),
			gap(3, [2]float64{500, 600})), "", false},
		// red controls: a start inside a bounded window with no mark fails, as does a mark far from every window
		{"red control: the only start inside the window has no mark", ledger(start(10, false), start(100, false), start(900, false),
			gap(100, [2]float64{90, 120})), "lies inside a ringbuf-full window carries no ringbuf-full", true},
		{"a mark on a start far from every window", ledger(start(10, false), start(100, true), start(30e9, true), start(60e9, false),
			gap(100, [2]float64{90, 120})), "more than 7 s from every ringbuf-full window", true},
		{"a far start with no mark passes", ledger(start(10, false), start(100, true), start(30e9, false), start(60e9, false),
			gap(100, [2]float64{90, 120})), "", true},
		{"a start near a window but outside it needs no mark", ledger(start(10, false), start(100, true), start(2e9, false), start(60e9, false),
			gap(100, [2]float64{90, 120})), "", true},
		{"a loss whose windows are not in the ledger", ledger(start(10, false), start(100, true), start(900, false),
			map[string]any{"kind": "gap", "why": "ringbuf-full", "count": float64(100)}), "carries no lost_windows", true},
		{"no loss", ledger(start(10, false), start(100, false), start(900, false)), "", false},
		{"no loss and a mark", ledger(start(10, false), start(100, true), start(900, false)), "no such gap", false},
		{"too few starts", ledger(start(10, false), start(900, false)), "want an early one", false},
		{"a start of another file", ledger(map[string]any{"kind": "exec", "path": "/p/out/other", "syscall_ret": float64(-13)}), "want an early one", false},
	} {
		v := judgeLostNarrowing(c.events)
		got := strings.Join(v.problems, "|")
		switch {
		case c.problem == "" && got != "":
			t.Errorf("%s: problems %q", c.name, got)
		case c.problem != "" && !strings.Contains(got, c.problem):
			t.Errorf("%s: problems %q, want one with %q", c.name, got, c.problem)
		}
		if v.exercised != c.exercised {
			t.Errorf("%s: exercised %v, want %v", c.name, v.exercised, c.exercised)
		}
	}
}
