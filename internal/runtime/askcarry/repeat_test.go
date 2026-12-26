// SPDX-License-Identifier: AGPL-3.0-only

package askcarry

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// threeOwn is three runs of the agent in a row, each started after the one before: o, x, y. Each holds an answer of its own.
func threeOwn(t *testing.T) (f *fixture, o, x, y string) {
	f = newFixture(t)
	for i, dst := range []*string{&o, &x, &y} {
		id := f.runID(now.Add(-time.Duration(5-i) * time.Hour))
		f.run(spec{source: sourceA, id: id, standing: summary(facts(), entry(i+1, id, now.Add(-time.Duration(5-i)*time.Hour), true, "open", "/k"+id[len(id)-2:]))})
		*dst = id
	}
	return f, o, x, y
}

// remove moves a run's directory away, as retention does.
func remove(t *testing.T, f *fixture, run string) {
	t.Helper()
	if err := os.Rename(filepath.Join(f.root, run), filepath.Join(filepath.Dir(f.root), "gone-"+run)); err != nil {
		t.Fatal(err)
	}
}

// TestAnOldRepeatOfAnotherAgentsRemovedRunDoesNotStopTheCarry: a line that came twice long before the run the newest followed
// cannot change which run is the agent's newest ended run, even when its directory is gone (retention removed it).
func TestAnOldRepeatOfAnotherAgentsRemovedRunDoesNotStopTheCarry(t *testing.T) {
	f := newFixture(t)
	b := f.run(spec{source: sourceB})
	x := f.runID(now.Add(-3 * time.Hour))
	f.run(spec{source: sourceA, id: x, standing: summary(facts(), entry(1, x, now.Add(-3*time.Hour), true, "open", "/k"))})
	y := f.runID(now.Add(-time.Hour))
	f.run(spec{source: sourceA, id: y, standing: summary(facts(), entry(2, y, now.Add(-time.Hour), true, "open", "/k2"))})
	reorder(t, f, 0, 0, 1, 2) // b's line twice, then x, then y
	remove(t, f, b)
	if res := f.read(f.runID(now)); !res.Carried() || res.From != y {
		t.Fatalf("an old repeat of a removed run stopped the carry: from %q, why %q (%s)", res.From, res.Why, res.Detail)
	}
}

// TestAnOldRepeatOfTheAgentsOwnRunBeforeTheProvedLineDoesNotStopTheCarry: the same for one of the agent's own runs. Which way
// this goes is a choice: a repeat lying wholly before the line of the run the newest followed is before everything the proof
// reads (that line, the newest's own line, and the lines between them), so it can neither hide a run in between nor move the
// newest, and the carry goes on. Decided safe; shown here so a change of mind is a failing test.
func TestAnOldRepeatOfTheAgentsOwnRunBeforeTheProvedLineDoesNotStopTheCarry(t *testing.T) {
	f, _, _, y := threeOwn(t)
	reorder(t, f, 0, 0, 1, 2) // o twice, then x, then y: y followed x
	if res := f.read(f.runID(now)); !res.Carried() || res.From != y {
		t.Fatalf("an old repeat of an own run stopped the carry: from %q, why %q (%s)", res.From, res.Why, res.Detail)
	}
}

// TestARepeatInsideTheProvedWindowCarriesNothing: a repeat at or after the line of the run the newest followed can touch the
// proof (its run may be the agent's, or unknown): the agent's own run or one whose directory is gone stops the carry; another
// agent's run that can still be read does not.
func TestARepeatInsideTheProvedWindowCarriesNothing(t *testing.T) {
	t.Run("an own run before the window, repeated after the newest", func(t *testing.T) {
		f, _, _, _ := threeOwn(t)
		reorder(t, f, 0, 1, 2, 0)
		wantNothing(t, f.read(f.runID(now)), WhyOrder)
	})
	t.Run("the run the newest followed, repeated after it", func(t *testing.T) {
		f, _, _, _ := threeOwn(t)
		reorder(t, f, 0, 1, 2, 1)
		wantNothing(t, f.read(f.runID(now)), WhyOrder)
	})
	t.Run("the newest itself, repeated", func(t *testing.T) {
		f, _, _, _ := threeOwn(t)
		reorder(t, f, 0, 1, 2, 2)
		wantNothing(t, f.read(f.runID(now)), WhyOrder)
	})
	t.Run("a run whose directory is gone, repeated inside", func(t *testing.T) {
		f := newFixture(t)
		b := f.run(spec{source: sourceB})
		x := f.runID(now.Add(-3 * time.Hour))
		f.run(spec{source: sourceA, id: x, standing: summary(facts(), entry(1, x, now.Add(-3*time.Hour), true, "open", "/k"))})
		y := f.runID(now.Add(-time.Hour))
		f.run(spec{source: sourceA, id: y, standing: summary(facts(), entry(2, y, now.Add(-time.Hour), true, "open", "/k2"))})
		reorder(t, f, 0, 1, 2, 0) // b's line again after y's
		remove(t, f, b)
		wantNothing(t, f.read(f.runID(now)), WhyOrder)
	})
	t.Run("another agent's run that can be read, repeated inside", func(t *testing.T) {
		f := newFixture(t)
		f.run(spec{source: sourceB})
		x := f.runID(now.Add(-3 * time.Hour))
		f.run(spec{source: sourceA, id: x, standing: summary(facts(), entry(1, x, now.Add(-3*time.Hour), true, "open", "/k"))})
		y := f.runID(now.Add(-time.Hour))
		f.run(spec{source: sourceA, id: y, standing: summary(facts(), entry(2, y, now.Add(-time.Hour), true, "open", "/k2"))})
		reorder(t, f, 0, 1, 2, 0)
		if res := f.read(f.runID(now)); !res.Carried() || res.From != y {
			t.Fatalf("a repeat of a readable run of another agent stopped the carry: why %q (%s)", res.Why, res.Detail)
		}
	})
}

// TestAfterARepeatTheCarryComesBackWhenTheProofReachesPastIt: a start that stopped for a repeat still names the run it
// followed, so the runs after it are proved. A repeat at a place a run's proof still reaches stops that run as well; the
// first run whose predecessor lies after the repeat carries again, so the stop is for two starts, not for good.
func TestAfterARepeatTheCarryComesBackWhenTheProofReachesPastIt(t *testing.T) {
	f, _, _, y := threeOwn(t)
	reorder(t, f, 0, 1, 2, 0) // o's line again, after y's
	link := func(res Result) func(*record.StandingSummary) {
		return func(s *record.StandingSummary) { s.AfterRun, s.AfterHead = res.After.Run, res.After.Head }
	}
	next := func(n int) (string, Result) {
		res := f.read(f.runID(now))
		id := f.runID(now.Add(-time.Duration(30-n) * time.Minute))
		f.run(spec{source: sourceA, id: id, standing: summary(facts(), entry(10+n, id, now.Add(-time.Duration(30-n)*time.Minute), true, "open", "/k"+id[len(id)-2:])), link: link(res)})
		return id, res
	}
	z, res1 := next(1)
	wantNothing(t, res1, WhyOrder)
	if !res1.After.Known || res1.After.Run != y {
		t.Fatalf("the stopped start names %+v, want it after %s", res1.After, y)
	}
	w, res2 := next(2)
	wantNothing(t, res2, WhyOrder) // z followed y, and the repeat lies after y's line
	if res2.After.Run != z {
		t.Fatalf("the second stopped start names %+v, want it after %s", res2.After, z)
	}
	res3 := f.read(f.runID(now))
	if !res3.Carried() || res3.From != w {
		t.Fatalf("the third start: carried %v, why %q (%s), from %q; want it to carry from %s", res3.Carried(), res3.Why, res3.Detail, res3.From, w)
	}
}
