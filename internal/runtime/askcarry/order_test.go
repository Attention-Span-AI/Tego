// SPDX-License-Identifier: AGPL-3.0-only

package askcarry

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// reorder rewrites chain.log with its lines in the order of idx (zero-based, a line may come twice).
func reorder(t *testing.T, f *fixture, idx ...int) {
	t.Helper()
	b, err := os.ReadFile(f.anchor)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	var out strings.Builder
	for _, i := range idx {
		out.WriteString(lines[i] + "\n")
	}
	if err := os.WriteFile(f.anchor, []byte(out.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// twoRuns is an approval of /k given in run x and a refusal of it, always, given in the later run y.
func twoRuns(t *testing.T) (f *fixture, x, y string) {
	f = newFixture(t)
	x = f.runID(now.Add(-4 * time.Hour))
	f.run(spec{source: sourceA, id: x, standing: summary(facts(), entry(1, x, now.Add(-4*time.Hour), true, "open", "/k"))})
	y = f.runID(now.Add(-2 * time.Hour))
	f.run(spec{source: sourceA, id: y, standing: summary(facts(), entry(2, y, now.Add(-2*time.Hour), false, "open", "/k"))})
	return f, x, y
}

// TestALateLineOfAnOlderRunCarriesNothing: run x ended first, its line was appended after run y's (a sweep anchors a run
// whose launcher died inside Close). The line order says x is the newest; y's summary says it started after x, and x says it
// started first, so the order is not proved and nothing carries. Carrying x's approval would undo y's refusal.
func TestALateLineOfAnOlderRunCarriesNothing(t *testing.T) {
	f, _, _ := twoRuns(t)
	reorder(t, f, 1, 0)
	wantNothing(t, f.read(f.runID(now)), WhyOrder)
}

// TestARepeatedLineCarriesNothing: a line that came again, here x's after y's, is a doubt of the order.
func TestARepeatedLineCarriesNothing(t *testing.T) {
	f, _, _ := twoRuns(t)
	reorder(t, f, 0, 1, 0)
	wantNothing(t, f.read(f.runID(now)), WhyOrder)
}

// TestARepeatedLineOfAnotherAgentIsNoDoubt: only a repeated line of this agent's own run is one.
func TestARepeatedLineOfAnotherAgentIsNoDoubt(t *testing.T) {
	f := newFixture(t)
	f.run(spec{source: sourceB})
	x := f.runID(now.Add(-time.Hour))
	f.run(spec{source: sourceA, id: x, standing: summary(facts(), entry(1, x, now.Add(-time.Hour), true, "open", "/k"))})
	reorder(t, f, 0, 1, 0)
	if res := f.read(f.runID(now)); !res.Carried() {
		t.Fatalf("a repeated line of another agent's run stopped the carry: %s %s", res.Why, res.Detail)
	}
}

// TestTheChainOfRunsCarries: each run names the one before it, which is what carries; a run of another agent in between is
// no break.
func TestTheChainOfRunsCarries(t *testing.T) {
	f, _, y := twoRuns(t)
	f.run(spec{source: sourceB})
	res := f.read(f.runID(now))
	if !res.Carried() || res.From != y || res.After.Run != y || res.After.First || !res.After.Known {
		t.Fatalf("from %q (%s %s), after %+v; want y with the chain proved", res.From, res.Why, res.Detail, res.After)
	}
}

// TestASiblingThatEndedBetweenBreaksTheChain: a run of the agent that kept no answers ended while the newest was running; the
// newest named the run before the sibling, so the line order is not proved to be the order of ends.
func TestASiblingThatEndedBetweenBreaksTheChain(t *testing.T) {
	f := newFixture(t)
	x := f.runID(now.Add(-5 * time.Hour))
	f.run(spec{source: sourceA, id: x, standing: summary(facts(), entry(1, x, now.Add(-5*time.Hour), true, "open", "/k"))})
	xLine := f.ended[len(f.ended)-1]
	f.run(spec{source: sourceA}) // a sibling that ended: it kept no summary
	y := f.runID(now.Add(-3 * time.Hour))
	f.run(spec{source: sourceA, id: y, standing: summary(facts(), entry(2, y, now.Add(-3*time.Hour), false, "open", "/k")),
		link: func(s *record.StandingSummary) { s.AfterRun, s.AfterHead = xLine.run, xLine.head }})
	wantNothing(t, f.read(f.runID(now)), WhyOrder)
}

// TestTheNewestThatNamesNothingCarriesNothing: a summary that does not say which run it followed cannot be placed.
func TestTheNewestThatNamesNothingCarriesNothing(t *testing.T) {
	f := newFixture(t)
	x := f.runID(now.Add(-time.Hour))
	f.run(spec{source: sourceA, id: x, standing: summary(facts(), entry(1, x, now.Add(-time.Hour), true, "open", "/k")), link: func(*record.StandingSummary) {}})
	wantNothing(t, f.read(f.runID(now)), WhyOrder)
}

// TestTheNewestThatSaysItWasFirstButIsNotCarriesNothing: after_first with an own run before it is a broken chain, and an
// after_run that chain.log holds with another head, or not before it, is one too.
func TestTheNewestThatSaysItWasFirstButIsNotCarriesNothing(t *testing.T) {
	for _, c := range []struct {
		name string
		link func(x string) func(*record.StandingSummary)
	}{
		{"first, with an own run before", func(string) func(*record.StandingSummary) {
			return func(s *record.StandingSummary) { s.AfterFirst = true }
		}},
		{"another head", func(x string) func(*record.StandingSummary) {
			return func(s *record.StandingSummary) { s.AfterRun, s.AfterHead = x, strings.Repeat("ab", 32) }
		}},
		{"a run chain.log does not hold before it", func(string) func(*record.StandingSummary) {
			return func(s *record.StandingSummary) {
				s.AfterRun, s.AfterHead = "r-3f9c2a1b-0000000000000-zzzzzz", strings.Repeat("ab", 32)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			x := f.runID(now.Add(-4 * time.Hour))
			f.run(spec{source: sourceA, id: x, standing: summary(facts())})
			y := f.runID(now.Add(-2 * time.Hour))
			f.run(spec{source: sourceA, id: y, standing: summary(facts(), entry(2, y, now.Add(-2*time.Hour), true, "open", "/k")), link: c.link(x)})
			wantNothing(t, f.read(f.runID(now)), WhyOrder)
		})
	}
}

// TestAnOwnRunBetweenThatCannotBeReadStops: the walk back to the run the newest followed reads each run's first line; one it
// cannot read is a doubt.
func TestAnOwnRunBetweenThatCannotBeReadStops(t *testing.T) {
	f := newFixture(t)
	x := f.runID(now.Add(-5 * time.Hour))
	f.run(spec{source: sourceA, id: x, standing: summary(facts())})
	xl := f.ended[len(f.ended)-1]
	mid := f.run(spec{source: sourceB})
	y := f.runID(now.Add(-2 * time.Hour))
	f.run(spec{source: sourceA, id: y, standing: summary(facts(), entry(2, y, now.Add(-2*time.Hour), true, "open", "/k")),
		link: func(s *record.StandingSummary) { s.AfterRun, s.AfterHead = xl.run, xl.head }})
	if err := os.WriteFile(f.root+"/"+mid+"/events.jsonl", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantNothing(t, f.read(f.runID(now)), WhyLaterRun)
}
