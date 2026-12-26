// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestEachFactTheLauncherReadsBindsTheAnswers: one row for each fact the runtime reads itself (the build, the host, the
// folder, the tier, the effective rules' hash, the run-command grant, the program): the restart whose fact differs keeps
// none and says which, so none of them can be a constant or the wrong value. The two hashes differ in the first run, so a
// run that read one for the other would not see the change.
func TestEachFactTheLauncherReadsBindsTheAnswers(t *testing.T) {
	base := rememberOpts{hash: 1, effective: 2}
	for _, c := range []struct {
		name string
		then func(o *rememberOpts)
		fact string
	}{
		{"the build", func(o *rememberOpts) { o.build = "ffffff0" }, "commit"},
		{"the host", func(o *rememberOpts) { o.host = "other" }, "host"},
		{"the folder", func(o *rememberOpts) { o.cwd = "/elsewhere" }, "cwd"},
		{"the tier", func(o *rememberOpts) { o.tier = backend.TierCgroup }, "tier"},
		{"the effective rules", func(o *rememberOpts) { o.effective = 3 }, "effective"},
		{"the contract", func(o *rememberOpts) { o.hash = 4 }, "contract"},
		{"the run-command grant", func(o *rememberOpts) { o.grant = "/usr/bin/other" }, "run_command_grant"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newWindowRig(t)
			first := g.mustRemember(base)
			first.ask(openReq("/srv/in/a.md"), true, true)
			first.end(g)
			o := base
			c.then(&o)
			second := g.mustRemember(o)
			if d := second.use(openReq("/srv/in/a.md")); d.Approved || strings.HasPrefix(d.By, "standing:") {
				t.Fatalf("an answer carried across a change of %s: %+v", c.name, d)
			}
			not := second.gaps(record.GapStandingNotCarried)
			if len(not) != 1 || !strings.Contains(not[0].Standing.Detail, c.fact) {
				t.Fatalf("the not-carried gap = %+v, want it to name %s", not, c.fact)
			}
		})
	}
	t.Run("nothing changed", func(t *testing.T) {
		g := newWindowRig(t)
		first := g.mustRemember(base)
		first.ask(openReq("/srv/in/a.md"), true, true)
		first.end(g)
		if d := g.mustRemember(base).use(openReq("/srv/in/a.md")); !d.Approved || !strings.HasPrefix(d.By, "standing:") {
			t.Fatalf("the unchanged restart did not carry: %+v", d)
		}
	})
}

// TestAFactTheRecordCannotHoldKeepsNoAnswersAndTheRunStillEnds: a folder or a host name the record refuses (a control character,
// an empty name) is found when the run starts: it keeps no answers, says which fact, and writes its run_end as always.
func TestAFactTheRecordCannotHoldKeepsNoAnswersAndTheRunStillEnds(t *testing.T) {
	for _, c := range []struct {
		name string
		o    rememberOpts
		want string
	}{
		{"a folder with a control character", rememberOpts{cwd: "/home/u/a\tb"}, "folder"},
		{"a host name with a control character", rememberOpts{host: "bo\x01x"}, "host"},
		{"no host name", rememberOpts{hostErr: true}, "host"},
		{"a run-command grant with a control character", rememberOpts{grant: "/usr/bin/x\ny"}, "run-command"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newWindowRig(t)
			run := g.mustRemember(c.o)
			not := run.gaps(record.GapStandingNotCarried)
			if len(not) != 1 || !strings.Contains(not[0].Standing.Detail, "cannot be recorded") || !strings.Contains(not[0].Standing.Detail, c.want) ||
				strings.ContainsAny(not[0].Standing.Detail, "\t\n\x01") {
				t.Fatalf("the not-carried gap = %+v, want it to say that the %s cannot be recorded", not, c.want)
			}
			if got := run.r.standingSummary(); got != nil {
				t.Fatalf("a run that keeps no answers wrote a summary: %+v", got)
			}
			run.r.stopAsk()
			if err := run.r.closeRunLedger(record.RunEndPayload{Reason: record.RunEndExit, Standing: run.r.standingSummary()}); err != nil {
				t.Fatalf("run_end was refused: %v", err)
			}
			var ended bool
			for _, ev := range run.lines() {
				ended = ended || ev.Kind == record.KindRunEnd
			}
			if !ended {
				t.Fatal("the run has no run_end")
			}
		})
	}
}

// TestASummaryTheRecordRefusesIsLeftOutOfRunEnd: a fact that turned bad after the start (here the folder) must not take the
// closing line with it.
func TestASummaryTheRecordRefusesIsLeftOutOfRunEnd(t *testing.T) {
	g := newWindowRig(t)
	run := g.mustRemember(rememberOpts{})
	run.ask(openReq("/srv/in/a.md"), true, true)
	run.r.standing.facts.Cwd = "/home/u/a\tb"
	sum := run.r.standingSummary()
	if sum == nil {
		t.Fatal("no summary to refuse")
	}
	run.r.stopAsk()
	if err := run.r.closeRunLedger(record.RunEndPayload{Reason: record.RunEndExit, Standing: sum}); err != nil {
		t.Fatalf("run_end was refused: %v", err)
	}
	var end *record.Event
	for _, ev := range run.lines() {
		if ev.Kind == record.KindRunEnd {
			end = ev
		}
	}
	var p record.RunEndPayload
	if end == nil || end.DecodePayload(&p) != nil || p.Standing != nil || p.Reason != record.RunEndExit {
		t.Fatalf("run_end = %+v (%+v), want one with the reason and no summary", end, p)
	}
}
