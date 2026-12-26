// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"testing"

	"github.com/attention-span-ai/tego/internal/check/drift"
	"github.com/attention-span-ai/tego/internal/check/measure"
	"github.com/attention-span-ai/tego/internal/ledger"
)

// TestProgramSearchIsOneRefusalOnEverySurface (PW-7): a process that tries a refused program in two folders along PATH
// leaves two refused exec lines, each with its mirror; another process refused the same program once. Every count reads
// the one folding rule (internal/check/mirror): the receipt, `tego measure`, drift, the dashboard's run count, its
// Refusals tab, its process tree and the Rules page's hits all say 2 refusals, while the record and Logs (whose groups and
// Verdict facet count lines) keep all the lines.
func TestProgramSearchIsOneRefusalOnEverySurface(t *testing.T) {
	x := newXRun(t, "r-3f9c2a1b-0dmeggtrb9ncn-srch01")
	x.add(100, `"kind":"run_start","source":"supervisor","command":["codex"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,"launcher_uid":1000,"launcher_user":"alice"`)
	x.add(200, `"kind":"exec","source":"seccomp","rule":"exec[codex]","verdict":"allow","authority":"rule","argv":["codex"],"exec_id":"`+x.run+`/200/6","parent_exec_id":"`+x.run+`/100/5","path":"/usr/bin/codex"`)
	x.refusedExec(210, 7, "200/6", "/usr/bin/id", "id", "-u")
	x.refusedExec(210, 7, "200/6", "/bin/id", "id", "-u")
	x.refusedExec(211, 7, "200/6", "/usr/bin/id", "id", "-u")
	x.add(100, `"kind":"run_end","source":"supervisor","reason":"exit","exit_code":0`)
	run := x.write(t)

	if run.Refusals != 2 {
		t.Errorf("the dashboard's run count is %d, want 2", run.Refusals)
	}
	listed := 0
	for _, row := range RunRefusals(run) {
		listed += max(row.Count, 1)
	}
	if listed != 2 {
		t.Errorf("the Refusals tab lists %d refusals, want 2", listed)
	}
	var tried, later, mirrors int
	for _, e := range run.AllEvents() {
		switch {
		case e.Mirror:
			mirrors++
		case e.SearchTry >= 2:
			later++
			tried = e.SearchTry
		}
	}
	if later != 1 || tried != 2 || mirrors != 3 {
		t.Errorf("%d later tries (of %d places), %d mirrors; want 1, 2 and 3: the lines stay, only the count folds", later, tried, mirrors)
	}
	if tr := ProcessTree(run); tr.Refused != 2 {
		t.Errorf("the process tree counts %d refusals, want 2", tr.Refused)
	}

	rc, err := LoadReceipt(t.Context(), x.root, x.run)
	if err != nil {
		t.Fatal(err)
	}
	if rc.Refusals.Total != 2 || rc.Refusals.Folded != 1 || len(rc.Refusals.List) != 2 || rc.Refusals.List[0].Tried != 2 {
		t.Errorf("the receipt counts %d (folded %d, list %+v), want 2, 1 and the first listed as tried at 2 places", rc.Refusals.Total, rc.Refusals.Folded, rc.Refusals.List)
	}
	r, err := ledger.OpenReader(x.root + "/" + x.run)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	m, err := measure.ComputeAt(t.Context(), r, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if m.Refused != 2 {
		t.Errorf("measure counts %d, want 2", m.Refused)
	}
	d, err := drift.ComputeCtx(t.Context(), mustReader(t, x.root+"/"+x.run), nil)
	if err != nil {
		t.Fatal(err)
	}
	refusedExec := 0
	for _, c := range d.Exec {
		refusedExec += c.Refused
	}
	if refusedExec != 2 {
		t.Errorf("drift counts %d refused starts, want 2", refusedExec)
	}
}

func mustReader(t *testing.T, dir string) *ledger.Reader {
	t.Helper()
	r, err := ledger.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// TestRuleHitsAndLogsGroupsAgreeWithTheFold (review B1-3): the Rules page's hits per rule count the refusal once, as the
// receipt's by_rule does, and the Logs groups count lines, as the Verdict facet beside them does: a two-folder search is one
// hit of its rule and two lines, both of them refused lines.
func TestRuleHitsAndLogsGroupsAgreeWithTheFold(t *testing.T) {
	x := newXRun(t, "r-3f9c2a1b-0dmeggtrb9ncn-srch02")
	x.add(100, `"kind":"run_start","source":"supervisor","command":["codex"],"cwd":"/home/u/proj","tier":"landlock","launcher_pid":100,"launcher_start_ns":5,"launcher_uid":1000,"launcher_user":"alice"`)
	x.refusedExec(210, 7, "100/5", "/usr/bin/id", "id", "-u")
	x.refusedExec(210, 7, "100/5", "/bin/id", "id", "-u")
	run := x.write(t)
	if got := RuleHits(run)["unmatched"]; got != 1 {
		t.Errorf("the Rules page counts %d hits of the rule for one search, want 1 (the receipt's by_rule says 1)", got)
	}
	s := &Snapshot{Runs: []*Run{run}}
	facet := 0
	for _, v := range s.Query(Filter{Facets: true}).Facets.Verdict.Values {
		if v.Value == "refused" {
			facet = v.Count
		}
	}
	groups := 0
	for _, g := range s.Group(Filter{}, GroupProcess, 50, nil).Rows {
		groups += g.Refused
	}
	if facet != 2 || groups != 2 {
		t.Errorf("Verdict facet %d, group Refused %d: both count the refused lines, want 2 and 2", facet, groups)
	}
}
