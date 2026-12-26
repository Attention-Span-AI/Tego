// SPDX-License-Identifier: AGPL-3.0-only

package viewtest

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/drift"
	"github.com/attention-span-ai/tego/internal/check/events"
	"github.com/attention-span-ai/tego/internal/check/learn"
	"github.com/attention-span-ai/tego/internal/check/measure"
	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// writeExecBoundRun writes a run through the real Writer whose run_start is at minor and, when bound is not empty, lists
// the files its store-folder names were bound to (ADR 0174 D20), followed by one exec of jq.
func writeExecBoundRun(t *testing.T, minor int, bound []record.ExecBound) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, runID)
	w, err := ledger.Open(dir, record.RunRef{ID: runID, Agent: "a"})
	if err != nil {
		t.Fatal(err)
	}
	start := record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"jq", "--version"}, RecordMinor: minor}
	if len(bound) > 0 {
		start.ExecPath, start.ExecPathFrom = []string{"/nix/store/aaa-jq-1.8.2-bin/bin", "/run/current-system/sw/bin"}, record.ExecPathInherited
		start.ExecBound, start.ExecBoundOmitted = bound, 2
		start.ExecBoundElsewhere, start.ExecBoundElsewhereOmitted = []record.ExecElsewhere{{Name: "bash", Class: record.ExecClassSystem}, {Name: "git", Class: record.ExecClassYours}}, 1
	}
	if err := w.WriteRunStart(start); err != nil {
		t.Fatal(err)
	}
	e := &record.Event{Kind: record.KindExec, Source: record.SourceSupervisor, PID: 9, TID: 9, MonoNS: 2, Rule: "exec[jq]",
		Verdict: record.VerdictAllow, Authority: record.AuthorityRule, Attr: record.Unattributed()}
	if err := e.SetPayload(record.ExecPayload{Path: "/nix/store/aaa-jq-1.8.2-bin/bin/jq", Argv: []string{"jq", "--version"}, ExecID: runID + "/9/1"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Append(e); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestViewsReadARunStartWithAndWithoutExecBound (record revision 43, ADR 0174 D20 and D22): the ledger's verification, status, drift,
// measure, the receipt, learn and `tego events` read a run_start that lists the files its names were bound to, and the kind of place
// the others were found in, as they read
// one of revision 42 that does not, and `tego events --json` keeps the stored bytes of the new one.
func TestViewsReadARunStartWithAndWithoutExecBound(t *testing.T) {
	for name, tc := range map[string]struct {
		minor int
		bound []record.ExecBound
	}{
		"a new record":  {record.MinorAskResolverPath, []record.ExecBound{{Name: "jq", File: "/nix/store/aaa-jq-1.8.2-bin/bin/jq"}}},
		"an old record": {record.MinorAttemptMarks, nil},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeExecBoundRun(t, tc.minor, tc.bound)
			if _, err := ledger.VerifyRunDir(t.Context(), dir, nil); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if _, err := statusDerive(reader(t, dir), 0); err != nil {
				t.Fatalf("status: %v", err)
			}
			if _, err := drift.ComputeCtx(t.Context(), reader(t, dir), &agent.RuleTable{}); err != nil {
				t.Fatalf("drift: %v", err)
			}
			if m, err := measure.ComputeAt(t.Context(), reader(t, dir), nil, 0); err != nil || m.Refused != 0 {
				t.Fatalf("measure: %+v, %v", m, err)
			}
			rc, err := receipt.Compute(t.Context(), reader(t, dir), receipt.Options{})
			if err != nil || rc.Refusals.Total != 0 {
				t.Fatalf("receipt: %v", err)
			}
			var text bytes.Buffer
			if err := rc.Text(&text); err != nil || strings.Contains(text.String(), "exec_bound") {
				t.Fatalf("receipt text: %v\n%s", err, text.String())
			}
			l := learn.New(learn.Options{})
			for e, err := range reader(t, dir).Iter() {
				if err == nil {
					err = l.Add(e)
				}
				if err != nil {
					t.Fatalf("learn: %v", err)
				}
			}
			if _, err := l.Proposal(); err != nil {
				t.Fatalf("learn: %v", err)
			}
			var js, table bytes.Buffer
			if _, err := eventsJSON(t, &js, dir, events.Filter{}); err != nil {
				t.Fatalf("events --json: %v", err)
			}
			if has := strings.Contains(js.String(), `"exec_bound":[{"name":"jq","file":"/nix/store/aaa-jq-1.8.2-bin/bin/jq"}]`); has != (len(tc.bound) > 0) {
				t.Fatalf("events --json keeps exec_bound = %v:\n%s", has, js.String())
			}
			if has := strings.Contains(js.String(), `"exec_bound_elsewhere":[{"name":"bash","class":"system"},{"name":"git","class":"yours"}]`); has != (len(tc.bound) > 0) {
				t.Fatalf("events --json keeps exec_bound_elsewhere = %v:\n%s", has, js.String())
			}
			if _, err := eventsTable(t, &table, dir, events.Filter{}); err != nil || !strings.Contains(table.String(), "exec[jq]") {
				t.Fatalf("events table: %v\n%s", err, table.String())
			}
		})
	}
}
