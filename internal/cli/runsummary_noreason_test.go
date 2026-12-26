// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/devnames"
	"github.com/attention-span-ai/tego/internal/check/gaps"
	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// noReasonRun writes a read-only run of a root launcher's shape (tier cgroup, every open recorded, nothing written)
// whose record holds the given gap lines after run_start, and returns its receipt.
func noReasonRun(t *testing.T, gapLines ...record.GapPayload) *receipt.Receipt {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	id := "r-00000000-0000000000002-bbbbbb"
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "a"}, ledger.WithAnchor(nameNopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Tier: "cgroup", Capture: "off", Command: []string{"jq"}, RecordMinor: record.Minor, Cwd: cwd,
		Capabilities:  map[string]bool{string(backend.CapRecordExecOpenNet): true},
		ReadsNotified: &record.ReadsNotified{Why: record.ReadsNotifiedWhyKernel}}); err != nil {
		t.Fatal(err)
	}
	for _, g := range gapLines {
		if err := w.Append(ledgertest.Event(t, record.KindGap, g, func(e *record.Event) { e.Source = record.SourceSupervisor })); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	r, err := ledger.OpenReader(filepath.Join(root, id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	rc, err := receipt.Compute(context.Background(), r, receipt.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rc
}

// TestClosingLinesOfARootRunSayTheAgentGotNoReasonsAndNothingMore: every run started by a root launcher writes
// gap record/reason-unavailable, and no action of it went unrecorded. Its closing lines said "1 gap in the record (counts
// are a minimum)" and, for a read-only run in a dev shell's folder, that the record could not say whether it changed the
// shell's files. They now say what is true (the agent was not given the reasons for its refusals) and nothing more.
func TestClosingLinesOfARootRunSayTheAgentGotNoReasonsAndNothingMore(t *testing.T) {
	rc := noReasonRun(t, record.GapPayload{What: record.GapRecord, Why: record.GapReasonUnavailable})
	s := &endSummary{run: "r-1", rc: rc, chain: "chain verified", mayWrite: devnames.MayWriteYes}
	for name, got := range map[string]string{"disclosures": s.disclosures(), "text": s.text()} {
		if want := "  record: " + gaps.ReasonUnavailableWords(1) + "\n"; !strings.Contains(got, want) {
			t.Errorf("%s lacks %q:\n%s", name, want, got)
		}
		if strings.Contains(got, "counts are a minimum") || strings.Contains(got, "dev shell") {
			t.Errorf("%s calls the missing reason file a loss:\n%s", name, got)
		}
	}
	// It is calm: a read-only run that ended well, whose only odd line is that one, gets the short closing lines, and the
	// receipt (named there) holds the sentence.
	limit, calm := s.calm()
	if !calm || limit {
		t.Errorf("a root-level run with no reason file: calm %v, limit %v", calm, limit)
	}
	var b strings.Builder
	if !(&runTerminal{}).ended(&b, "tego-demo", s) {
		t.Fatalf("the calm ending was not used:\n%s", b.String())
	}
	if !strings.Contains(b.String(), "      "+gaps.ReasonUnavailableWords(1)+"\n") || strings.Contains(b.String(), "counts are a minimum") {
		t.Errorf("the calm ending leaves out what the agent lacked, or calls it a loss:\n%s", b.String())
	}
}

// TestClosingLinesKeepARealLossBesideTheMissingReasonFile: a record with this gap and a real one says the real one in
// today's words and count, then names the missing reason file, and the dev-shell line follows the real loss.
func TestClosingLinesKeepARealLossBesideTheMissingReasonFile(t *testing.T) {
	rc := noReasonRun(t,
		record.GapPayload{What: record.GapRecord, Why: record.GapReasonUnavailable},
		record.GapPayload{What: record.GapRecord, Why: "channel-full", Count: 3})
	s := &endSummary{run: "r-1", rc: rc, chain: "chain verified", mayWrite: devnames.MayWriteYes}
	got := s.disclosures()
	for _, want := range []string{
		"  record: 1 gap in the record (counts are a minimum, 3 events lost): events lost, the pipeline fell behind (channel-full)\n",
		"  record: " + gaps.ReasonUnavailableWords(1) + "\n",
		"its record lost, or may have lost, some events",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "2 gaps") || strings.Contains(got, "reason-unavailable") {
		t.Errorf("the missing reason file is counted with the loss:\n%s", got)
	}
	if _, calm := s.calm(); calm {
		t.Error("a run with a real loss is calm")
	}
}
