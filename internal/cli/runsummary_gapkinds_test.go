// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRunSummarySaysWhatKindOfGap: a run whose record holds a gap used to close with "record: 1 gap in the record (counts
// are a minimum)" and nothing about which kind. The line now names each kind in words, from the gap's own reason
// (a curl that speaks HTTP/2 under capture: uprobe left "gap capture h2" and no request).
func TestRunSummarySaysWhatKindOfGap(t *testing.T) {
	root := gcRoot(t)
	runID, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := string(runID)
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"curl", "https://x"}, Cwd: "/home/u/proj", Tier: "cgroup", TegoVersion: "test",
		Capture: "uprobe", Kernel: "test", ContractHash: strings.Repeat("a", 64), LauncherPID: 1, LauncherStartNS: 1, RecordMinor: record.Minor}); err != nil {
		t.Fatal(err)
	}
	for _, g := range []record.GapPayload{
		{What: record.GapRecord, Why: "channel-full", Count: 2},
		{What: record.GapCapture, Why: "h2"},
	} {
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
	defer func() { _ = r.Close() }()
	rc, err := receipt.Compute(t.Context(), r, receipt.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := (&endSummary{rc: rc}).disclosures()
	for _, want := range []string{
		"1 gap in the record (counts are a minimum, 2 events lost): events lost, the pipeline fell behind (channel-full)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the closing summary lacks %q:\n%s", want, got)
		}
	}
	text := rc.GapKinds["capture-gap"]
	if !strings.Contains(text, "an HTTP/2 exchange that capture cannot read (h2)") {
		t.Errorf("capture gap kinds %q", text)
	}
}
