// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRunSummarySaysASameFileRefusal: a live block on /bin/ls refused /bin/sleep, another name of the same program file
// on a multi-call host, and the summary's "refused N (live.block N)" named only the block's rule, so a person read it as
// a block on the wrong program. The summary now says, under its line, which program was refused and why, read from
// each refused line's rule and path (liveblock.SameFileNote); a refusal of /bin/ls itself says nothing more.
func TestRunSummarySaysASameFileRefusal(t *testing.T) {
	base := t.TempDir()
	var host [32]byte
	rid, err := identity.NewRunID(host, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := string(rid)
	dir := filepath.Join(base, id)
	w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "svc"}, ledger.WithAnchor(ledger.NewFileChainAnchor(filepath.Join(base, "chain.log"))))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{RecordMinor: record.Minor, Command: []string{"sh", "rules.sh"}, Cwd: "/w/proj", Tier: "landlock", Capture: "off"}); err != nil {
		t.Fatal(err)
	}
	pid := 0
	refuse := func(path string) {
		pid++ // each start is its own process: one process's refused starts of one program are a PATH search, counted once
		e := &record.Event{Kind: record.KindExec, Source: record.SourceSupervisor, PID: pid, TID: pid, Rule: "live.block[exec:/bin/ls]",
			Verdict: record.VerdictRefused, Reason: record.ReasonExecNotAllowed, Authority: record.AuthorityRule, Attr: record.Unattributed()}
		if err := e.SetPayload(record.ExecPayload{Path: path, Argv: []string{path}, ExecID: "x"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	refuse("/bin/ls")
	refuse("/bin/sleep")
	refuse("/bin/sleep")
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	rc, err := receiptOf(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	rc.Ended, rc.EndReason, rc.ExitCode = true, record.RunEndExit, &zero
	rc.ReadsNotified = &record.ReadsNotified{Notified: true}
	s := &endSummary{run: id, rc: rc, chain: "chain verified"}
	var footer strings.Builder
	if (&runTerminal{}).ended(&footer, "svc", s) || footer.String() != s.text()+s.readsLine() {
		t.Errorf("same-file explanation lost in terminal footer:\n%s", footer.String())
	}
	text := s.text()
	if !strings.Contains(text, " · refused 3 (live.block 3) · ") {
		t.Errorf("the summary line changed:\n%s", text)
	}
	if want := "\n  /bin/sleep: refused, same program file as /bin/ls, which is blocked (2 times)\n  more: tego session show "; !strings.Contains(text, want) {
		t.Errorf("summary:\n%s\nwant it to hold %q", text, want)
	}
	if strings.Contains(text, "/bin/ls: refused") {
		t.Errorf("the refusal of /bin/ls itself is said as a same-file one:\n%s", text)
	}
}

// receiptOf computes the receipt of the run in dir. No prices: the summary prints no cost, so it never reads the
// price table (or warns about one).
func receiptOf(ctx context.Context, dir string) (*receipt.Receipt, error) {
	r, err := ledger.OpenReader(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	r.SkipNewerVersions()
	return receipt.Compute(ctx, r, receipt.Options{Home: os.Getenv("HOME")})
}
