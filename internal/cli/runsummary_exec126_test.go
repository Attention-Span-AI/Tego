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
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRunSummaryNamesTheRefusedProgramOfExit126: measured on NixOS 26.11 in December 2026, a Claude Code run under a
// names-only list ended with exit status 126 because the wrapper's target, a store path, was refused, and no sentence
// said why. The summary now names the first refused program and its rule under such an end, and says nothing for
// another exit status or a run with no refused exec.
func TestRunSummaryNamesTheRefusedProgramOfExit126(t *testing.T) {
	const target = "/nix/store/30px1mwcrnmkrvfwlbclvwap3309j4b7-claude-code-2.1.331/bin/.claude-wrapped"
	mk := func(code int, kind string) *receipt.Receipt {
		rc := &receipt.Receipt{}
		rc.ExitCode = &code
		rc.Refusals.List = []receiptspec.Refusal{{Kind: string(record.KindFS), Target: "/etc/x", Rule: "unmatched"},
			{Kind: kind, Target: target, Rule: "unmatched"}}
		return rc
	}
	got := execRefusedLine(mk(126, string(record.KindExec)))
	if !strings.Contains(got, "exit 126: starting "+target+" was refused (no rule allows it), and the command needs that program;") || !strings.HasSuffix(got, "\n") {
		t.Errorf("line %q", got)
	}
	named := mk(126, string(record.KindExec))
	named.Refusals.List[1].Rule = "exec.deny[git push]"
	if got := execRefusedLine(named); !strings.Contains(got, " was refused (rule exec.deny[git push]), and ") {
		t.Errorf("a named rule: line %q", got)
	}
	for name, rc := range map[string]*receipt.Receipt{"exit 1": mk(1, string(record.KindExec)), "no exec refused": mk(126, string(record.KindNet)), "no exit code": {}} {
		if got := execRefusedLine(rc); got != "" {
			t.Errorf("%s: %q, want nothing", name, got)
		}
	}
}

// TestRunSummaryOfExit126ForAFileTheRunWrote: measured on NixOS 26.11 on 2026-12-10, the refused start of a program the run built
// ended 126 and the line said tego rules check names what to add to exec.allow, a cure that does not work for a file the run
// wrote. The refused exec line carries the supervisor's dropped mark; the line then says a run under rules cannot start a file it
// wrote and what to do, and every other refused start keeps the ordinary line.
func TestRunSummaryOfExit126ForAFileTheRunWrote(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dropped bool
		want    string
	}{
		{"a file the run wrote", true, "  exit 126: starting /home/u/proj/hello was refused: the run wrote that file itself, and a run under rules cannot start a file it wrote; build it before the run, or run the built program outside this run\n"},
		{"any other refused start", false, "  exit 126: starting /home/u/proj/hello was refused (no rule allows it), and the command needs that program; `tego rules check` names what to add to exec.allow\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"sh", "build.sh"}, Cwd: "/home/u/proj", Tier: "landlock", TegoVersion: "test",
				Kernel: "test", ContractHash: strings.Repeat("a", 64), LauncherPID: 1, LauncherStartNS: 1, RecordMinor: record.Minor}); err != nil {
				t.Fatal(err)
			}
			ex := ledgertest.Event(t, record.KindExec, struct {
				record.ExecPayload
				Dropped bool `json:"dropped,omitempty"`
			}{record.ExecPayload{Path: "/home/u/proj/hello", Argv: []string{"./hello"}, ExecID: "r/100/1"}, tc.dropped}, func(e *record.Event) {
				e.Source, e.Rule, e.Verdict, e.Reason, e.Authority, e.Attr = record.SourceSeccomp, "unmatched", record.VerdictRefused, record.ReasonExecNotAllowed, record.AuthorityRule, record.Unattributed()
			})
			if err := w.Append(ex); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit, ExitCode: 126}); err != nil {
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
			if got := execRefusedLine(rc); got != tc.want {
				t.Errorf("line %q, want %q", got, tc.want)
			}
		})
	}
}
