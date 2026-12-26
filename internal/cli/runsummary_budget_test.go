// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/rand"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// NixOS row, round thirteen (2): the summary's fixed 5 s ended it at about 150,000 ledger lines, though the record was whole
// and `tego receipt` read it in 3 to 5 s. The budget now follows the record's size, between a floor and a ceiling.
func TestSummaryBudgetFollowsTheRecordBetweenAFloorAndACeiling(t *testing.T) {
	// The allowance leaves at least a factor of two over what the NixOS guest measured: 10 s for the 161 MiB record's receipt
	// and chain check run apart on an idle machine, 15.3 s for it on a moderately loaded one.
	if got := summaryBudgetFor(161 << 20); got < 2*10*time.Second || got < 2*15300*time.Millisecond {
		t.Errorf("the budget for the 161 MiB record is %v, under twice the measured 10 s and 15.3 s", got)
	}
	const mib = 1 << 20
	for _, tc := range []struct {
		name string
		size int64
		want time.Duration
	}{
		{"nothing known", 0, 5 * time.Second},
		{"a record under 1 MiB", mib - 1, 5 * time.Second},
		{"a record of 3 MiB", 3 * mib, 5*time.Second + 600*time.Millisecond},
		{"99,000 lines, about 53 MiB: it gave up at 10.8 s under load", 53 * mib, 5*time.Second + 10600*time.Millisecond},
		{"300,000 lines, about 161 MiB: 5.6 s idle, 15.3 s moderately loaded", 161 * mib, 37*time.Second + 200*time.Millisecond},
		{"a very large record", 100 * 1024 * mib, summaryCeiling},
	} {
		if got := summaryBudgetFor(tc.size); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if summaryCeiling > time.Minute {
		t.Errorf("the ceiling is %v: a run's exit is held this long at most, which must stay modest", summaryCeiling)
	}
	// A test (or a slow machine) that raises the floor past the ceiling keeps its floor.
	prev := summaryBudget
	summaryBudget = 10 * time.Minute
	t.Cleanup(func() { summaryBudget = prev })
	if got := summaryBudgetFor(1 << 40); got != 10*time.Minute {
		t.Errorf("a floor above the ceiling: %v", got)
	}
}

// When the summary cannot finish in its budget it says what was not done and the command that does it, never the raw
// "context deadline exceeded": the record is whole, `tego receipt` reads it, and the chain check is its own command.
func TestSummaryThatRunsOutSaysWhatWasNotDone(t *testing.T) {
	// A record of more lines than the receipt reads between two looks at its clock (1024), so that a budget that is up
	// before the read stops the read.
	root := t.TempDir()
	anchor := filepath.Join(t.TempDir(), "chain.log")
	id, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ledger.Open(filepath.Join(root, string(id)), record.RunRef{ID: string(id), Agent: "big"}, ledger.WithAnchor(ledger.NewFileChainAnchor(anchor)))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"agent"}, Cwd: "/w", Tier: "landlock"}); err != nil {
		t.Fatal(err)
	}
	for i := range 2500 {
		e := &record.Event{Kind: record.KindFS, Source: record.SourceSupervisor, PID: 1, TID: 1, Verdict: record.VerdictAllow,
			Rule: "fs.read[/]", Attr: record.Unattributed(), Authority: record.AuthorityRule}
		if err := e.SetPayload(record.FSPayload{Op: record.FSOpen, Path: fmt.Sprintf("/w/src/file%d.go", i%500)}); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	prevRoot := ledgerRootOf
	t.Cleanup(func() { ledgerRootOf = prevRoot })
	ledgerRootOf = func(*config.Machine) (string, error) { return root, nil }
	prev := summaryBudget
	prevPer := summaryPerMiB
	summaryBudget, summaryPerMiB = time.Nanosecond, 0 // the time is up before the record is read
	t.Cleanup(func() { summaryBudget, summaryPerMiB = prev, prevPer })

	s := summarizeRun(t.Context(), &config.Machine{}, anchor, tegoruntime.Result{RunID: string(id), Reason: record.RunEndExit}, agent.RecordSummary)
	if s == nil || s.rc != nil {
		t.Fatalf("a summary that ran out of time still has a receipt: %+v", s)
	}
	if _, ok := s.err.(summaryTimedOut); !ok {
		t.Fatalf("err = %T %v, want summaryTimedOut", s.err, s.err)
	}
	text := s.text()
	for _, want := range []string{"summary not available (reading the record (", "is not damaged, and tego receipt " + string(id) + " builds this summary",
		"chain not checked (it took too long; tego events " + string(id) + " --verify checks it)"} {
		if !strings.Contains(text, want) {
			t.Errorf("the closing line lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "deadline exceeded") {
		t.Errorf("the closing line shows the raw error:\n%s", text)
	}
}

// While it works past a few seconds it says so once; a summary that was quick says nothing, even when the timer fires late.
func TestSummaryProgressLineIsOneLineAfterAFewSeconds(t *testing.T) {
	prev := afterFunc
	t.Cleanup(func() { afterFunc = prev })
	_, _, anchor, res := keptRun(t)
	t.Run("still working when the time comes", func(t *testing.T) {
		afterFunc = func(d time.Duration, f func()) *time.Timer {
			if d != summaryProgressAfter {
				t.Errorf("progress after %v, want %v", d, summaryProgressAfter)
			}
			f() // the few seconds have passed and the summary is not done
			return time.NewTimer(time.Hour)
		}
		var out lockedBuffer
		if s := summarizeRunKeeping(t.Context(), &out, &config.Machine{}, anchor, res, agent.RecordSummary, false, nil); s == nil {
			t.Fatal("no summary")
		}
		got := out.String()
		if strings.Count(got, "\n") != 1 || !strings.HasPrefix(got, "tego run: reading the run's record (") || !strings.Contains(got, "up to 5 s") {
			t.Errorf("progress %q", got)
		}
	})
	t.Run("done before the time comes", func(t *testing.T) {
		var late func()
		afterFunc = func(_ time.Duration, f func()) *time.Timer { late = f; return time.NewTimer(time.Hour) }
		var out lockedBuffer
		if s := summarizeRunKeeping(t.Context(), &out, &config.Machine{}, anchor, res, agent.RecordSummary, false, nil); s == nil {
			t.Fatal("no summary")
		}
		late()
		if out.String() != "" {
			t.Errorf("a summary that finished said %q", out.String())
		}
	})
}
