// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/rand"
	"fmt"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// refusedLoopLine is line i of a run that calls refused programs in a loop: the refused start, the refused line that
// mirrors it, and an allowed read, in turn.
func refusedLoopLine(tb testing.TB, i int) *record.Event {
	tb.Helper()
	e := &record.Event{Source: record.SourceSupervisor, PID: 1000 + i/3, TID: 1000 + i/3, MonoNS: uint64(1+i/3) * 1000}
	var payload any
	switch i % 3 {
	case 0:
		e.Kind, e.Verdict, e.Rule, e.Reason = record.KindExec, record.VerdictRefused, "unmatched", record.ReasonExecNotAllowed
		e.Attr, e.Authority = record.Unattributed(), record.AuthorityRule
		payload = record.ExecPayload{Path: "/usr/bin/curl", Argv: []string{"curl", "-s", fmt.Sprintf("https://example.com/%d", i%500)},
			Stage: "program", ExecID: fmt.Sprintf("r-3f9c2a1b-0dllq06ts7400-p3fl15/%d/%d", e.PID, i)}
	case 1:
		e.Kind, e.Rule, e.Reason = record.KindRefused, "unmatched", record.ReasonExecNotAllowed
		payload = record.RefusedPayload{Op: "exec", Target: "/usr/bin/curl", Reason: record.ReasonExecNotAllowed, Rule: "unmatched"}
	default:
		e.Kind, e.Verdict, e.Rule = record.KindFS, record.VerdictAllow, "fs.read[/]"
		e.Attr, e.Authority = record.Unattributed(), record.AuthorityRule
		payload = record.FSPayload{Op: record.FSOpen, Path: fmt.Sprintf("/w/src/file%d.go", i%500)}
	}
	if err := e.SetPayload(payload); err != nil {
		tb.Fatal(err)
	}
	return e
}

// processorTime is the user and system time this process has used.
func processorTime(b *testing.B) time.Duration {
	b.Helper()
	var ru unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err != nil {
		b.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// heapInUse is the bytes of live heap objects.
func heapInUse() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// BenchmarkEndSummary is the time tego run adds after the agent exits: its summary over a run of refused starts, with
// the receipt bound as tego run binds it, made at the end (pass=end) or begun with the run (pass=early). The run is
// written as fast as the ledger takes it, which no agent does. cpu-us/line is the processor time of the whole run,
// writing and summary, over its lines: the two passes' difference is what beginning early costs. held-KiB is the memory
// the finished pass holds, which an early one holds for the run.
func BenchmarkEndSummary(b *testing.B) {
	for _, lines := range []int{1000, 30_000, 300_000} {
		for _, pass := range []string{"end", "early"} {
			b.Run(fmt.Sprintf("lines=%d/pass=%s", lines, pass), func(b *testing.B) {
				root := b.TempDir()
				anchor := filepath.Join(b.TempDir(), "chain.log")
				prevRoot, prevStamp, prevBudget := ledgerRootOf, receiptStamp, summaryBudget
				b.Cleanup(func() { ledgerRootOf, receiptStamp, summaryBudget = prevRoot, prevStamp, prevBudget })
				ledgerRootOf = func(*config.Machine) (string, error) { return root, nil }
				receiptStamp = func() receipt.MadeBy { return releasedStamp }
				summaryBudget = 10 * time.Minute
				var cpu time.Duration
				var held int64
				n := 0
				for b.Loop() {
					b.StopTimer()
					began := processorTime(b)
					id, early := benchRun(b, root, anchor, lines, pass == "early")
					b.StartTimer()
					s := summarizeRunKeeping(b.Context(), nil, &config.Machine{}, anchor, tegoruntime.Result{RunID: id, Reason: record.RunEndExit},
						agent.RecordSummary, true, early)
					b.StopTimer()
					cpu += processorTime(b) - began
					early.stop()
					if s == nil || s.rc == nil || s.kept == nil || s.chain != "chain verified" || early != nil && s.rc != early.rc {
						b.Fatalf("summary %+v", s)
					}
					with := heapInUse()
					runtime.KeepAlive(s)
					s, early = nil, nil
					held = max(held, int64(with)-int64(heapInUse()))
					n++
					b.StartTimer()
				}
				b.ReportMetric(float64(cpu.Microseconds())/float64(n*lines), "cpu-us/line")
				b.ReportMetric(float64(held)/1024, "held-KiB")
			})
		}
	}
}

// benchRun writes a whole run of that many lines, whose summary's pass begins with it when early.
func benchRun(b *testing.B, root, anchor string, lines int, early bool) (string, *earlySummary) {
	b.Helper()
	id, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	dir := filepath.Join(root, string(id))
	w, err := ledger.Open(dir, record.RunRef{ID: string(id), Agent: "bench"}, ledger.WithAnchor(ledger.NewFileChainAnchor(anchor)))
	if err != nil {
		b.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"agent"}, Cwd: "/w", Tier: "landlock"}); err != nil {
		b.Fatal(err)
	}
	var e *earlySummary
	if early {
		e = beginSummary(b.Context(), &config.Machine{}, anchor, tegoruntime.StartedRun{ID: id, Dir: dir})
	}
	for i := range lines - 2 {
		if err := w.Append(refusedLoopLine(b, i)); err != nil {
			b.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		b.Fatal(err)
	}
	return string(id), e
}
