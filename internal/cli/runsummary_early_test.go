// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// earlyRun is a run being written, whose end summary has begun.
type earlyRun struct {
	id, dir, anchor string
	w               *ledger.Writer
	early           *earlySummary
}

// beginEarlyRun starts a run's record and the summary's pass over it, as tego run does.
func beginEarlyRun(t *testing.T, opts ...ledger.Option) *earlyRun {
	t.Helper()
	useStamp(t, releasedStamp)
	root := gcRoot(t)
	prev := ledgerRootOf
	t.Cleanup(func() { ledgerRootOf = prev })
	ledgerRootOf = func(*config.Machine) (string, error) { return root, nil }
	id, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &earlyRun{id: string(id), dir: filepath.Join(root, string(id)), anchor: filepath.Join(t.TempDir(), "chain.log")}
	all := append([]ledger.Option{ledger.WithAnchor(ledger.NewFileChainAnchor(r.anchor))}, opts...)
	if r.w, err = ledger.Open(r.dir, record.RunRef{ID: r.id, Agent: "early"}, all...); err != nil {
		t.Fatal(err)
	}
	if err := r.w.WriteRunStart(record.RunStartPayload{Command: []string{"agent"}, Cwd: "/w", Tier: "landlock"}); err != nil {
		t.Fatal(err)
	}
	r.early = beginSummary(t.Context(), &config.Machine{}, r.anchor, tegoruntime.StartedRun{ID: id, Dir: r.dir})
	if r.early == nil {
		t.Fatal("no pass was begun")
	}
	t.Cleanup(r.early.stop)
	return r
}

// write appends n lines of a loop of refused programs.
func (r *earlyRun) write(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		if err := r.w.Append(refusedLoopLine(t, i)); err != nil {
			t.Fatal(err)
		}
	}
}

// end writes the run's end and waits until the pass has read the whole record.
func (r *earlyRun) end(t *testing.T, how record.RunEndPayload) tegoruntime.Result {
	t.Helper()
	if err := r.w.Close(how); err != nil {
		t.Fatal(err)
	}
	r.early.pass.WriterDone()
	<-r.early.ended
	return tegoruntime.Result{RunID: r.id, Reason: how.Reason}
}

// countHashes counts the reads of the executable's hash: each pass that keeps a receipt makes one, first.
func countHashes(t *testing.T, before func(n int64)) *atomic.Int64 {
	t.Helper()
	var n atomic.Int64
	prev := executableSHA256
	t.Cleanup(func() { executableSHA256 = prev })
	executableSHA256 = func() (string, error) {
		k := n.Add(1)
		if before != nil {
			before(k)
		}
		return strings.Repeat("ab", 32), nil
	}
	return &n
}

// sameSummary holds two summaries of one run to the same words, chain clause and kept copy.
func sameSummary(t *testing.T, got, want *endSummary) {
	t.Helper()
	if got == nil || want == nil {
		t.Fatalf("summary %v, want %v", got, want)
	}
	if a, b := got.textWithMore("tego receipt"), want.textWithMore("tego receipt"); a != b {
		t.Errorf("summary\n got  %s\n want %s", a, b)
	}
	if !bytes.Equal(got.kept, want.kept) || got.keptWhy != want.keptWhy {
		t.Errorf("kept copy (%q)\n got  %s\n (%q)\n want %s", got.keptWhy, got.kept, want.keptWhy, want.kept)
	}
}

// TestEarlySummaryIsTheSummaryMadeAtTheEnd: the pass begun with the run gives, word for word and byte for byte, the
// summary and the kept receipt that a pass made at the end gives, and the record is not read through a second time.
func TestEarlySummaryIsTheSummaryMadeAtTheEnd(t *testing.T) {
	for name, c := range map[string]struct {
		opts []ledger.Option
		how  record.RunEndPayload
		res  func(*tegoruntime.Result)
		mode agent.RecordMode
	}{
		"exit":                 {how: record.RunEndPayload{Reason: record.RunEndExit}, mode: agent.RecordSummary},
		"segments":             {opts: []ledger.Option{ledger.WithSegmentBytes(4000)}, how: record.RunEndPayload{Reason: record.RunEndExit}, mode: agent.RecordSummary},
		"a limit":              {how: record.RunEndPayload{Reason: record.RunEndLimit}, mode: agent.RecordSummary},
		"record off":           {how: record.RunEndPayload{Reason: record.RunEndExit}, mode: agent.RecordOff},
		"an incomplete record": {how: record.RunEndPayload{Reason: record.RunEndExit}, res: func(r *tegoruntime.Result) { r.RecordErr = errors.New("disk full") }, mode: agent.RecordSummary},
	} {
		t.Run(name, func(t *testing.T) {
			hashes := countHashes(t, nil)
			r := beginEarlyRun(t, c.opts...)
			r.write(t, 200)
			res := r.end(t, c.how)
			if c.res != nil {
				c.res(&res)
			}
			got := summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, c.mode, true, r.early)
			if n := hashes.Load(); n != 1 {
				t.Errorf("%d passes were made, want the early one alone", n)
			}
			sameSummary(t, got, summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, c.mode, true, nil))
			if got.rc == nil || res.RecordErr == nil && (got.kept == nil || got.chain != "chain verified") {
				t.Errorf("summary %+v", got)
			}
		})
	}
}

// TestEarlySummaryOfAChangedRecordIsReadAgain: a record changed after the pass read it is read as it is now, so the
// summary is the one made at the end and never says "chain verified" for the bytes that were there before.
func TestEarlySummaryOfAChangedRecordIsReadAgain(t *testing.T) {
	first, second, third := ledger.SegmentName(0), ledger.SegmentName(1), ledger.SegmentName(2)
	edit := func(name string, change func(b []byte) []byte) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			t.Helper()
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), change(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	digit := func(b []byte) []byte { // the number in one refused program's address
		b[bytes.Index(b, []byte("example.com/30"))+len("example.com/")] = '4'
		return b
	}
	cut := func(b []byte) []byte { return b[:bytes.LastIndexByte(b[:len(b)-1], '\n')+1] }
	for name, c := range map[string]struct {
		opts   []ledger.Option
		change func(t *testing.T, dir string)
	}{
		"a digit":          {change: edit(ledger.EventsFile, digit)},
		"last line cut":    {change: edit(ledger.EventsFile, cut)},
		"garbage added":    {change: edit(ledger.EventsFile, func(b []byte) []byte { return append(b, "x\n"...) })},
		"segment cut":      {opts: []ledger.Option{ledger.WithSegmentBytes(4000)}, change: edit(first, cut)},
		"segments swapped": {opts: []ledger.Option{ledger.WithSegmentBytes(4000)}, change: swap(second, third)},
		"segment removed":  {opts: []ledger.Option{ledger.WithSegmentBytes(4000)}, change: swap(second, "gone")},
	} {
		t.Run(name, func(t *testing.T) {
			hashes := countHashes(t, nil)
			r := beginEarlyRun(t, c.opts...)
			r.write(t, 200)
			res := r.end(t, record.RunEndPayload{Reason: record.RunEndExit})
			if r.early.rc == nil {
				t.Fatal("the pass over the record as written failed")
			}
			c.change(t, r.dir)
			got := summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, agent.RecordSummary, true, r.early)
			sameSummary(t, got, summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, agent.RecordSummary, true, nil))
			if !strings.HasPrefix(got.chain, "chain does not verify") && !strings.HasPrefix(got.chain, "chain not checked") {
				t.Errorf("a changed record: %q", got.chain)
			}
			if name == "a digit" && !strings.HasPrefix(got.chain, "chain does not verify") {
				t.Errorf("a changed byte: %q", got.chain)
			}
			if hashes.Load() < 2 && name != "segment removed" { // that record cannot be opened, so there is no pass to count
				t.Error("the record was not read again")
			}
		})
	}
}

// swap puts the files a and b in each other's place; b need not exist.
func swap(a, b string) func(*testing.T, string) {
	return func(t *testing.T, dir string) {
		t.Helper()
		for _, mv := range [][2]string{{a, "tmp"}, {b, a}, {"tmp", b}} {
			if err := os.Rename(filepath.Join(dir, mv[0]), filepath.Join(dir, mv[1])); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
}

// TestEarlySummaryThatFailedIsMadeAtTheEnd: a pass that met a fault, was stopped or is still not done when the time is
// up costs the summary nothing but itself: the summary is the one made at the end.
func TestEarlySummaryThatFailedIsMadeAtTheEnd(t *testing.T) {
	t.Run("a panic", func(t *testing.T) {
		countHashes(t, func(n int64) {
			if n == 1 {
				panic("a fault in the pass")
			}
		})
		r := beginEarlyRun(t)
		r.write(t, 20)
		res := r.end(t, record.RunEndPayload{Reason: record.RunEndExit})
		got := summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, agent.RecordSummary, true, r.early)
		sameSummary(t, got, summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, agent.RecordSummary, true, nil))
		if got.chain != "chain verified" || got.kept == nil {
			t.Errorf("summary %+v", got)
		}
	})
	t.Run("stopped", func(t *testing.T) {
		r := beginEarlyRun(t)
		r.write(t, 20)
		r.early.cancel()
		<-r.early.ended
		if err := r.w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
			t.Fatal(err)
		}
		res := tegoruntime.Result{RunID: r.id, Reason: record.RunEndExit}
		got := summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, agent.RecordSummary, true, r.early)
		sameSummary(t, got, summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, agent.RecordSummary, true, nil))
		if got.chain != "chain verified" || got.kept == nil {
			t.Errorf("summary %+v", got)
		}
	})
	t.Run("not done in the time", func(t *testing.T) {
		held := make(chan struct{})
		defer close(held)
		countHashes(t, func(n int64) {
			if n == 1 {
				<-held
			}
		})
		r := beginEarlyRun(t)
		r.write(t, 20)
		if err := r.w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
			t.Fatal(err)
		}
		prev := summaryBudget
		summaryBudget = 20 * time.Millisecond
		defer func() { summaryBudget = prev }()
		res := tegoruntime.Result{RunID: r.id, Reason: record.RunEndExit}
		got := summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, agent.RecordSummary, true, r.early)
		// The time is over and the short record's own pass is done all the same: what was done is said, not thrown away.
		if got.err != nil || got.chain != "chain verified" || got.kept == nil {
			t.Errorf("summary %+v", got)
		}
	})
}

// TestEarlySummaryIsOfItsOwnRun: a pass over another run's record is not this run's summary.
func TestEarlySummaryIsOfItsOwnRun(t *testing.T) {
	r := beginEarlyRun(t)
	res := r.end(t, record.RunEndPayload{Reason: record.RunEndExit})
	r.early.run = "another"
	if got := summarizeRunKeeping(t.Context(), nil, &config.Machine{}, r.anchor, res, agent.RecordSummary, true, r.early); got.rc == nil || got.rc == r.early.rc {
		t.Errorf("summary %+v", got)
	}
}

// TestRunBeginsItsSummaryWithTheRun: tego run starts the pass at the run's start and ends with what it found: one pass
// in all, and the closing line as ever. A run that is told of no directory has its summary made at the end.
func TestRunBeginsItsSummaryWithTheRun(t *testing.T) {
	for _, told := range []bool{true, false} {
		root, _ := summaryHarness(t)
		useStamp(t, releasedStamp)
		var stderr bytes.Buffer
		began := make(chan struct{})
		hashes := countHashes(t, func(n int64) {
			if n == 1 {
				close(began)
			}
		})
		startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, d tegoruntime.Deps) (tegoruntime.Result, error) {
			id := summaryLedger(t, root, d.AnchorPath)
			if told {
				if err := d.Started(tegoruntime.StartedRun{ID: identity.RunID(id), Dir: filepath.Join(root, id)}); err != nil {
					return tegoruntime.Result{}, err
				}
				testutil.Await(t, began, "the pass begins while the run goes")
			}
			return tegoruntime.Result{RunID: id, Reason: record.RunEndExit}, nil
		}
		argv := []string{"tego", "run", filepath.Join("testdata", "minimal.yaml"), "--offline", "--", "true"}
		if code := mainWith(t.Context(), argv, io.Discard, &stderr, []Command{cmdRun()}); code != identity.ExitOK {
			t.Fatalf("exit %d:\n%s", code, stderr.String())
		}
		if out := stderr.String(); !strings.Contains(out, "refused 2 (") || !strings.Contains(out, "chain verified\n") {
			t.Errorf("told %v: the closing line is not the run's:\n%s", told, out)
		}
		if n := hashes.Load(); n != 1 {
			t.Errorf("told %v: %d passes over the record, want 1", told, n)
		}
	}
}
