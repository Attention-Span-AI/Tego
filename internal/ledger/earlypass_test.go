// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// earlyRead is an early pass over the record in a run directory, read on a goroutine of its own as the end summary
// reads it.
type earlyRead struct {
	r      *Reader
	pass   *EarlyPass
	along  *Verifier
	bind   *Binder
	lines  atomic.Int64 // how many lines the view has been given
	events []string     // the view's events, once ended is closed
	ended  chan struct{}
}

// readEarly starts an early pass over dir that looks for more every millisecond; hold, when not nil, is waited for
// before each line is taken.
func readEarly(t *testing.T, dir string, hold <-chan struct{}) *earlyRead {
	t.Helper()
	r, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	prev := earlyPassEvery
	earlyPassEvery = time.Millisecond
	e := &earlyRead{r: r, pass: r.ReadEarly(ctx), along: r.VerifyAlong(), bind: r.Bind(), ended: make(chan struct{})}
	r.SkipNewerVersions()
	go func() {
		defer close(e.ended)
		for ev, err := range r.Iter() {
			if hold != nil {
				<-hold
			}
			if err != nil {
				e.events = append(e.events, "error: "+err.Error())
				return
			}
			line, err := ev.MarshalLine()
			e.events = append(e.events, fmt.Sprintf("%s %v", line, err))
			e.lines.Add(1)
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-e.ended
		earlyPassEvery = prev
		_ = r.Close()
	})
	return e
}

// end says the writer is done and waits for the pass.
func (e *earlyRead) end() {
	e.pass.WriterDone()
	<-e.ended
}

// unchanged is Unchanged against a Reader opened now.
func (e *earlyRead) unchanged(t *testing.T, dir string) bool {
	t.Helper()
	now, err := OpenReader(dir)
	if err != nil {
		return false
	}
	defer func() { _ = now.Close() }()
	return e.pass.Unchanged(t.Context(), now)
}

// earlyLayouts are the writers an early pass reads behind: one file, and one that starts a segment every few lines.
var earlyLayouts = map[string][]Option{"one file": nil, "segments": {WithSegmentBytes(2000)}}

// TestEarlyPassGivesWhatAPassOverTheFinishedRecordGives: the events, the binding and the chain check of a pass that ran
// beside the writer are those of a pass begun at the end, and the finished record is what it read.
func TestEarlyPassGivesWhatAPassOverTheFinishedRecordGives(t *testing.T) {
	for name, opts := range earlyLayouts {
		t.Run(name, func(t *testing.T) {
			w, dir, anchor := openTestWriter(t, opts...)
			startRun(t, w, 0)
			e := readEarly(t, dir, nil)
			for i := range 300 {
				if err := w.Append(gapEvent("e" + strconv.Itoa(i))); err != nil {
					t.Fatal(err)
				}
				if i%100 == 50 { // the pass is at the end of the record, and goes on
					testutil.Eventually(t, func() bool { return e.lines.Load() == int64(i)+2 }, "the pass reaches the last line written")
				}
			}
			if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
				t.Fatal(err)
			}
			e.end()
			if !e.unchanged(t, dir) {
				t.Error("a record nobody touched is not what the pass read")
			}
			now, err := OpenReader(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = now.Close() }()
			now.SkipNewerVersions()
			along, bind := now.VerifyAlong(), now.Bind()
			want := iterWords(now)
			if len(want) != 302 || !slices.Equal(e.events, want) {
				t.Errorf("the pass gave %d events, a pass at the end %d, or not the same ones", len(e.events), len(want))
			}
			if got, want := e.bind.Bound(), bind.Bound(); got.Err != nil || got != want {
				t.Errorf("bound %+v, at the end %+v", got, want)
			}
			got, gotErr := e.along.Finish(t.Context(), anchor)
			rep, repErr := along.Finish(t.Context(), anchor)
			if gotErr != nil || repErr != nil || got != rep || !got.Anchored {
				t.Errorf("verified %+v %v, at the end %+v %v", got, gotErr, rep, repErr)
			}
		})
	}
}

// TestEarlyPassLeavesTheEndAFixedNumberOfLines: what a pass that kept up has left to read when the run ends is the run's
// last line, however long the record is.
func TestEarlyPassLeavesTheEndAFixedNumberOfLines(t *testing.T) {
	for _, lines := range []int{100, 10_000} {
		w, dir, _ := openTestWriter(t)
		startRun(t, w, 0)
		e := readEarly(t, dir, nil)
		for i := range lines {
			if err := w.Append(gapEvent("e" + strconv.Itoa(i))); err != nil {
				t.Fatal(err)
			}
		}
		testutil.Eventually(t, func() bool { return e.lines.Load() == int64(lines)+1 }, "the pass reaches the last line written")
		if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
			t.Fatal(err)
		}
		before := int64(lines) + 1
		e.end()
		if left := e.lines.Load() - before; left != 1 {
			t.Errorf("%d lines: %d lines were left at the end, want run_end alone", lines, left)
		}
	}
}

// TestUnchangedSeesEveryChange: a change to bytes the pass had read long before, made while the run goes or after it, is
// a record the pass does not stand for; so is a file of the record cut, removed, added or put in another's place.
func TestUnchangedSeesEveryChange(t *testing.T) {
	flip := func(t *testing.T, path string) { // one digit in the middle of the file, in place
		t.Helper()
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		st, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1)
		if _, err := f.ReadAt(b, st.Size()/2); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte{b[0] ^ 1}, st.Size()/2); err != nil {
			t.Fatal(err)
		}
	}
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
	rename := func(from, to string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			t.Helper()
			if err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, to)); err != nil {
				t.Fatal(err)
			}
		}
	}
	first, second, third := SegmentName(0), SegmentName(1), SegmentName(2)
	for _, c := range []struct {
		name   string
		layout string
		change func(t *testing.T, dir string)
	}{
		{"a byte", "one file", func(t *testing.T, dir string) { t.Helper(); flip(t, filepath.Join(dir, EventsFile)) }},
		{"cut short", "one file", edit(EventsFile, func(b []byte) []byte { return b[:len(b)-10] })},
		{"a byte added", "one file", edit(EventsFile, func(b []byte) []byte { return append(b, '\n') })},
		{"emptied", "one file", edit(EventsFile, func([]byte) []byte { return nil })},
		{"another file in its place", "one file", func(t *testing.T, dir string) {
			t.Helper()
			b := recordOf(t, dir)
			b[len(b)/2] ^= 1
			if err := os.WriteFile(filepath.Join(dir, "other"), b, 0o600); err != nil {
				t.Fatal(err)
			}
			rename("other", EventsFile)(t, dir)
		}},
		{"removed", "one file", rename(EventsFile, "gone")},
		{"a segment beside it", "one file", func(t *testing.T, dir string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, first), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a byte of a sealed segment", "segments", func(t *testing.T, dir string) { t.Helper(); flip(t, filepath.Join(dir, second)) }},
		{"a sealed segment cut", "segments", edit(second, func(b []byte) []byte { return b[:len(b)/2] })},
		{"a segment removed", "segments", rename(second, "gone")},
		{"two segments swapped", "segments", func(t *testing.T, dir string) {
			t.Helper()
			rename(second, "tmp")(t, dir)
			rename(third, second)(t, dir)
			rename("tmp", third)(t, dir)
		}},
		{"an empty segment added", "segments", func(t *testing.T, dir string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, SegmentName(len(segmentFiles(t, dir)))), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		for _, live := range []bool{true, false} {
			when := "after the run"
			if live {
				if c.name == "an empty segment added" {
					continue // a file the pass still finds and reads: the record is then what it read
				}
				when = "while it goes"
			}
			t.Run(c.layout+"/"+c.name+"/"+when, func(t *testing.T) {
				w, dir, _ := openTestWriter(t, earlyLayouts[c.layout]...)
				startRun(t, w, 0)
				e := readEarly(t, dir, nil)
				for i := range 40 {
					if err := w.Append(gapEvent("e" + strconv.Itoa(i))); err != nil {
						t.Fatal(err)
					}
				}
				testutil.Eventually(t, func() bool { return e.lines.Load() == 41 }, "the pass reaches the last line written")
				if live {
					c.change(t, dir)
				}
				err := w.Close(record.RunEndPayload{Reason: record.RunEndExit})
				if err != nil && !live {
					t.Fatal(err)
				}
				e.end()
				if !live {
					if !e.unchanged(t, dir) {
						t.Fatal("the record as written is not what the pass read")
					}
					c.change(t, dir)
				}
				if e.unchanged(t, dir) {
					t.Error("the pass stands for a record that was changed after it read it")
				}
			})
		}
	}
}

// TestEarlyPassNeverHoldsTheWriter: the writer writes a whole run beside a pass whose reader takes no line at all; the
// reader then reads the same record.
func TestEarlyPassNeverHoldsTheWriter(t *testing.T) {
	const lines = 3000 // several times the pass's buffer
	w, dir, anchor := openTestWriter(t)
	startRun(t, w, 0)
	hold := make(chan struct{})
	e := readEarly(t, dir, hold)
	release := func() {
		select {
		case <-hold:
		default:
			close(hold)
		}
	}
	defer release()
	for i := range lines {
		if err := w.Append(gapEvent("e" + strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	if n := e.lines.Load(); n != 0 {
		t.Fatalf("the held reader took %d lines", n)
	}
	if rep := verify(t, dir, anchor); rep.Lines != lines+2 {
		t.Fatalf("the writer wrote %d lines, want %d", rep.Lines, lines+2)
	}
	release()
	e.end()
	if n := e.lines.Load(); n != lines+2 || !e.unchanged(t, dir) {
		t.Errorf("released, the pass read %d lines, want %d, or not the record", n, lines+2)
	}
}

// TestEarlyPassEndsWithItsContext: a cancelled pass ends with the context's error and stands for no record.
func TestEarlyPassEndsWithItsContext(t *testing.T) {
	w, dir, _ := openTestWriter(t)
	startRun(t, w, 3)
	r, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pass := r.ReadEarly(ctx)
	n := 0
	var last error
	for _, err := range r.Lines() {
		if last = err; err == nil {
			if n++; n == 4 {
				cancel()
			}
		}
	}
	if n != 4 || !errors.Is(last, context.Canceled) {
		t.Errorf("%d lines, then %v; want 4 and the context's error", n, last)
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	pass.WriterDone()
	now, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = now.Close() }()
	if pass.Unchanged(t.Context(), now) {
		t.Error("a pass that did not reach the end of the record stands for it")
	}
}
