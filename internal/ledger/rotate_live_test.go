// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The readers of a live run, over a record the Writer rotates while they read. The Writer in these tests is the real
// one (WithSegmentBytes), so the boundaries are the ones a run makes: the new segment is created between a reader's
// listing and its read, an offset a reader holds names the same byte before and after, and a line is delivered once.

// TestFollowerCrossesTheBoundariesAWriterMakes: a follower started on a live split run delivers every line once, in
// order, with the cursors a one-file run gives, while the Writer rotates under it; it ends when the run does.
func TestFollowerCrossesTheBoundariesAWriterMakes(t *testing.T) {
	w, dir, _ := openTestWriter(t, WithSegmentBytes(900))
	if err := w.WriteRunStart(startPayload()); err != nil {
		t.Fatal(err)
	}
	fl, err := Follow(dir, Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fl.Close() }()
	step := 0
	fl.OnIdle(func() error {
		step++
		if step > 12 {
			return nil
		}
		for range 3 {
			if err := w.Append(bodyOfLength(60)); err != nil {
				return err
			}
		}
		if step == 12 {
			return w.Close(record.RunEndPayload{Reason: record.RunEndExit})
		}
		return nil
	})
	got := followAll(t, fl, 60*time.Second)
	if got.err != nil {
		t.Fatalf("follow across rotations: %d lines, %v", len(got.lines), got.err)
	}
	if n := len(segmentFiles(t, dir)); n < 5 {
		t.Fatalf("the Writer made %d segments: the follower crossed too few boundaries", n)
	}
	whole := joined(t, dir)
	want := bytes.Split(bytes.TrimSuffix(whole, []byte("\n")), []byte("\n"))
	if len(got.lines) != len(want) {
		t.Fatalf("the follower delivered %d lines, the record holds %d", len(got.lines), len(want))
	}
	offset := 0
	for i, l := range got.lines {
		if l != string(want[i]) {
			t.Fatalf("line %d differs", i)
		}
		if c := got.cursors[i]; c.Offset != int64(offset) || c.Seq != uint64(i) {
			t.Fatalf("cursor %d = %+v, want offset %d seq %d", i, c, offset, i)
		}
		offset += len(want[i]) + 1
	}
}

// TestAReaderHeldAcrossARotationKeepsItsOffsets: a Reader opened before the Writer rotates reports the run's size, reads
// the lines after an offset it took, reads backward and reports the state, as it does over one file.
func TestAReaderHeldAcrossARotationKeepsItsOffsets(t *testing.T) {
	w, dir, anchor := openTestWriter(t, WithSegmentBytes(900))
	if err := w.WriteRunStart(startPayload()); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	lastOffset := int64(0)
	var seen []string
	for round := 1; round <= 8; round++ {
		for range 3 {
			if err := w.Append(bodyOfLength(60)); err != nil {
				t.Fatal(err)
			}
		}
		size, err := r.Size()
		if err != nil || size != w.Size() {
			t.Fatalf("round %d: Reader.Size = %d, %v; the Writer holds %d", round, size, err, w.Size())
		}
		for l, err := range r.LinesFrom(lastOffset) {
			if err != nil {
				t.Fatal(err)
			}
			seen = append(seen, string(l))
		}
		lastOffset = size
		if s, err := r.State(); err != nil || s != StateRunning {
			t.Fatalf("round %d: state %s, %v, want running", round, s, err)
		}
	}
	if n := len(segmentFiles(t, dir)); n < 4 {
		t.Fatalf("%d segments: too few boundaries crossed", n)
	}
	// LinesFrom(0) is Lines, so the lines read from each size in turn are the record, once each, in order.
	all := storedLines(t, dir)
	if !slices.Equal(seen, all) {
		t.Fatalf("the lines read from each offset are not the record: %d against %d", len(seen), len(all))
	}
	var back []string
	for en, err := range r.Backward() {
		if err != nil {
			t.Fatal(err)
		}
		back = append(back, string(en.Line))
	}
	slices.Reverse(back)
	if !slices.Equal(back, all) {
		t.Fatalf("Backward over a split live run is not the record reversed: %d lines against %d", len(back), len(all))
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	if s, err := r.State(); err != nil || s != StateEnded {
		t.Fatalf("after run_end: state %s, %v, want ended", s, err)
	}
	if _, err := r.Verify(t.Context(), anchor); err != nil {
		t.Fatalf("the Reader held across the rotations does not verify the run: %v", err)
	}
}
