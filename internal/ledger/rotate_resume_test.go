// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// resumedThenPartialWrite resumes a split run whose last segment tear damaged, makes the next write fail half way and
// checks the cut lands on a line boundary: the Writer's count of the segment's bytes (segSize) is what it cuts back to,
// so a resume that restores a newline or cuts a torn tail must leave it equal to the file's size.
func resumedThenPartialWrite(t *testing.T, tear func(t *testing.T, last string)) {
	t.Helper()
	dir, anchor := abandonedSplit(t, 400, 3)
	segs := segmentFiles(t, dir)
	tear(t, filepath.Join(dir, segs[len(segs)-1]))
	w, err := Open(dir, testRef, WithAnchor(anchor), WithExistingRunDir())
	if err != nil {
		t.Fatal(err)
	}
	if size := fileSize(t, filepath.Join(dir, segs[len(segs)-1])); w.segSize != size {
		t.Fatalf("a resumed Writer counts %d bytes in the last segment, which holds %d", w.segSize, size)
	}
	w.out = partialWriter{w.events, 10, unix.ENOSPC}
	if err := w.Append(bodyOfLength(60)); err == nil {
		t.Fatal("the partial write did not fail")
	}
	w.out = w.events
	if err := w.Append(bodyOfLength(60)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyErr(t, dir, anchor); err != nil {
		t.Fatalf("Verify after a resume and a cut-back write: %v", err)
	}
}

// TestAWriteCutBackAfterAResumedTornTailEndsOnALineBoundary: the resume cut the torn bytes, so segSize drops by them.
func TestAWriteCutBackAfterAResumedTornTailEndsOnALineBoundary(t *testing.T) {
	resumedThenPartialWrite(t, func(t *testing.T, last string) { appendBytes(t, last, []byte(`{"v":1,"seq":`)) })
}

// TestAWriteCutBackAfterAResumedUnterminatedLineEndsOnALineBoundary: the resume wrote the lost newline back, so segSize
// grows by it.
func TestAWriteCutBackAfterAResumedUnterminatedLineEndsOnALineBoundary(t *testing.T) {
	resumedThenPartialWrite(t, func(t *testing.T, last string) {
		b, err := os.ReadFile(last)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(last, b[:len(b)-1], 0o600); err != nil {
			t.Fatal(err)
		}
	})
}

// TestRotationsHandTheFinishedSegmentsDescriptorBack: a run that makes many segments holds the same few descriptors.
func TestRotationsHandTheFinishedSegmentsDescriptorBack(t *testing.T) {
	count := func() int {
		ents, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(ents)
	}
	w, dir, _ := openTestWriter(t, WithSegmentBytes(200))
	if err := w.WriteRunStart(startPayload()); err != nil {
		t.Fatal(err)
	}
	before := count()
	for lines := 0; len(segmentFiles(t, dir)) < 25; lines++ {
		if lines > 1000 {
			t.Fatalf("%d segments after %d lines: the Writer does not rotate", len(segmentFiles(t, dir)), lines)
		}
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
	if after := count(); after > before+2 {
		t.Fatalf("%d descriptors before, %d after %d rotations", before, after, len(segmentFiles(t, dir))-1)
	}
	_ = w.Abandon()
}

// TestARotationAfterAFailedOneClosesTheNextSegmentAtTheSize: the retry mark of a failed rotation is gone once a rotation
// succeeds, so the next segment is closed by the line that takes it to the size and not at the old mark.
func TestARotationAfterAFailedOneClosesTheNextSegmentAtTheSize(t *testing.T) {
	const rotate = 2000
	w, dir, _ := openTestWriter(t, WithSegmentBytes(rotate))
	untilDue(t, w)
	w.ops.create = func(*sys.FD, string, string) (*os.File, error) { return nil, unix.ENOSPC }
	for range 12 {
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
	w.ops.create = createSegmentAt
	for lines := 0; len(segmentFiles(t, dir)) < 3; lines++ {
		if lines > 200 {
			t.Fatalf("segments %v after %d lines: the run does not rotate after the cause is gone", segmentFiles(t, dir), lines)
		}
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
	// Segment 0 grew while the rotation failed; segment 1 was made after the repair.
	b, err := os.ReadFile(filepath.Join(dir, SegmentName(1)))
	if err != nil {
		t.Fatal(err)
	}
	lastLineStart := bytes.LastIndexByte(b[:len(b)-1], '\n') + 1
	if int64(len(b)) < rotate || int64(lastLineStart) >= rotate {
		t.Fatalf("segment 1 is %d bytes and its last line starts at %d: it is closed by the line that takes it to %d, not before or after", len(b), lastLineStart, rotate)
	}
	_ = w.Abandon()
}

// TestAFailedDirectoryFsyncAtARotationIsReportedByTheNextSync: the segment is used when the directory entry could not be
// made durable, so whatever syncs the directory next must say so while it still fails.
func TestAFailedDirectoryFsyncAtARotationIsReportedByTheNextSync(t *testing.T) {
	for _, via := range []string{"AppendSync", "Sync", "Close"} {
		t.Run(via, func(t *testing.T) {
			w, _, _ := openTestWriter(t, WithSegmentBytes(400))
			untilDue(t, w)
			w.ops.syncDir = func(*sys.FD) error { return unix.EIO }
			if err := w.Append(bodyOfLength(60)); err != nil || w.segment != 1 {
				t.Fatalf("Append = %v at segment %d: the rotation should have used the new segment", err, w.segment)
			}
			old := fsyncDir
			fsyncDir = func(*sys.FD) error { return unix.EIO }
			defer func() { fsyncDir = old }()
			var err error
			switch via {
			case "AppendSync":
				err = w.AppendSync(gapEvent("approval"))
			case "Sync":
				err = w.Sync()
			default:
				err = w.Close(record.RunEndPayload{Reason: record.RunEndExit})
			}
			if !errors.Is(err, unix.EIO) {
				t.Fatalf("%s = %v, want the directory fsync's EIO", via, err)
			}
			_ = w.Abandon()
		})
	}
}
