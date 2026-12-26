// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A rotation that cannot make the data it ends durable is soft for the lines (the run goes on in the segment it has) and
// not for the durability: a one-file run reports a failed blob or segment fsync at Close, and a required sync (an
// approval) never answers durable after one, so a split run does the same.
//
// durabilityFaults are the fsyncs a rotation makes before it starts the next segment. Each returns the error the
// fault is expected to surface as and leaves the run one line short of a rotation.
var durabilityFaults = []struct {
	name   string
	inject func(t *testing.T, w *Writer, dir string) (want error)
}{
	{"the old segment's fsync fails (EIO)", func(t *testing.T, w *Writer, _ string) error {
		w.ops.syncFile = func(*os.File) error { return unix.EIO }
		return unix.EIO
	}},
	{"a blob's fsync fails (the file is gone)", func(t *testing.T, w *Writer, dir string) error {
		sha, err := w.Blob([]byte("a captured body"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, BlobsDir, sha)); err != nil {
			t.Fatal(err)
		}
		return unix.ENOENT
	}},
}

// failedRotation is a split run one line from a rotation whose durability step fails, driven through that rotation,
// then repaired and driven through the next one, so the failure was the only one and is long past when the test asks.
func failedRotation(t *testing.T, fault int) (w *Writer, dir string, anchor *memAnchor, want error) {
	t.Helper()
	w, dir, anchor = openTestWriter(t, WithSegmentBytes(2000))
	if err := w.WriteRunStart(startPayload()); err != nil {
		t.Fatal(err)
	}
	want = durabilityFaults[fault].inject(t, w, dir)
	for w.segSize < w.rotateBytes {
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Append(bodyOfLength(60)); err != nil {
		t.Fatalf("a failed rotation failed an Append: %v", err)
	}
	w.ops.syncFile = defaultSegmentOps().syncFile // the cause goes: a retry's fsync succeeds, as the kernel's does
	for range 40 {
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatalf("a failed rotation failed an Append: %v", err)
		}
	}
	if w.segment == 0 {
		t.Fatal("the run never rotated after the cause was gone: the test does not reach the retry")
	}
	return w, dir, anchor, want
}

// TestAnFsyncThatFailedInARotationIsReportedByClose: the failure is not forgotten when the retry's fsync returns 0.
func TestAnFsyncThatFailedInARotationIsReportedByClose(t *testing.T) {
	for i, f := range durabilityFaults {
		t.Run(f.name, func(t *testing.T) {
			w, dir, anchor, want := failedRotation(t, i)
			err := w.Close(record.RunEndPayload{Reason: record.RunEndExit})
			if !errors.Is(err, want) {
				t.Fatalf("Close = %v, want the failed fsync's %v", err, want)
			}
			// The record itself is whole and anchored, as with a blob that failed at Close in a one-file run.
			if _, err := verifyErr(t, dir, anchor); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

// TestARequiredSyncNeverAnswersDurableAfterAFailedRotationFsync: an approval's AppendSync and Sync report the failure,
// and the failure poisons later appends as a failed required sync does in a one-file run.
func TestARequiredSyncNeverAnswersDurableAfterAFailedRotationFsync(t *testing.T) {
	for i, f := range durabilityFaults {
		t.Run(f.name+"/AppendSync", func(t *testing.T) {
			w, _, _, want := failedRotation(t, i)
			if err := w.AppendSync(gapEvent("approval")); !errors.Is(err, want) {
				t.Fatalf("AppendSync = %v, want the failed fsync's %v", err, want)
			}
			if err := w.Append(bodyOfLength(60)); err == nil {
				t.Fatal("an Append after a failed required sync was accepted")
			}
			_ = w.Abandon()
		})
		t.Run(f.name+"/Sync", func(t *testing.T) {
			w, _, _, want := failedRotation(t, i)
			if err := w.Sync(); !errors.Is(err, want) {
				t.Fatalf("Sync = %v, want the failed fsync's %v", err, want)
			}
			_ = w.Abandon()
		})
	}
}

// TestACleanRotationLetsARequiredSyncThrough: the control of the two tests above: with no failed fsync, an approval is
// the first line of a new segment, is durable, and the record verifies.
func TestACleanRotationLetsARequiredSyncThrough(t *testing.T) {
	w, dir, anchor := openTestWriter(t, WithSegmentBytes(2000))
	untilDue(t, w)
	if err := w.AppendSync(gapEvent("approval")); err != nil {
		t.Fatalf("AppendSync as the first line of a segment: %v", err)
	}
	if w.segment != 1 {
		t.Fatalf("segment %d: the approval did not open the next segment", w.segment)
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyErr(t, dir, anchor); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}
