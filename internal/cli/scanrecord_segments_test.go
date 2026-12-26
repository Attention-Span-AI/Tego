// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/scan"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// liveScanRun is a running run of n gap lines past run_start under a fresh root, its writer abandoned when the test ends.
func liveScanRun(t *testing.T, n int) (root, dir string, w *ledger.Writer) {
	t.Helper()
	root = t.TempDir()
	dir = filepath.Join(root, agentsRunID)
	w, err := ledger.Open(dir, record.RunRef{ID: agentsRunID, Agent: "a"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Abandon() })
	if err := w.WriteRunStart(record.RunStartPayload{Tier: "landlock", Capture: "forwarder", Command: []string{"private"}}); err != nil {
		t.Fatal(err)
	}
	for range n {
		e := &record.Event{Kind: record.KindGap, Source: record.SourceSupervisor, PID: 1, TID: 1}
		if err := e.SetPayload(record.GapPayload{What: record.GapRecord, Why: "filler"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	return root, dir, w
}

// TestScanRecordProbeOverASplitRecord: the probe `tego scan` makes of a run's record answers the same for a record split into
// segments as for the one file: a live run is live, a run whose writer has gone is not, and the first line is read from
// segment 000000.
func TestScanRecordProbeOverASplitRecord(t *testing.T) {
	for _, parts := range []int{0, 3} {
		root, dir, w := liveScanRun(t, 6)
		if parts > 0 {
			ledgertest.SplitRecord(t, dir, parts)
		}
		ok, reason := scanRecordProbe(t.Context(), root, agentsRunID, time.Now())
		if !ok || reason != "none" {
			t.Fatalf("%d segments: live run not recognized: %t %q", parts, ok, reason)
		}
		start, err := scanTestRecordBytes(t.Context(), root, agentsRunID)
		if err != nil || len(start) == 0 {
			t.Fatalf("%d segments: first line: %d bytes, %v", parts, len(start), err)
		}
		if scanRecordedLive(t.Context(), root, agentsRunID, time.Unix(0, 0)) {
			t.Fatalf("%d segments: a start after the finish time was promoted", parts)
		}
		if err := w.Abandon(); err != nil {
			t.Fatal(err)
		}
		if ok, reason := scanRecordProbe(t.Context(), root, agentsRunID, time.Now()); ok || reason != "not-live" {
			t.Fatalf("%d segments: a run whose writer is gone: %t %q, want not-live", parts, ok, reason)
		}
	}
}

// TestScanRecordProbeRefusesAnUntrustedSplitRecord: each file of a split record meets the trust the one file does before
// any data is read, and a record whose files are not the whole of it is refused with the reason it gets as one file.
func TestScanRecordProbeRefusesAnUntrustedSplitRecord(t *testing.T) {
	cases := []struct {
		name   string
		damage func(t *testing.T, dir string)
		reason string
	}{
		{"group-writable first segment", func(t *testing.T, dir string) { chmod(t, filepath.Join(dir, ledger.SegmentName(0)), 0o666) }, "owner"},
		{"group-writable middle segment", func(t *testing.T, dir string) { chmod(t, filepath.Join(dir, ledger.SegmentName(1)), 0o666) }, "owner"},
		{"group-writable last segment", func(t *testing.T, dir string) { chmod(t, filepath.Join(dir, ledger.SegmentName(2)), 0o666) }, "owner"},
		{"hard-linked middle segment", func(t *testing.T, dir string) {
			if err := os.Link(filepath.Join(dir, ledger.SegmentName(1)), filepath.Join(dir, "seg-copy")); err != nil {
				t.Fatal(err)
			}
		}, "type"},
		{"linked middle segment", func(t *testing.T, dir string) {
			seg := filepath.Join(dir, ledger.SegmentName(1))
			if err := os.Rename(seg, seg+"-target"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(seg+"-target", seg); err != nil {
				t.Fatal(err)
			}
		}, "symlink"},
		{"first segment missing", func(t *testing.T, dir string) { ledgertest.DropSegment(t, dir, 0) }, "gone"},
		{"events.jsonl beside the segments", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, ledger.EventsFile), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, dir, _ := liveScanRun(t, 6)
			ledgertest.SplitRecord(t, dir, 3)
			tc.damage(t, dir)
			ok, reason := scanRecordProbe(t.Context(), root, agentsRunID, time.Now())
			if ok || reason != tc.reason {
				t.Fatalf("%t %q, want refused as %q", ok, reason, tc.reason)
			}
		})
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestScanRecordBytesRejectsAReplacedSegment: a segment swapped for another file while the probe runs is refused as a record
// that changed, whichever segment it is: the first and the last are pinned, and every other is compared again when the
// callback is done.
func TestScanRecordBytesRejectsAReplacedSegment(t *testing.T) {
	for _, index := range []int{0, 1, 2} {
		root, dir, _ := liveScanRun(t, 6)
		ledgertest.SplitRecord(t, dir, 3)
		seg := filepath.Join(dir, ledger.SegmentName(index))
		err := scan.WithRecordBytes(t.Context(), root, agentsRunID, uint32(os.Getuid()), scanRecordNames(dir), func(sys.Lender, *os.File, []scan.CheckedFile, func() ([]byte, error)) error {
			if err := os.Rename(seg, seg+"-pinned"); err != nil {
				return err
			}
			return unix.Mkfifo(seg, 0o600)
		})
		if scan.RecordReadReason(err) != "changed" {
			t.Fatalf("segment %d replaced during the probe: %v (%q), want changed", index, err, scan.RecordReadReason(err))
		}
	}
}

// TestScanRecordBytesAllowsGrowthOfTheLastSegment: the writer going on in the newest segment while the probe runs is the
// normal case, as it is for the one file.
func TestScanRecordBytesAllowsGrowthOfTheLastSegment(t *testing.T) {
	root, dir, _ := liveScanRun(t, 6)
	ledgertest.SplitRecord(t, dir, 3)
	f, err := os.OpenFile(filepath.Join(dir, ledger.SegmentName(2)), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	err = scan.WithRecordBytes(t.Context(), root, agentsRunID, uint32(os.Getuid()), scanRecordNames(dir), func(_ sys.Lender, _ *os.File, _ []scan.CheckedFile, readStart func() ([]byte, error)) error {
		if _, err := readStart(); err != nil {
			return err
		}
		_, err := f.WriteString("{}\n")
		return err
	})
	if err != nil {
		t.Fatalf("growth of the newest segment refused: %v", err)
	}
}

// TestScanProbeReadsWhatTheChecksPassed (ADR 0145: read only the pinned, trust-checked inode): after the trust checks the
// run's owner moves the record's last file aside, links another file (a copy, nlink 2, mode 0666) under its name, lets
// the Reader open, and puts the checked file back before the end compare. The Reader of a record that is one file reads
// the descriptor that passed the checks, so what it reads is the checked file and not the copy that gets garbage appended
// to it; the Reader of a split record refuses the copy by device and inode before a byte is read, and the probe's answer
// is "changed". The end compare runs either way, and the visit's own error never hides a change.
func TestScanProbeReadsWhatTheChecksPassed(t *testing.T) {
	for _, parts := range []int{0, 3} {
		t.Run(map[int]string{0: "one file", 3: "three segments"}[parts], func(t *testing.T) {
			root, dir, _ := liveScanRun(t, 6)
			name := ledger.EventsFile
			if parts > 0 {
				ledgertest.SplitRecord(t, dir, parts)
				name = ledger.SegmentName(parts - 1)
			}
			rec := filepath.Join(dir, name)
			b, err := os.ReadFile(rec)
			if err != nil {
				t.Fatal(err)
			}
			evil := filepath.Join(dir, "evil")
			if err := os.WriteFile(evil, b, 0o666); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(evil, 0o666); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(evil, filepath.Join(dir, "evil2")); err != nil {
				t.Fatal(err)
			}
			var openErr, stateErr error
			err = scan.WithRecordBytes(t.Context(), root, agentsRunID, uint32(os.Getuid()), scanRecordNames(dir), func(d sys.Lender, events *os.File, checked []scan.CheckedFile, _ func() ([]byte, error)) error {
				return scan.WithRecordLock(t.Context(), d, uint32(os.Getuid()), func(lock *os.File) error {
					if err := os.Rename(rec, rec+".held"); err != nil {
						return err
					}
					if err := os.Link(evil, rec); err != nil {
						return err
					}
					r, err := openProbeReader(d, events, lock, checked, dir)
					openErr = err
					// The checked file goes back before the end compare.
					if rerr := os.Remove(rec); rerr != nil {
						return rerr
					}
					if rerr := os.Rename(rec+".held", rec); rerr != nil {
						return rerr
					}
					if err != nil {
						return err
					}
					defer func() { _ = r.Close() }()
					f, err := os.OpenFile(evil, os.O_WRONLY|os.O_APPEND, 0)
					if err != nil {
						return err
					}
					_, _ = f.WriteString("not json at all\n")
					_ = f.Close()
					_, stateErr = r.State()
					return stateErr
				})
			})
			ok, reason := probeReason(err)
			if parts == 0 {
				// The directory's own timestamps also changed (the renames), so the answer is "changed" here; what is asserted
				// is what the Reader read.
				if openErr != nil || stateErr != nil {
					t.Fatalf("the Reader of a one-file record read the copy: open %v, state %v, answer %t %q (%v)", openErr, stateErr, ok, reason, err)
				}
				return
			}
			if !errors.Is(openErr, chaincheck.ErrLedgerReplaced) || ok || reason != "changed" {
				t.Fatalf("a swapped segment: open %v, answer %t %q (%v); want it refused as a change", openErr, ok, reason, err)
			}
		})
	}
}

// TestScanProbeEndCompareRunsWhenTheVisitFails: a visit that ends in an error (here a record that is not live) does not
// skip the compare of the names with what was checked: a segment swapped meanwhile is "changed", not the visit's reason.
func TestScanProbeEndCompareRunsWhenTheVisitFails(t *testing.T) {
	for _, parts := range []int{0, 3} {
		root, dir, w := liveScanRun(t, 6)
		name := ledger.EventsFile
		if parts > 0 {
			ledgertest.SplitRecord(t, dir, parts)
			name = ledger.SegmentName(parts - 1)
		}
		rec := filepath.Join(dir, name)
		err := scan.WithRecordBytes(t.Context(), root, agentsRunID, uint32(os.Getuid()), scanRecordNames(dir), func(sys.Lender, *os.File, []scan.CheckedFile, func() ([]byte, error)) error {
			_ = w.Abandon()
			if err := os.Rename(rec, rec+".held"); err != nil {
				return err
			}
			if err := os.WriteFile(rec, nil, 0o600); err != nil { // another file under the name, left there
				return err
			}
			return errScanRecordNotLive
		})
		if ok, reason := probeReason(err); ok || reason != "changed" {
			t.Fatalf("%d segments: %t %q (%v), want changed before the visit's reason", parts, ok, reason, err)
		}
	}
}

// TestScanProbeMiddleSegmentsCompareExactly: only the newest segment may have grown while the probe ran; a sealed segment
// that was appended to is a change of the record.
func TestScanProbeMiddleSegmentsCompareExactly(t *testing.T) {
	root, dir, _ := liveScanRun(t, 6)
	ledgertest.SplitRecord(t, dir, 3)
	for _, tc := range []struct {
		seg    int
		reason string
	}{{2, "none"}, {1, "changed"}, {0, "changed"}} {
		f, err := os.OpenFile(filepath.Join(dir, ledger.SegmentName(tc.seg)), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		err = scan.WithRecordBytes(t.Context(), root, agentsRunID, uint32(os.Getuid()), scanRecordNames(dir), func(sys.Lender, *os.File, []scan.CheckedFile, func() ([]byte, error)) error {
			_, err := f.WriteString("\n")
			return err
		})
		_ = f.Close()
		if _, reason := probeReason(err); reason != tc.reason {
			t.Errorf("segment %d appended to: %q (%v), want %q", tc.seg, reason, err, tc.reason)
		}
	}
}
