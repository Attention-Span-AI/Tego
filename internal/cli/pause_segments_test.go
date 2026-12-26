// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestControlScanOffsetsAreGlobalOverASplitRecord: `tego pause` and `tego status` read the launcher's lines forward from a
// byte offset into the record, and the offset means the same byte whether the record is one file or split into
// segments: from every line start of a ledger with pause and resume lines in each of its three segments, and from a byte
// before and after each, the scan finds what it finds over the one file. eventsSize, the offset pause starts from, and
// status's reading of the pause are the same too.
func TestControlScanOffsetsAreGlobalOverASplitRecord(t *testing.T) {
	filler := record.GapPayload{What: record.GapRecord, Why: "filler"}
	gaps := []record.GapPayload{filler, pauseGap(record.GapRunPaused, 1), filler, filler, pauseGap(record.GapRunResumed, 2), filler,
		filler, pauseGap(record.GapPauseFailed, 3), filler, filler, pauseGap(record.GapRunPaused, 4), filler}
	dir, id := controlLedger(t, gaps)
	data, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	var offsets []int64
	for _, l := range lineStarts(data) {
		offsets = append(offsets, int64(l), int64(l)+1, int64(l)-1)
	}
	offsets = append(offsets, 0, int64(len(data)), int64(len(data))+7)
	scanAt := func(off int64, serial uint64) string {
		sc := controlScan{dir: dir, off: off, serial: serial}
		why, seq := sc.next()
		return fmt.Sprintf("%q %d confirmed=%d paused=%v resynced=%v off=%d err=%v", why, seq, sc.confirmed, sc.paused, sc.resynced, sc.off, sc.err)
	}
	type answer struct {
		scans []string
		size  int64
		pause pauseFact
		scan  controlScan
	}
	read := func() answer {
		var a answer
		for _, off := range offsets {
			for _, serial := range []uint64{1, 3} {
				a.scans = append(a.scans, scanAt(off, serial))
			}
		}
		a.size = eventsSize(dir)
		a.pause = readPause(dir, id)
		a.scan = scanPauseLines(dir)
		a.scan.err = nil // compared through scans
		return a
	}
	one := read()
	ledgertest.SplitRecord(t, dir, 3)
	got := read()
	if got.size != one.size || got.size != int64(len(data)) {
		t.Errorf("eventsSize = %d over the split record, %d over the file, %d bytes in all", got.size, one.size, len(data))
	}
	for i := range one.scans {
		if got.scans[i] != one.scans[i] {
			t.Errorf("scan %d: split %s, one file %s", i, got.scans[i], one.scans[i])
		}
	}
	if fmt.Sprint(got.pause) != fmt.Sprint(one.pause) {
		t.Errorf("readPause: split %+v, one file %+v", got.pause, one.pause)
	}
	if got.scan.why != one.scan.why || got.scan.seq != one.scan.seq || got.scan.confirmed != one.scan.confirmed || got.scan.paused != one.scan.paused {
		t.Errorf("scanPauseLines: split %+v, one file %+v", got.scan, one.scan)
	}
	if !one.pause.Paused {
		t.Fatalf("the fixture ends paused (pause 4 after the resume), readPause says %+v", one.pause)
	}
}

// lineStarts is the byte offset at which each line of data starts.
func lineStarts(data []byte) []int {
	starts := []int{0}
	for i, c := range data {
		if c == '\n' && i+1 < len(data) {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// TestAwaitControlFindsALineInASegmentThatAppearsMeanwhile: pause's wait reads the lines appended after the size it took
// before it asked, and each poll lists the record again, so the launcher's answer in a segment that did not exist when the
// wait began is found.
func TestAwaitControlFindsALineInASegmentThatAppearsMeanwhile(t *testing.T) {
	dir, _ := controlLedger(t, []record.GapPayload{
		{What: record.GapRecord, Why: "filler"}, {What: record.GapRecord, Why: "filler"}, pauseGap(record.GapRunPaused, 1)})
	names := ledgertest.SplitRecord(t, dir, 3)
	// The record as it is when pause asks: its last segment is not there yet.
	later := filepath.Join(t.TempDir(), "later")
	last := filepath.Join(dir, names[2])
	if err := os.Rename(last, later); err != nil {
		t.Fatal(err)
	}
	from := eventsSize(dir)
	type found struct {
		why string
		seq uint64
		err error
	}
	done := make(chan found, 1)
	go func() {
		why, seq, err := awaitControl(t.Context(), dir, 1, from, 30*time.Second)
		done <- found{why, seq, err}
	}()
	// The launcher starts the segment: it appears in the run directory with the answer in it.
	if err := os.Rename(later, last); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-done:
		if f.err != nil || f.why != record.GapRunPaused {
			t.Fatalf("awaitControl = %q (seq %d), %v; want the pause line of the new segment", f.why, f.seq, f.err)
		}
	case <-time.After(time.Minute):
		t.Fatal("awaitControl did not find the line of the new segment")
	}
}
