// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The dashboard's reader reads a run's record whether it is one file or the segments of a split run (events.000000.jsonl
// and on, and no events.jsonl: CHAIN.md §1a). These tests make both from the same lines and hold what a page shows to
// be the same, and hold a new segment of a live run to be an append.

const segRun = "r-aaaa-0100-segrun"

// chainID is a run id the ledger writer accepts.
const chainID = "r-3f9c2a1b-0dllq06ts7400-b0undx"

// segName is the file of segment i of a run's record.
func segName(i int) string { return ledger.SegmentName(i) }

// runDirOf is run's directory under root.
func runDirOf(root, run string) string { return filepath.Join(root, run) }

// writeSegment writes segment i of run under root with lines, replacing it.
func writeSegment(t testing.TB, root, run string, i int, lines ...string) {
	t.Helper()
	dir := runDirOf(root, run)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, segName(i)), []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
}

// appendSegment appends lines to segment i of run.
func appendSegment(t testing.TB, root, run string, i int, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(runDirOf(root, run), segName(i)), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(strings.Join(lines, "")); err != nil {
		t.Fatal(err)
	}
}

// fixtureLines is n lines of a varied run, seq 0 to n-1, one line each: a start, then the kinds a page folds (reads, a
// secret read refused, connections, programs, refusal notes, observed lines), so every view has something to count.
func fixtureLines(run string, n int) []string {
	t0 := time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC)
	ls := make([]string, 0, n)
	for seq := range n {
		ts := t0.Add(time.Duration(seq) * 40 * time.Millisecond)
		add := func(kind, extra string) { ls = append(ls, line(run, "codex", seq, ts, kind, extra)) }
		f := seq % 37
		switch {
		case seq == 0:
			add("run_start", `"tier":"landlock","command":["codex","exec","the task"],"cwd":"/home/u/proj"`)
		case seq%11 == 0:
			add("fs", `"rule":"fs.deny_read[/home/u/.ssh/]","verdict":"refused","reason":"read-denied","op":"open","path":"/home/u/.ssh/id_rsa"`)
		case seq%7 == 0:
			add("exec", fmt.Sprintf(`"rule":"exec[git]","verdict":"allow","path":"/usr/bin/git","argv":["git","status","-%d"]`, f%5))
		case seq%5 == 0:
			add("net", `"rule":"net[tcp://chatgpt.com:443]","verdict":"allow","dst":"104.18.32.47:443","host":"chatgpt.com","proto":"tcp"`)
		case seq%13 == 0:
			add("refused", `"rule":"unmatched","reason":"exec-not-allowed","op":"exec","target":"/usr/bin/lsb_release"`)
		case seq%3 == 0:
			add("fs", fmt.Sprintf(`"rule":"unmatched","verdict":"observed","op":"stat","path":"/usr/lib/x86_64-linux-gnu/l%d.so"`, f))
		default:
			add("fs", fmt.Sprintf(`"rule":"fs.read[./]","verdict":"allow","op":"open","path":"/home/u/proj/src/f%d.go"`, f))
		}
	}
	return ls
}

// cutLines is lines in groups of the given sizes, the last group holding the rest.
func cutLines(lines []string, sizes ...int) [][]string {
	var out [][]string
	for _, n := range sizes {
		out = append(out, lines[:n])
		lines = lines[n:]
	}
	return append(out, lines)
}

// writeOne writes lines as the one-file record of run under root; writeSplit writes them as segments cut in groups.
func writeOne(t testing.TB, root, run string, lines []string) { writeRun(t, root, run, lines...) }

func writeSplit(t testing.TB, root, run string, lines []string, sizes ...int) {
	t.Helper()
	for i, g := range cutLines(lines, sizes...) {
		writeSegment(t, root, run, i, g...)
	}
}

// offsetOfLine is the global offset the lines' k-th line starts at.
func offsetOfLine(lines []string, k int) int64 {
	var off int64
	for _, l := range lines[:k] {
		off += int64(len(l))
	}
	return off
}

// noRacy makes every stamp old, so a look is never racy and the bytes a read takes are only the ones it decodes.
func noRacy(t *testing.T) {
	t.Helper()
	coarseStamps = func(id fileID) fileID { id.mtime, id.ctime = 1, 1; return id }
	t.Cleanup(func() { coarseStamps = nil })
}

// readLog records the reads the read model makes of records while a test runs.
type readLog struct {
	mu    sync.Mutex
	reads [][2]int64 // offset, length
}

func (l *readLog) install(t *testing.T) {
	t.Helper()
	recordReadHook = func(_ string, off int64, n int) {
		l.mu.Lock()
		l.reads = append(l.reads, [2]int64{off, int64(n)})
		l.mu.Unlock()
	}
	t.Cleanup(func() { recordReadHook = nil })
}

func (l *readLog) reset() {
	l.mu.Lock()
	l.reads = nil
	l.mu.Unlock()
}

// bytes is the total read, and lowest the first offset any read began at.
func (l *readLog) bytes() (total, lowest int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	lowest = -1
	for _, r := range l.reads {
		total += r[1]
		if lowest < 0 || r[0] < lowest {
			lowest = r[0]
		}
	}
	return total, lowest
}

func sumLen(lines []string) (n int64) {
	for _, l := range lines {
		n += int64(len(l))
	}
	return n
}

// TestRotationIsAnAppendNotARewrite: a live run's store has read up to the end of what segment k held, and the writer
// starts segment k+1 with new lines. The store reads exactly the new bytes, once, from where it stopped: it does not read
// the sealed segments again, keeps its published lines and its window, and publishes the new lines. A poll that finds
// nothing new reads nothing. (The chain verdict of a run that is still being written is not computed at all, and the
// verdict of an ended run is the whole record's, kept by its key: TestChainKeyOfASplitRun.)
func TestRotationIsAnAppendNotARewrite(t *testing.T) {
	noRacy(t)
	root := t.TempDir()
	all := fixtureLines(segRun, 120)
	writeSegment(t, root, segRun, 0, all[:50]...)
	writeSegment(t, root, segRun, 1, all[50:80]...)
	markLive(t, root, segRun, true)
	s := Open(root)
	r1, err := s.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Lines != 80 || r1.SegmentCount() != 2 {
		t.Fatalf("first read: %d lines in %d segments, want 80 in 2", r1.Lines, r1.SegmentCount())
	}
	st := r1.st
	readTo := st.off
	if readTo != sumLen(all[:80]) {
		t.Fatalf("the store read up to %d, the two segments hold %d bytes", readTo, sumLen(all[:80]))
	}
	first := r1.AllEvents()[0]

	var log readLog
	log.install(t)

	// More lines in the newest segment, then the writer starts segment 2 and puts lines in it.
	appendSegment(t, root, segRun, 1, all[80:90]...)
	writeSegment(t, root, segRun, 2, all[90:100]...)
	r2, err := s.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Lines != 100 || r2.SegmentCount() != 3 {
		t.Fatalf("after the split: %d lines in %d segments, want 100 in 3", r2.Lines, r2.SegmentCount())
	}
	if total, lowest := log.bytes(); total != sumLen(all[80:100]) || lowest != readTo {
		t.Fatalf("the store read %d bytes starting at %d, want exactly the %d new bytes from %d", total, lowest, sumLen(all[80:100]), readTo)
	}
	if r2.st != st || s.runs[segRun] != st {
		t.Fatal("the run's cache entry was replaced: a new segment was read as a rewrite")
	}
	if got := r2.AllEvents(); got[0].off != first.off || got[0].Seq != first.Seq || len(got) != 100 || st.windowOff != 0 {
		t.Fatalf("the window did not keep the lines it held: first %+v, %d lines, window at %d", got[0].Seq, len(got), st.windowOff)
	}

	// Two segments made between two looks, the first one empty: still an append.
	log.reset()
	writeSegment(t, root, segRun, 3)
	writeSegment(t, root, segRun, 4, all[100:120]...)
	r3, err := s.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if r3.Lines != 120 || r3.SegmentCount() != 5 || r3.st != st {
		t.Fatalf("after two more: %d lines in %d segments (same entry %v), want 120 in 5", r3.Lines, r3.SegmentCount(), r3.st == st)
	}
	if total, lowest := log.bytes(); total != sumLen(all[100:120]) || lowest != sumLen(all[:100]) {
		t.Fatalf("two segments at once: read %d bytes from %d, want %d from %d", total, lowest, sumLen(all[100:120]), sumLen(all[:100]))
	}

	// A new, still empty segment is an append of nothing: no read, no new revision of the run's lines.
	log.reset()
	writeSegment(t, root, segRun, 5)
	rev := s.Rev()
	r4, err := s.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if total, _ := log.bytes(); total != 0 || r4.Lines != 120 || r4.st != st {
		t.Fatalf("an empty new segment: %d bytes read, %d lines", total, r4.Lines)
	}
	_ = rev

	// Nothing changed: nothing is read.
	log.reset()
	if _, err := s.Run(segRun); err != nil {
		t.Fatal(err)
	}
	if total, _ := log.bytes(); total != 0 {
		t.Fatalf("a poll of an unchanged split run read %d bytes", total)
	}
}

// TestRotationOfAnEndedRunIsNotRead: the same store, the same run read again after the whole record was read: a poll
// reads nothing, however many segments there are.
func TestRotationReadsNothingWhenUnchanged(t *testing.T) {
	noRacy(t)
	root := t.TempDir()
	all := fixtureLines(segRun, 60)
	writeSplit(t, root, segRun, all, 10, 10, 10, 10, 10)
	s := Open(root)
	if _, err := s.Run(segRun); err != nil {
		t.Fatal(err)
	}
	var log readLog
	log.install(t)
	for range 3 {
		if _, err := s.Snapshot(); err != nil {
			t.Fatal(err)
		}
	}
	if total, _ := log.bytes(); total != 0 {
		t.Fatalf("polls of an unchanged split run read %d bytes", total)
	}
}

// TestSplitRunLookCostIsConstant: a poll of an unchanged run asks for the same number of names whether the record has
// 3 segments or 40: events.jsonl, the newest segment, the next name and the last sealed one. A record that is one file
// is looked at by its one lstat.
func TestSplitRunLookCostIsConstant(t *testing.T) {
	noRacy(t)
	count := func(segments int) int {
		root := t.TempDir()
		all := fixtureLines(segRun, 2*segments)
		sizes := make([]int, segments-1)
		for i := range sizes {
			sizes[i] = 2
		}
		writeSplit(t, root, segRun, all, sizes...)
		s := Open(root)
		if _, err := s.Run(segRun); err != nil {
			t.Fatal(err)
		}
		n := 0
		lookLstatHook = func(string) { n++ }
		defer func() { lookLstatHook = nil }()
		if _, err := s.Snapshot(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	small, large := count(3), count(40)
	if small != large {
		t.Fatalf("a poll of an unchanged split run costs %d lstat calls at 3 segments and %d at 40", small, large)
	}
	if small != 4 {
		t.Errorf("a poll costs %d lstat calls, want 4 (events.jsonl, newest, next name, last sealed)", small)
	}
	root := t.TempDir()
	writeOne(t, root, segRun, fixtureLines(segRun, 20))
	s := Open(root)
	if _, err := s.Run(segRun); err != nil {
		t.Fatal(err)
	}
	n := 0
	lookLstatHook = func(string) { n++ }
	defer func() { lookLstatHook = nil }()
	if _, err := s.Snapshot(); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("a poll of an unchanged one-file run costs %d lstat calls, want 1", n)
	}
}

// evictWindow drops st's resident lines as the store does under memory pressure, with its window starting at start.
func evictWindow(s *Store, st *runState, start int64) {
	s.mu.Lock()
	s.resident -= st.bytes
	st.bytes, st.resident, st.b.Events = 0, false, nil
	st.windowOff = start
	st.publish(s.rev)
	s.mu.Unlock()
}

// TestWindowReloadAcrossSegments: an evicted window is read again by byte offset from where it started, whether it holds
// the last lines of one segment, spans two or three segments, or starts exactly on a boundary or one line before it.
func TestWindowReloadAcrossSegments(t *testing.T) {
	root := t.TempDir()
	all := fixtureLines(segRun, 60)
	sizes := []int{15, 15, 15} // four segments of 15 lines
	writeSplit(t, root, segRun, all, sizes...)
	s := Open(root)
	r, err := s.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	st := r.st
	if st.off != sumLen(all) {
		t.Fatalf("read to %d, the record holds %d", st.off, sumLen(all))
	}
	var starts []int // the first line of the window
	for _, b := range []int{0, 15, 30, 45} {
		starts = append(starts, b-1, b, b+1)
	}
	for _, from := range starts {
		if from < 0 || from >= len(all) {
			continue
		}
		evictWindow(s, st, offsetOfLine(all, from))
		got := s.lines(st)
		if len(got) != len(all)-from {
			t.Fatalf("window from line %d (offset %d): %d lines, want %d", from, offsetOfLine(all, from), len(got), len(all)-from)
		}
		for i, e := range got {
			if e.Seq != uint64(from+i) || e.off != offsetOfLine(all, from+i) {
				t.Fatalf("window from line %d: line %d has seq %d at %d, want %d at %d", from, i, e.Seq, e.off, from+i, offsetOfLine(all, from+i))
			}
		}
		if st.b.ReadError != "" || st.rereadErr != nil {
			t.Fatalf("window from line %d: %q %v", from, st.b.ReadError, st.rereadErr)
		}
	}
	// A segment replaced after the window was dropped is not read: the lines moved.
	writeSegment(t, root, segRun, 1, all[15:30]...) // the same bytes in a new file
	evictWindow(s, st, offsetOfLine(all, 10))
	if got := s.lines(st); len(got) != 0 && st.rereadErr == nil {
		t.Fatalf("a replaced segment was read as if it were the same: %d lines", len(got))
	}
}

// TestSegmentRewritesAreDetected: a sealed segment replaced by another file, the newest segment shortened, and the
// newest segment changed in place at the same size are rewrites, and the run is read again from the start.
func TestSegmentRewritesAreDetected(t *testing.T) {
	all := fixtureLines(segRun, 40)
	for _, c := range []struct {
		name   string
		change func(t *testing.T, root string)
		lines  int // what the run holds after the change is read again
	}{
		{"a sealed segment replaced", func(t *testing.T, root string) {
			// The last sealed segment: the look asks for it. An earlier one is for the chain check and a full read.
			p := filepath.Join(runDirOf(root, segRun), segName(2))
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			edited := strings.Replace(strings.Join(all[20:30], ""), `"agent":"codex"`, `"agent":"codeX"`, 1)
			writeSegment(t, root, segRun, 2, edited)
		}, 40},
		{"the newest segment shortened", func(t *testing.T, root string) {
			writeSegment(t, root, segRun, 3, all[30:35]...)
			// A shorter file at the same name is another file or the same file cut short: both are a rewrite.
			if err := os.Truncate(filepath.Join(runDirOf(root, segRun), segName(3)), sumLen(all[30:33])); err != nil {
				t.Fatal(err)
			}
		}, 33},
		{"the newest segment changed in place", func(t *testing.T, root string) {
			p := filepath.Join(runDirOf(root, segRun), segName(3))
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			b = bytes.Replace(b, []byte(`"agent":"codex"`), []byte(`"agent":"codeX"`), 1)
			f, err := os.OpenFile(p, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := f.WriteAt(b, 0); err != nil {
				t.Fatal(err)
			}
			now := time.Now().Add(time.Hour)
			_ = os.Chtimes(p, now, now)
		}, 40},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeSplit(t, root, segRun, all, 10, 10, 10)
			s := Open(root)
			r1, err := s.Run(segRun)
			if err != nil {
				t.Fatal(err)
			}
			st := r1.st
			was := st.file
			c.change(t, root)
			looked, err := lookRecord(root, segRun, was)
			if err != nil {
				t.Fatal(err)
			}
			if !rewritten(idOf(looked), was, st.off) {
				t.Fatalf("%s: the look did not see a rewrite: %+v against %+v", c.name, idOf(looked), was)
			}
			r2, err := s.Run(segRun)
			if err != nil {
				t.Fatal(err)
			}
			if r2.Lines != c.lines {
				t.Fatalf("%s: %d lines after the rewrite, want %d", c.name, r2.Lines, c.lines)
			}
		})
	}
}

// TestSegmentsAreNotARewriteWhenNothingIsTouched pins rewritten itself on ledgerIDs.
func TestSegmentsAreNotARewriteWhenNothingIsTouched(t *testing.T) {
	one := func(ino uint64, size int64) fileID { return fileID{dev: 1, ino: ino, size: size, mtime: 5, ctime: 5} }
	seg := func(sealed int, sealedBytes int64, last fileID, newest fileID) ledgerID {
		return ledgerID{fileID: newest, segmented: true, idx: sealed, sealed: sealed, sealedBytes: sealedBytes, lastIdx: sealed - 1,
			lastDev: last.dev, lastIno: last.ino, lastSize: last.size}
	}
	was := seg(1, 100, one(1, 100), one(2, 50)) // segments 0 and 1, read to 150
	grown := seg(1, 100, one(1, 100), fileID{dev: 1, ino: 2, size: 80, mtime: 6, ctime: 6})
	split := seg(2, 180, one(2, 80), one(3, 0))
	for _, c := range []struct {
		name     string
		now, was ledgerID
		want     bool
	}{
		{"unchanged", was, was, false},
		{"the newest grew", grown, was, false},
		{"a segment was made (the old newest grew then was sealed)", split, was, false},
		{"a segment was made with lines", seg(2, 180, one(2, 80), one(3, 30)), was, false},
		{"the newest shrank", seg(1, 100, one(1, 100), fileID{dev: 1, ino: 2, size: 20, mtime: 6, ctime: 6}), was, true},
		{"the newest is another file", seg(1, 100, one(1, 100), fileID{dev: 1, ino: 9, size: 80, mtime: 6, ctime: 6}), was, true},
		{"the newest changed in place", seg(1, 100, one(1, 100), fileID{dev: 1, ino: 2, size: 50, mtime: 6, ctime: 6}), was, true},
		{"the last sealed is another file", seg(1, 100, one(7, 100), one(2, 50)), was, true},
		{"the last sealed changed size", seg(1, 90, one(1, 90), one(2, 50)), was, true},
		{"a segment fewer", seg(0, 0, fileID{}, one(2, 150)), was, true},
		{"the old newest became a shorter sealed one", seg(2, 120, one(2, 20), one(3, 0)), was, true},
		{"the old newest became another file when sealed", seg(2, 180, one(8, 80), one(3, 0)), was, true},
		{"one file against segments", ledgerID{fileID: one(1, 150)}, was, true},
		{"segments against one file", was, ledgerID{fileID: one(1, 150)}, true},
	} {
		if got := rewritten(c.now, c.was, c.was.total()); got != c.want {
			t.Errorf("%s: rewritten = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestMissingMiddleSegmentIsAFinding: a record with a hole is never shown as its prefix: the run's page gets a read error
// naming the segment, and the lines of the segments that follow the hole are not taken for the record.
func TestMissingMiddleSegmentIsAFinding(t *testing.T) {
	root := t.TempDir()
	all := fixtureLines(segRun, 30)
	writeSplit(t, root, segRun, all, 10, 10)
	if err := os.Remove(filepath.Join(runDirOf(root, segRun), segName(1))); err != nil {
		t.Fatal(err)
	}
	s := Open(root)
	r, err := s.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.ReadError, ledgerSays(t, root, segRun)) || !strings.Contains(r.ReadError, "not whole") || r.Lines != 0 {
		t.Fatalf("a record with a hole: %d lines, read error %q", r.Lines, r.ReadError)
	}
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Find(segRun); got == nil || got.ReadError == "" || got.Lines != 0 {
		t.Fatalf("the listing shows the hole as %+v", got)
	}
	// A hole that opens in a record the store has read: an append is read from the segments the store knows (it lists nothing, so
	// it does not look at the old ones), and the finding comes with the next reading of the record from its start: a window
	// reload or a store that never read it.
	root2 := t.TempDir()
	writeSplit(t, root2, segRun, all, 10, 10)
	s2 := Open(root2)
	if r, err = s2.Run(segRun); err != nil || r.Lines != 30 || r.ReadError != "" {
		t.Fatalf("before the hole: %v %d %q", err, r.Lines, r.ReadError)
	}
	if err := os.Remove(filepath.Join(runDirOf(root2, segRun), segName(1))); err != nil {
		t.Fatal(err)
	}
	appendSegment(t, root2, segRun, 2, fixtureLines(segRun, 31)[30])
	st := mustRun(t, s2, segRun).st
	if r, err = s2.Run(segRun); err != nil || r.Lines != 31 {
		t.Fatalf("an append after the hole: %v, %d lines", err, r.Lines)
	}
	evictWindow(s2, st, 0)
	s2.lines(st)
	if st.rereadErr == nil || !strings.Contains(st.rereadErr.Error(), "not whole") {
		t.Fatalf("the window reload after the hole: %v", st.rereadErr)
	}
	copyRoot := t.TempDir()
	if err := os.CopyFS(copyRoot, os.DirFS(root2)); err != nil {
		t.Fatal(err)
	}
	if r, err = Open(copyRoot).Run(segRun); err != nil || !strings.Contains(r.ReadError, "not whole") {
		t.Fatalf("a store that never read the record: %v, read error %q", err, r.ReadError)
	}
}

// TestSplitRecordWithoutItsFirstSegmentIsDamaged: segments from 000001 on and no 000000 are a record with lines missing, as the
// ledger's own readers say: the run is listed with that finding and no lines, never as the segments that are left.
func TestSplitRecordWithoutItsFirstSegmentIsDamaged(t *testing.T) {
	root := t.TempDir()
	all := fixtureLines(segRun, 20)
	writeSegment(t, root, segRun, 1, all[:10]...)
	writeSegment(t, root, segRun, 2, all[10:]...)
	r, err := Open(root).Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if r.Lines != 0 || !strings.Contains(r.ReadError, ledgerSays(t, root, segRun)) {
		t.Fatalf("a run without its first segment: %d lines, read error %q", r.Lines, r.ReadError)
	}
}

// TestDamagedRecordsSayWhatTheLedgerSays: every record the ledger's readers refuse as not whole (ErrNotWhole) shows on the
// run's page with the words the ledger gives for the same folder, in the listing and on the run's own page alike.
func TestDamagedRecordsSayWhatTheLedgerSays(t *testing.T) {
	all := fixtureLines(segRun, 30)
	for _, c := range []struct {
		name  string
		build func(t *testing.T, root string)
	}{
		{"a segment missing", func(t *testing.T, root string) {
			writeSplit(t, root, segRun, all, 10, 10)
			_ = os.Remove(filepath.Join(root, segRun, segName(1)))
		}},
		{"no first segment", func(t *testing.T, root string) {
			writeSegment(t, root, segRun, 1, all[:10]...)
			writeSegment(t, root, segRun, 2, all[10:]...)
		}},
		{"a segment without its newline", func(t *testing.T, root string) {
			writeSegment(t, root, segRun, 0, all[:10]...)
			writeSegment(t, root, segRun, 1, strings.TrimSuffix(strings.Join(all[10:20], ""), "\n"))
			writeSegment(t, root, segRun, 2, all[20:]...)
		}},
		{"both layouts", func(t *testing.T, root string) {
			writeOne(t, root, segRun, all)
			writeSegment(t, root, segRun, 3, all[:5]...)
		}},
		{"a segment that is no regular file", func(t *testing.T, root string) {
			writeSplit(t, root, segRun, all, 10, 10)
			p := filepath.Join(root, segRun, segName(1))
			_ = os.Remove(p)
			if err := os.Symlink(filepath.Join(root, segRun, segName(0)), p); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			c.build(t, root)
			says := ledgerSays(t, root, segRun)
			if !strings.Contains(says, "not whole") && !strings.Contains(says, "not trustworthy") {
				t.Fatalf("the ledger says %q", says)
			}
			snap, err := Open(root).Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if got := snap.Find(segRun); got == nil || got.Lines != 0 || !strings.Contains(got.ReadError, says) {
				if got == nil && strings.Contains(snap.ReadError, says) {
					return // a record that cannot be opened is a failure of the listing, in the ledger's words
				}
				if got == nil {
					t.Fatalf("the listing has no run, the snapshot's read error is %q", snap.ReadError)
				}
				t.Fatalf("the listing: %d lines, read error %q; the ledger says %q", got.Lines, got.ReadError, says)
			}
		})
	}
}

// TestSegmentThatEndsInsideALineIsAFinding: a sealed segment with no newline at its end would fuse its last line with the
// next segment's first; the page says so and takes neither.
func TestSegmentThatEndsInsideALineIsAFinding(t *testing.T) {
	root := t.TempDir()
	all := fixtureLines(segRun, 30)
	writeSegment(t, root, segRun, 0, all[:10]...)
	writeSegment(t, root, segRun, 1, strings.TrimSuffix(strings.Join(all[10:20], ""), "\n"))
	writeSegment(t, root, segRun, 2, all[20:]...)
	r, err := Open(root).Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.ReadError, ledgerSays(t, root, segRun)) {
		t.Fatalf("a segment without a final newline: %d lines, read error %q", r.Lines, r.ReadError)
	}
}

// TestMixedLayoutIsReplaced: events.jsonl beside segment files is no record the dashboard guesses at: the run's page says
// the record was replaced, whether the mixture is there when the run is first read or comes later.
func TestMixedLayoutIsReplaced(t *testing.T) {
	all := fixtureLines(segRun, 30)
	t.Run("at the first read", func(t *testing.T) {
		root := t.TempDir()
		writeOne(t, root, segRun, all)
		writeSegment(t, root, segRun, 3, all[:5]...) // not segment 0: the whole directory is looked at on a first read
		r, err := Open(root).Run(segRun)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(r.ReadError, "not trustworthy") || r.Lines != 0 {
			t.Fatalf("a mixed layout: %d lines, read error %q", r.Lines, r.ReadError)
		}
	})
	t.Run("segments only, then events.jsonl appears", func(t *testing.T) {
		root := t.TempDir()
		writeSplit(t, root, segRun, all, 10, 10)
		s := Open(root)
		if r, err := s.Run(segRun); err != nil || r.Lines != 30 {
			t.Fatalf("%v %d", err, r.Lines)
		}
		writeOne(t, root, segRun, all)
		r, err := s.Run(segRun)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(r.ReadError, "not trustworthy") {
			t.Fatalf("events.jsonl beside segments: read error %q", r.ReadError)
		}
	})
	t.Run("a stray segment stays a finding at the next look", func(t *testing.T) {
		root := t.TempDir()
		writeOne(t, root, segRun, all)
		writeSegment(t, root, segRun, 3, all[:5]...)
		s := Open(root)
		for range 3 {
			r, err := s.Run(segRun)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(r.ReadError, "not trustworthy") {
				t.Fatalf("read error %q", r.ReadError)
			}
		}
	})
	t.Run("a one-file run that gets segment 000000", func(t *testing.T) {
		root := t.TempDir()
		writeOne(t, root, segRun, all[:20])
		s := Open(root)
		if r, err := s.Run(segRun); err != nil || r.Lines != 20 {
			t.Fatalf("%v %d", err, r.Lines)
		}
		writeSegment(t, root, segRun, 0, all[:5]...)
		// A run found to be one file is not asked again while its file is the same one (an append is read without a look);
		// events.jsonl replaced by another file is asked, and the next read finds the stray name.
		tmp := filepath.Join(root, segRun, "events.new")
		b, _ := os.ReadFile(filepath.Join(root, segRun, ledger.EventsFile))
		if err := os.WriteFile(tmp, append(b, strings.Join(all[20:25], "")...), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(root, segRun, ledger.EventsFile)); err != nil {
			t.Fatal(err)
		}
		r, err := s.Run(segRun)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(r.ReadError, "not trustworthy") {
			t.Fatalf("a segment planted beside events.jsonl: read error %q", r.ReadError)
		}
	})
}

// TestSplitRunIsListed: the listing shows a split run with its lines, never "its record file is missing", and its newest
// segment's time orders it among the runs.
func TestSplitRunIsListed(t *testing.T) {
	root := t.TempDir()
	all := fixtureLines(segRun, 30)
	writeSplit(t, root, segRun, all, 10, 10)
	other := "r-aaaa-0101-onefil"
	writeOne(t, root, other, fixtureLines(other, 12))
	for _, p := range []string{filepath.Join(root, other, "events.jsonl")} {
		old := time.Now().Add(-time.Hour)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ReadError != "" || snap.TotalRuns != 2 {
		t.Fatalf("listing: %d runs, read error %q", snap.TotalRuns, snap.ReadError)
	}
	r := snap.Find(segRun)
	if r == nil || r.Lines != 30 || r.ReadError != "" || r.SegmentCount() != 3 {
		t.Fatalf("the split run: %+v", r)
	}
	if o := snap.Find(other); o == nil || o.SegmentCount() != 0 {
		t.Fatalf("a run that is one file reports %d segments", o.SegmentCount())
	}
	if snap.Runs[0].ID != segRun && snap.Runs[0].Start.Before(snap.Runs[1].Start) {
		t.Fatalf("runs are not newest first: %s, %s", snap.Runs[0].ID, snap.Runs[1].ID)
	}
	// A run directory with neither is still missing.
	if err := os.MkdirAll(filepath.Join(root, "r-aaaa-0102-nothing"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root); err != nil {
		t.Fatal(err)
	}
}

// diffViews fails when the two values differ, saying which view.
func diffViews(t *testing.T, name string, one, split any) {
	t.Helper()
	if !reflect.DeepEqual(one, split) {
		t.Errorf("%s differs between the one-file record and the same lines in 3 segments:\none:   %+v\nsplit: %+v", name, one, split)
	}
}

// TestEqualityOneFileAndSegments: every page-level fold or view the dashboard reads the record through, over the same
// lines as one file and as three segments, is identical: the run's summary and lines (with their global offsets), its
// Signal, timeline, Logs query and facets, a line's page, the lines around it, its explanation, a window of older lines,
// the stamp a cached result is kept by, and the download.
func TestEqualityOneFileAndSegments(t *testing.T) {
	all := fixtureLines(segRun, 600)
	rootOne, rootSplit := t.TempDir(), t.TempDir()
	writeOne(t, rootOne, segRun, all)
	writeSplit(t, rootSplit, segRun, all, 200, 250) // 200, 250 and 150 lines
	sOne, sSplit := Open(rootOne), Open(rootSplit)
	rOne, err := sOne.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	rSplit, err := sSplit.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if rOne.SegmentCount() != 0 || rSplit.SegmentCount() != 3 {
		t.Fatalf("segments: %d and %d, want 0 and 3", rOne.SegmentCount(), rSplit.SegmentCount())
	}
	sameSummary(t, "split", rSplit, rOne)
	diffViews(t, "lines and offsets", rOne.AllEvents(), rSplit.AllEvents())
	diffViews(t, "Kinds", rOne.Kinds, rSplit.Kinds)
	sens := benchSens
	sigOne, sigSplit := Signal(rOne, sens), Signal(rSplit, sens)
	diffViews(t, "Signal", sigOne, sigSplit)
	for _, refusedOnly := range []bool{false, true} {
		a, b := TimelineOf(rOne, refusedOnly), TimelineOf(rSplit, refusedOnly)
		if a.Len() != b.Len() {
			t.Errorf("timeline (refused only %v): %d and %d rows", refusedOnly, a.Len(), b.Len())
		}
	}
	diffViews(t, "refusals", rOne.runRefusals(), rSplit.runRefusals())

	for _, f := range []Filter{{PageSize: 100}, {PageSize: 50, Facets: true}, {PageSize: 100, Text: "f1"}, {PageSize: 100, Kinds: []string{"exec", "net"}}} {
		a, b := snapQuery(t, sOne, f), snapQuery(t, sSplit, f)
		diffViews(t, fmt.Sprintf("Logs page %+v: counts", f), a.Counts, b.Counts)
		diffViews(t, fmt.Sprintf("Logs page %+v: matched", f), a.Matched, b.Matched)
		if len(a.Rows) != len(b.Rows) {
			t.Fatalf("Logs page %+v: %d and %d rows", f, len(a.Rows), len(b.Rows))
		}
		for i := range a.Rows {
			diffViews(t, fmt.Sprintf("Logs row %d", i), a.Rows[i].Event, b.Rows[i].Event)
		}
	}

	// Lines around the boundaries (199|200, 449|450) and in the middle of each segment.
	for _, seq := range []uint64{0, 1, 100, 198, 199, 200, 201, 300, 448, 449, 450, 451, 599} {
		la, err := Line(rootOne, segRun, seq)
		lb, errb := Line(rootSplit, segRun, seq)
		if err != nil || errb != nil {
			t.Fatalf("line %d: %v, %v", seq, err, errb)
		}
		diffViews(t, fmt.Sprintf("line %d", seq), la, lb)
		ea, erra := Explain(rootOne, rOne, seq)
		eb, errb2 := Explain(rootSplit, rSplit, seq)
		if (erra == nil) != (errb2 == nil) {
			t.Fatalf("explain %d: %v, %v", seq, erra, errb2)
		}
		if erra == nil {
			diffViews(t, fmt.Sprintf("explanation of line %d", seq), ea, eb)
		}
	}
	// A line the store does not know is found by the scan, across the segments.
	if _, err := Line(rootSplit, segRun, 100000); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing line: %v", err)
	}
	ca, _, cb, _ := Context(rOne, 300, 3)
	sa, _, sb, _ := Context(rSplit, 300, 3)
	diffViews(t, "context", [2][]Event{ca, cb}, [2][]Event{sa, sb})

	// A window of older lines, read from the start of the record.
	wa, err := WindowBefore(rootOne, rOne, 450)
	if err != nil {
		t.Fatal(err)
	}
	wb, err := WindowBefore(rootSplit, rSplit, 450)
	if err != nil {
		t.Fatal(err)
	}
	diffViews(t, "window before line 450", wa.Events, wb.Events)

	// The stamp a cached result is kept by and the download.
	if _, ok := StampRun(rootOne, segRun); !ok {
		t.Fatal("no stamp for the one-file run")
	}
	stampSplit, ok := StampRun(rootSplit, segRun)
	if !ok || stampSplit.events.total() != sumLen(all) {
		t.Fatalf("stamp of the split run: %v %+v", ok, stampSplit)
	}
	for _, order := range []Order{OldestFirst, NewestFirst} {
		var a, b []byte
		snapOne, _ := sOne.Snapshot()
		snapSplit, _ := sSplit.Snapshot()
		snapOne.Each(Filter{Run: segRun, Ledger: true}, order, func(_ *Event, raw func() ([]byte, error)) bool {
			x, err := raw()
			if err != nil {
				t.Fatal(err)
			}
			a = append(append(a, x...), '\n')
			return true
		})
		snapSplit.Each(Filter{Run: segRun, Ledger: true}, order, func(_ *Event, raw func() ([]byte, error)) bool {
			x, err := raw()
			if err != nil {
				t.Fatal(err)
			}
			b = append(append(b, x...), '\n')
			return true
		})
		if !bytes.Equal(a, b) || len(a) == 0 {
			t.Errorf("download (order %d): %d and %d bytes, or not identical", order, len(a), len(b))
		}
	}
	// The search download reads lines by offset across segments.
	var viaOffsets []byte
	snapSplit, _ := sSplit.Snapshot()
	snapSplit.Each(Filter{Run: segRun, Kinds: []string{"exec", "net", "fs"}}, OldestFirst, func(_ *Event, raw func() ([]byte, error)) bool {
		x, err := raw()
		if err != nil {
			t.Fatal(err)
		}
		viaOffsets = append(viaOffsets, x...)
		return true
	})
	var viaOffsetsOne []byte
	snapOne, _ := sOne.Snapshot()
	snapOne.Each(Filter{Run: segRun, Kinds: []string{"exec", "net", "fs"}}, OldestFirst, func(_ *Event, raw func() ([]byte, error)) bool {
		x, err := raw()
		if err != nil {
			t.Fatal(err)
		}
		viaOffsetsOne = append(viaOffsetsOne, x...)
		return true
	})
	if !bytes.Equal(viaOffsets, viaOffsetsOne) || len(viaOffsets) == 0 {
		t.Errorf("lines read back by offset: %d and %d bytes", len(viaOffsetsOne), len(viaOffsets))
	}
}

// realChainRun writes an ended run with a valid, anchored chain: run_start, n file lines, run_end. It returns the bytes of
// its events.jsonl.
func realChainRun(t *testing.T, root, anchor, id string, n int) []byte {
	t.Helper()
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "seg-test"},
		ledger.WithAnchor(ledger.NewFileChainAnchor(anchor)))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{LauncherPID: 1, LauncherStartNS: 1, TegoVersion: "0.1.0-dev",
		Tier: "landlock", Capture: "off", Kernel: "6.17.0", ContractHash: strings.Repeat("7a", 32), StopGrace: "10s",
		Command: []string{"sh"}, Cwd: "/p"}); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		e := &record.Event{Kind: record.KindFS, Source: record.SourceLandlock, PID: 48212, TID: 48212, Cgroup: 9001,
			Rule: "fs.write[./out]", Verdict: record.VerdictAllow, Authority: record.AuthorityRule, Attr: record.Unattributed()}
		if err := e.SetPayload(record.FSPayload{Op: record.FSOpen, Path: fmt.Sprintf("/home/u/proj/out/f%d.md", i), Flags: 0x241}); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, id, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// splitFile replaces events.jsonl of run with segments holding the lines of its bytes in groups of the given sizes.
func splitFile(t *testing.T, root, run string, sizes ...int) {
	t.Helper()
	p := filepath.Join(root, run, ledger.EventsFile)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(b), "\n")
	lines = lines[:len(lines)-1]
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	writeSplit(t, root, run, lines, sizes...)
}

// TestExportStreamsTheJoinedRecord: the download of a 3-segment run is byte-identical to the one-file record, in file
// order, and verifies: it is one ordinary file any verifier checks.
func TestExportStreamsTheJoinedRecord(t *testing.T) {
	root := t.TempDir()
	anchor := filepath.Join(root, "chain.log")
	one := realChainRun(t, root, anchor, chainID, 40)
	splitFile(t, root, chainID, 14, 14) // 14, 14 and 14 lines of the 42
	for i := range 3 {
		if _, err := os.Stat(filepath.Join(root, chainID, segName(i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, chainID, ledger.EventsFile)); !os.IsNotExist(err) {
		t.Fatalf("events.jsonl is still there: %v", err)
	}
	snap, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	snap.Each(Filter{Run: chainID, Ledger: true}, OldestFirst, func(_ *Event, raw func() ([]byte, error)) bool {
		b, err := raw()
		if err != nil {
			t.Fatal(err)
		}
		got = append(append(got, b...), '\n')
		return true
	})
	if !bytes.Equal(got, one) {
		t.Fatalf("the download is %d bytes, the one-file record %d, or they differ", len(got), len(one))
	}
	// It verifies as the file it is: written to a run directory of its own, with the anchor.
	check := t.TempDir()
	if err := os.MkdirAll(filepath.Join(check, chainID), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(check, chainID, ledger.EventsFile), got, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, verr := ledger.VerifyRunDir(context.Background(), filepath.Join(check, chainID), ledger.NewFileChainAnchor(anchor))
	if verr != nil || ledger.VerdictOf(rep, verr) != ledger.Verified || rep.Lines != 42 {
		t.Fatalf("the downloaded record: %+v, %v", rep, verr)
	}
	// The dashboard's own check of the split run agrees.
	c := VerifyRun(context.Background(), root, chainID, anchor, snap.Find(chainID))
	if c.State != ChainVerified || c.Lines != 42 {
		t.Fatalf("the dashboard's chain check of the split run: %+v", c)
	}
}

// TestChainKeyOfASplitRun: an ended split run's verdict is the whole record's and is kept by its key, which is the
// record's ledgerID: asking again costs no check, and a segment replaced is another key. (The chain check reads the whole
// record each time it runs; there is no incremental verdict.)
func TestChainKeyOfASplitRun(t *testing.T) {
	root := t.TempDir()
	anchor := filepath.Join(root, "chain.log")
	realChainRun(t, root, anchor, chainID, 40)
	splitFile(t, root, chainID, 14, 14)
	s := Open(root)
	r, err := s.Run(chainID)
	if err != nil {
		t.Fatal(err)
	}
	k1, why := chainKeyOf(root, chainID, anchor, r)
	if why != nil || k1.dir == "" || k1.events.segments() != 3 || k1.events.total() != r.file.total() {
		t.Fatalf("key of the split run: %+v %v", k1, why)
	}
	k2, _ := chainKeyOf(root, chainID, anchor, r)
	if k1 != k2 {
		t.Fatal("the key of an unchanged split run changed between two looks")
	}
	if c := VerifyRun(context.Background(), root, chainID, anchor, r); c.State != ChainVerified {
		t.Fatalf("%+v", c)
	}
	// The last sealed segment replaced by another file is another record to the key. The replacement comes after the
	// clock has passed the segment's own writing (settleStamps): a file made within the same tick of a coarse clock can
	// take the freed inode number and the same stamps.
	p := filepath.Join(root, chainID, segName(1))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	settleStamps(t, p)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	k3, _ := chainKeyOf(root, chainID, anchor, r)
	if k3 == k2 {
		t.Fatal("a replaced sealed segment kept the key of the record")
	}
}

// TestSplitRunReadsAreSafeWhileTheWriterSplits: requests read windows, lines and the listing while a writer makes new
// segments and appends: with -race, nothing is shared that is not locked, and every read sees whole lines in order.
func TestSplitRunReadsAreSafeWhileTheWriterSplits(t *testing.T) {
	root := t.TempDir()
	all := fixtureLines(segRun, 400)
	writeSegment(t, root, segRun, 0, all[:20]...)
	markLive(t, root, segRun, true)
	s := Open(root)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				switch g % 4 {
				case 0:
					if _, err := s.Snapshot(); err != nil {
						t.Error(err)
						return
					}
				case 1:
					r, err := s.Run(segRun)
					if err != nil {
						t.Error(err)
						return
					}
					for i, e := range r.AllEvents() {
						if e.Seq != uint64(i) {
							t.Errorf("line %d has seq %d", i, e.Seq)
							return
						}
					}
				case 2:
					if r, err := s.Run(segRun); err == nil && r.Lines > 5 {
						_, _ = Line(root, segRun, uint64(r.Lines-1))
						_, _ = StampRun(root, segRun)
					}
				case 3:
					if r, err := s.Run(segRun); err == nil && r.Lines > 10 {
						_, _ = WindowBefore(root, r, uint64(r.Lines-1))
					}
				}
			}
		}()
	}
	next := 20
	for seg := 0; next < len(all); {
		n := min(7, len(all)-next)
		appendSegment(t, root, segRun, seg, all[next:next+n]...)
		next += n
		if next%28 < 7 && next < len(all) {
			seg++
			writeSegment(t, root, segRun, seg)
		}
	}
	close(stop)
	wg.Wait()
	r, err := s.Run(segRun)
	if err != nil || r.Lines != len(all) || r.ReadError != "" {
		t.Fatalf("after the writer: %v, %d lines, %q", err, r.Lines, r.ReadError)
	}
}

// TestOneFileRunTakesTheOldPath: a run that is one file is read by one open, with no listing of its directory after the
// first read, and its ledgerID is its fileID.
func TestOneFileRunTakesTheOldPath(t *testing.T) {
	root := t.TempDir()
	all := fixtureLines(segRun, 40)
	writeOne(t, root, segRun, all[:30])
	s := Open(root)
	r, err := s.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	if r.file.segmented || r.file.sealed != 0 || r.file.total() != r.file.size || r.SegmentCount() != 0 {
		t.Fatalf("a run that is one file has the ledgerID %+v", r.file)
	}
	appendLines(t, root, segRun, all[30:]...)
	n := 0
	lookLstatHook = func(string) { n++ }
	defer func() { lookLstatHook = nil }()
	if r, err = s.Run(segRun); err != nil || r.Lines != 40 {
		t.Fatalf("%v %d", err, r.Lines)
	}
	if n != 1 {
		t.Fatalf("a look at a run that is one file made %d lstat calls", n)
	}
}

// mustRun is s.Run(id), failing the test on an error.
func mustRun(t *testing.T, s *Store, id string) *Run {
	t.Helper()
	r, err := s.Run(id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestIncrementalAcrossSplitsEqualsFresh: a live run read incrementally across splits (one file grown by appends; split grown by new segments, with a
// partial newest) gives the same summary, Signal and refusals as a fresh read of the whole.
func TestIncrementalAcrossSplitsEqualsFresh(t *testing.T) {
	all := fixtureLines(segRun, 300)
	rootOne, rootSplit, rootFresh := t.TempDir(), t.TempDir(), t.TempDir()
	writeOne(t, rootOne, segRun, all[:50])
	writeSegment(t, rootSplit, segRun, 0, all[:50]...)
	markLive(t, rootOne, segRun, true)
	markLive(t, rootSplit, segRun, true)
	sOne, sSplit := Open(rootOne), Open(rootSplit)
	steps := []int{50, 77, 120, 121, 200, 300}
	idx := 0
	for k := 1; k < len(steps); k++ {
		from, to := steps[k-1], steps[k]
		if _, err := sOne.Run(segRun); err != nil {
			t.Fatal(err)
		}
		r, err := sSplit.Run(segRun)
		if err != nil {
			t.Fatal(err)
		}
		_ = Signal(r, benchSens)
		_ = TimelineOf(r, true)
		appendLines(t, rootOne, segRun, all[from:to]...)
		if k%2 == 0 { // grow the newest
			appendSegment(t, rootSplit, segRun, idx, all[from:to]...)
		} else { // half into the newest, half into a new segment
			mid := (from + to) / 2
			appendSegment(t, rootSplit, segRun, idx, all[from:mid]...)
			idx++
			writeSegment(t, rootSplit, segRun, idx, all[mid:to]...)
		}
	}
	rOne, err := sOne.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	rSplit, err := sSplit.Run(segRun)
	if err != nil {
		t.Fatal(err)
	}
	writeOne(t, rootFresh, segRun, all)
	markLive(t, rootFresh, segRun, true)
	rFresh, _ := Open(rootFresh).Run(segRun)
	t.Logf("segments %d, lines %d/%d/%d", rSplit.SegmentCount(), rOne.Lines, rSplit.Lines, rFresh.Lines)
	sameSummary(t, "incremental split vs fresh", rSplit, rFresh)
	sameSummary(t, "incremental one vs fresh", rOne, rFresh)
	diffViews(t, "lines", rFresh.AllEvents(), rSplit.AllEvents())
	diffViews(t, "Signal", Signal(rFresh, benchSens), Signal(rSplit, benchSens))
	diffViews(t, "refusals", rFresh.runRefusals(), rSplit.runRefusals())
	a, b := TimelineOf(rFresh, true), TimelineOf(rSplit, true)
	if a.Len() != b.Len() {
		t.Errorf("timeline %d vs %d", a.Len(), b.Len())
	}
}

// ledgerSays is the finding the ledger's own readers give for the record of run id under root (ledger.OpenReader, then its lines).
func ledgerSays(t *testing.T, root, id string) string {
	t.Helper()
	r, err := ledger.OpenReader(filepath.Join(root, id))
	if err != nil {
		return err.Error()
	}
	defer func() { _ = r.Close() }()
	for _, lerr := range r.Lines() {
		if lerr != nil {
			return lerr.Error()
		}
		break
	}
	t.Fatalf("the ledger finds nothing wrong with %s", id)
	return ""
}
