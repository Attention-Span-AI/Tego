// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// splitRun is a closed run of n body events whose record was cut into segment files at the line boundaries
// pick chooses (indexes into lineCuts): its directory, its record's bytes, and the anchor its Close wrote.
func splitRun(t *testing.T, n int, pick func(cuts []int) []int) (dir string, data []byte, anchor *memAnchor) {
	t.Helper()
	dir, anchor = closedRun(t, n)
	data = recordOf(t, dir)
	writeSegmented(t, dir, data, pick(lineCuts(data)))
	return dir, data, anchor
}

// everyLine cuts after every line: one segment per line.
func everyLine(cuts []int) []int { return cuts[:len(cuts)-1] }

func TestSegmentNames(t *testing.T) {
	for _, i := range []int{0, 1, 42, 999_999} {
		name := SegmentName(i)
		if got, ok := ParseSegmentName(name); !ok || got != i {
			t.Errorf("SegmentName(%d) = %q parses as %d, %v", i, name, got, ok)
		}
	}
	if SegmentName(0) != "events.000000.jsonl" || SegmentName(999_999) != "events.999999.jsonl" {
		t.Errorf("names: %q, %q", SegmentName(0), SegmentName(999_999))
	}
	if SegmentName(-1) != "" || SegmentName(MaxSegments) != "" {
		t.Errorf("an index outside the range has no name: %q, %q", SegmentName(-1), SegmentName(MaxSegments))
	}
	for _, bad := range []string{"events.jsonl", "events.1.jsonl", "events.0000001.jsonl", "events.00000a.jsonl",
		"events.000000.jsonl.tmp", "xevents.000000.jsonl", "events.000000.json", "events..jsonl", "events.-00001.jsonl",
		"events.+00001.jsonl", "events.000000.jsonl\n", ""} {
		if i, ok := ParseSegmentName(bad); ok {
			t.Errorf("ParseSegmentName(%q) = %d, true: not a segment name", bad, i)
		}
	}
}

func TestSegmentsListsEveryLayout(t *testing.T) {
	open := func(dir string) *sys.FD {
		t.Helper()
		d, err := openRunDirForRead(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close() })
		return d
	}
	write := func(dir, name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("none", func(t *testing.T) {
		dir := t.TempDir()
		write(dir, "events.1.jsonl", []byte("not a segment"))
		write(dir, "events.0000001.jsonl", []byte("not a segment"))
		write(dir, "lock", nil)
		layout, segs, err := Segments(open(dir), dir)
		if err != nil || layout != LayoutNone || len(segs) != 0 {
			t.Fatalf("Segments = %v, %v, %v; want none", layout, segs, err)
		}
		if has, err := HasRecord(dir); err != nil || has {
			t.Errorf("HasRecord = %v, %v", has, err)
		}
		if _, err := RecordStat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("RecordStat of a directory with no record = %v, want os.ErrNotExist", err)
		}
	})
	t.Run("one file", func(t *testing.T) {
		dir := t.TempDir()
		write(dir, EventsFile, []byte("abc\n"))
		layout, segs, err := Segments(open(dir), dir)
		if err != nil || layout != LayoutOneFile || len(segs) != 1 || segs[0].Name != EventsFile || segs[0].Size != 4 {
			t.Fatalf("Segments = %v, %+v, %v", layout, segs, err)
		}
		info, err := RecordStat(dir)
		if err != nil || info.Layout != LayoutOneFile || info.Segments != 1 || info.Size != 4 || info.ModTime.IsZero() {
			t.Errorf("RecordStat = %+v, %v", info, err)
		}
	})
	t.Run("segmented", func(t *testing.T) {
		dir := t.TempDir()
		write(dir, SegmentName(2), []byte("cc\n"))
		write(dir, SegmentName(0), []byte("a\n"))
		write(dir, SegmentName(1), nil)
		write(dir, "events.12.jsonl", []byte("ignored"))
		layout, segs, err := Segments(open(dir), dir)
		if err != nil || layout != LayoutSegmented || len(segs) != 3 {
			t.Fatalf("Segments = %v, %+v, %v", layout, segs, err)
		}
		for i, want := range []struct {
			name string
			size int64
		}{{SegmentName(0), 2}, {SegmentName(1), 0}, {SegmentName(2), 3}} {
			if segs[i].Name != want.name || segs[i].Size != want.size || segs[i].Index != i || !segs[i].Regular() {
				t.Errorf("segment %d = %+v, want %s of %d bytes", i, segs[i], want.name, want.size)
			}
		}
		if info, err := RecordStat(dir); err != nil || info.Layout != LayoutSegmented || info.Segments != 3 || info.Size != 5 {
			t.Errorf("RecordStat = %+v, %v", info, err)
		}
		if n, err := RecordSize(dir); err != nil || n != 5 {
			t.Errorf("RecordSize = %d, %v", n, err)
		}
		if has, err := HasRecord(dir); err != nil || !has {
			t.Errorf("HasRecord = %v, %v", has, err)
		}
	})
	t.Run("mixed", func(t *testing.T) {
		dir := t.TempDir()
		write(dir, EventsFile, []byte("a\n"))
		write(dir, SegmentName(0), []byte("a\n"))
		layout, segs, err := Segments(open(dir), dir)
		if err != nil || layout != LayoutMixed || len(segs) != 2 || segs[0].Name != EventsFile {
			t.Fatalf("Segments = %v, %+v, %v", layout, segs, err)
		}
		if _, err := RecordStat(dir); !errors.Is(err, ErrMixedLayout) {
			t.Errorf("RecordStat = %v, want ErrMixedLayout", err)
		}
	})
}

func TestStreamReadsAcrossSegments(t *testing.T) {
	_, data, _ := closedRunDir(t, 12)
	dir := t.TempDir()
	cuts := []int{0, 7, 7, 500, len(data) - 3, len(data) - 3}
	writeSegmented(t, dir, data, cuts)
	s, err := openStreamPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if s.Layout() != LayoutSegmented {
		t.Fatalf("layout %v", s.Layout())
	}
	if size, err := s.Size(); err != nil || size != int64(len(data)) {
		t.Fatalf("Size = %d, %v; want %d", size, err, len(data))
	}
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Go(func() {
			for off := g; off < len(data); off += 37 + g {
				for _, n := range []int{1, 5, 64, 700, 4096} {
					p := make([]byte, n)
					got, err := s.ReadAt(p, int64(off))
					want := data[off:min(off+n, len(data))]
					if !bytes.Equal(p[:got], want) {
						t.Errorf("ReadAt(%d bytes at %d) = %d bytes, different from the record's", n, off, got)
						return
					}
					if got < n && !errors.Is(err, io.EOF) || got == n && err != nil {
						t.Errorf("ReadAt(%d at %d) = %d, %v", n, off, got, err)
						return
					}
				}
			}
		})
	}
	wg.Wait()
	if n, err := s.ReadAt(make([]byte, 4), int64(len(data))+10); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt past the end = %d, %v", n, err)
	}
	if _, err := s.ReadAt(make([]byte, 1), -1); err == nil {
		t.Error("ReadAt at a negative offset succeeded")
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close = %v", err)
	}
	if _, err := s.ReadAt(make([]byte, 1), 0); !errors.Is(err, os.ErrClosed) {
		t.Errorf("ReadAt after Close = %v", err)
	}
}

func TestStreamRefreshSeesTheNextSegment(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, flag int) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(content); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	write(SegmentName(0), "aaa\n", os.O_APPEND)
	s, err := openStreamPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	size := func() int64 {
		t.Helper()
		n, err := s.Size()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	read := func() string {
		t.Helper()
		p := make([]byte, 64)
		n, err := s.ReadAt(p, 0)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		return string(p[:n])
	}
	if changed, err := s.Refresh(); err != nil || changed || size() != 4 {
		t.Fatalf("Refresh with nothing new = %v, %v, size %d", changed, err, size())
	}
	write(SegmentName(0), "bbb\n", os.O_APPEND) // the newest segment grows without any Refresh
	if size() != 8 || read() != "aaa\nbbb\n" {
		t.Fatalf("growth of the newest segment: size %d, %q", size(), read())
	}
	write(SegmentName(1), "ccc\n", os.O_EXCL)
	if size() != 8 {
		t.Fatalf("the next segment shows before Refresh: size %d", size())
	}
	if changed, err := s.Refresh(); err != nil || !changed || size() != 12 || read() != "aaa\nbbb\nccc\n" {
		t.Fatalf("Refresh = %v, %v; size %d, %q", changed, err, size(), read())
	}
	// Two segments at once, and a Refresh that lists no directory: the owner may search a directory it cannot read.
	if os.Geteuid() != 0 {
		if err := os.Chmod(dir, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	}
	write(SegmentName(2), "dd\n", os.O_EXCL)
	write(SegmentName(3), "e\n", os.O_EXCL)
	if changed, err := s.Refresh(); err != nil || !changed || size() != 17 || read() != "aaa\nbbb\nccc\ndd\ne\n" {
		t.Fatalf("Refresh over two new segments = %v, %v; size %d, %q", changed, err, size(), read())
	}
	segs, err := s.Segments()
	if err != nil || len(segs) != 4 || segs[0].Size != 8 || segs[1].Size != 4 || segs[3].Size != 2 {
		t.Fatalf("Segments = %+v, %v", segs, err)
	}
}

func TestStreamRefreshFailsOnANextNameThatIsALink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SegmentName(0)), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := openStreamPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := os.Symlink(SegmentName(0), filepath.Join(dir, SegmentName(1))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Refresh(); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("Refresh = %v, want ELOOP: a link is no segment", err)
	}
}

func TestStreamRefusesAReplacedSealedSegment(t *testing.T) {
	setup := func(t *testing.T) (string, *Stream) {
		t.Helper()
		dir := t.TempDir()
		for i, c := range []string{"0123456789\n", "abcdefghij\n", "KLMNOPQRST\n"} {
			if err := os.WriteFile(filepath.Join(dir, SegmentName(i)), []byte(c), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s, err := openStreamPath(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return dir, s
	}
	readFirst := func(s *Stream) error {
		_, err := s.ReadAt(make([]byte, 4), 2)
		return err
	}
	t.Run("same bytes, another file", func(t *testing.T) {
		dir, s := setup(t)
		path := filepath.Join(dir, SegmentName(0))
		if err := os.WriteFile(path+".new", []byte("0123456789\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
		if err := readFirst(s); !errors.Is(err, ErrCorruptLedger) {
			t.Fatalf("a sealed segment replaced by a file with the same bytes read as %v, want ErrCorruptLedger", err)
		}
	})
	t.Run("the same file, rewritten in place with its mtime put back", func(t *testing.T) {
		// Same inode, same size, same mtime: only the change time, which no call sets back, says it was written.
		dir, s := setup(t)
		path := filepath.Join(dir, SegmentName(0))
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte("X"), 3); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
			t.Fatal(err)
		}
		if err := readFirst(s); !errors.Is(err, ErrCorruptLedger) {
			t.Fatalf("a sealed segment rewritten in place read as %v, want ErrCorruptLedger", err)
		}
	})
	t.Run("the same file, changed", func(t *testing.T) {
		dir, s := setup(t)
		if err := os.Truncate(filepath.Join(dir, SegmentName(1)), 4); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadAt(make([]byte, 4), 13); !errors.Is(err, ErrCorruptLedger) {
			t.Fatalf("a sealed segment cut short read as %v, want ErrCorruptLedger", err)
		}
	})
	t.Run("removed", func(t *testing.T) {
		dir, s := setup(t)
		if err := os.Remove(filepath.Join(dir, SegmentName(0))); err != nil {
			t.Fatal(err)
		}
		if err := readFirst(s); !errors.Is(err, ErrCorruptLedger) {
			t.Fatalf("a sealed segment removed read as %v, want ErrCorruptLedger", err)
		}
	})
	t.Run("an open segment is the file it was", func(t *testing.T) {
		dir, s := setup(t)
		if err := readFirst(s); err != nil {
			t.Fatal(err)
		}
		// Swapped after it was read and kept open: the Stream reads what it holds, and the swap is the next open's.
		path := filepath.Join(dir, SegmentName(0))
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		if err := readFirst(s); err != nil {
			t.Fatalf("a segment held open: %v", err)
		}
	})
}

func TestStreamKeepsFewDescriptorsOpen(t *testing.T) {
	dir := t.TempDir()
	var data []byte
	for i := range 40 {
		line := []byte(strings.Repeat(string(rune('a'+i%26)), 30) + "\n")
		data = append(data, line...)
		if err := os.WriteFile(filepath.Join(dir, SegmentName(i)), line, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := openStreamPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	open := func() int {
		t.Helper()
		ents, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Skip("no /proc/self/fd")
		}
		n := 0
		for _, e := range ents {
			if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && strings.HasPrefix(target, real+"/events.") {
				n++
			}
		}
		return n
	}
	got := make([]byte, len(data))
	if n, err := s.ReadAt(got, 0); n != len(data) || (err != nil && !errors.Is(err, io.EOF)) || !bytes.Equal(got, data) {
		t.Fatalf("read %d of %d bytes: %v", n, len(data), err)
	}
	if n := open(); n > maxOpenSegments+1 {
		t.Errorf("%d segments open after reading 40, want at most %d sealed and the newest", n, maxOpenSegments)
	}
	for _, off := range []int{0, 31 * 5, 31 * 39, 31 * 17, 31 * 2, 31 * 30} { // jump about: the cache holds
		if _, err := s.ReadAt(make([]byte, 5), int64(off)); err != nil {
			t.Fatal(err)
		}
	}
	if n := open(); n > maxOpenSegments+1 {
		t.Errorf("%d segments open after jumping about, want at most %d", n, maxOpenSegments+1)
	}
	_ = s.Close()
	if n := open(); n != 0 {
		t.Errorf("%d segment descriptors left open after Close", n)
	}
}

func TestStreamSegmentOf(t *testing.T) {
	dir := t.TempDir()
	for i, c := range []string{"aa\n", "", "bbbb\n", ""} {
		if err := os.WriteFile(filepath.Join(dir, SegmentName(i)), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := openStreamPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for off, want := range map[int64]string{0: SegmentName(0), 2: SegmentName(0), 3: SegmentName(2), 7: SegmentName(2)} {
		if seg, ok := s.SegmentOf(off); !ok || seg.Name != want {
			t.Errorf("SegmentOf(%d) = %s, %v; want %s", off, seg.Name, ok, want)
		}
	}
	for _, off := range []int64{8, 100, -1} {
		if seg, ok := s.SegmentOf(off); ok {
			t.Errorf("SegmentOf(%d) = %s: no segment holds it", off, seg.Name)
		}
	}
}

// TestStateReadsTheNewestSegment: run_end alone in the last segment is what State finds, and a run whose run_end is
// not yet written is lost or running as the lock says, whatever the segments.
func TestStateReadsTheNewestSegment(t *testing.T) {
	dir, data, _ := splitRun(t, 5, everyLine)
	if got := stateOf(t, dir); got != StateEnded {
		t.Fatalf("a split ended run is %s", got)
	}
	lines := bytes.SplitAfter(bytes.TrimSuffix(data, nil), []byte("\n"))
	live := bytes.Join(lines[:len(lines)-2], nil) // run_end and the empty remainder dropped
	writeSegmented(t, dir, live, lineCuts(live)[:3])
	if err := os.Remove(filepath.Join(dir, SegmentName(len(lineCuts(live))))); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if got := stateOf(t, dir); got != StateLost {
		t.Fatalf("a split run with no run_end and a free lock is %s, want lost", got)
	}
	hold := holdLock(t, dir)
	if got := stateOf(t, dir); got != StateRunning {
		t.Fatalf("with the lock held it is %s, want running", got)
	}
	_ = hold.Close()
}

func TestStateWithEmptyTrailingSegment(t *testing.T) {
	dir, data, _ := closedRunDir(t, 4)
	cuts := lineCuts(data)
	// Segments 0 and 1 hold the lines; 2, 3 and 4 are the empty files a Writer leaves between creating a segment and
	// writing its first line.
	writeSegmented(t, dir, data, []int{cuts[2], len(data), len(data), len(data), len(data)})
	if got := stateOf(t, dir); got != StateEnded {
		t.Errorf("an ended run with empty trailing segments is %s, want ended", got)
	}
	lines := bytes.Join(bytes.SplitAfter(data, []byte("\n"))[:3], nil)
	writeSegmented(t, dir, lines, []int{len(lines), len(lines)})
	if got := stateOf(t, dir); got != StateLost {
		t.Errorf("a run cut after its third line, with empty trailing segments and a free lock, is %s, want lost", got)
	}
	for i := 0; i < 3; i++ {
		if err := os.WriteFile(filepath.Join(dir, SegmentName(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := stateOf(t, dir); got != StateEmpty {
		t.Errorf("a run whose every segment is empty is %s, want empty", got)
	}
}

// closedRunDir is closedRun with the record's bytes beside it.
func closedRunDir(t *testing.T, n int) (string, []byte, *memAnchor) {
	t.Helper()
	dir, anchor := closedRun(t, n)
	return dir, recordOf(t, dir), anchor
}

func TestLinesAndBackwardAcrossSegments(t *testing.T) {
	dir, data, _ := closedRunDir(t, 30)
	want := storedLines(t, dir) // the one file's lines, read before the same bytes are cut into segments
	cuts := lineCuts(data)
	writeSegmented(t, dir, data, []int{cuts[3], cuts[3], cuts[10], cuts[11], cuts[25]})
	equalLines(t, storedLines(t, dir), want)
	r, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if size, err := r.Size(); err != nil || size != int64(len(data)) {
		t.Fatalf("Size = %d, %v; want %d", size, err, len(data))
	}
	var back []string
	for en, err := range r.Backward() {
		if err != nil {
			t.Fatal(err)
		}
		back = append(back, string(en.Line))
	}
	slices.Reverse(back)
	equalLines(t, back, want)
	// LinesFrom takes a global offset: from the start of line 12 it yields lines 12 on, whichever segment holds it.
	var from []string
	for l, err := range r.LinesFrom(int64(cuts[11])) {
		if err != nil {
			t.Fatal(err)
		}
		from = append(from, string(l))
	}
	equalLines(t, from, want[12:])
	// Entries and Iter decode through the same stream.
	n := 0
	for _, err := range r.Iter() {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != len(want) {
		t.Errorf("Iter yielded %d events, want %d", n, len(want))
	}
}

// TestReaderSeesASegmentCreatedAfterOpen: a Reader held across a split sees the new segment on its next pass, as it
// sees appended bytes of a one-file run today.
func TestReaderSeesASegmentCreatedAfterOpen(t *testing.T) {
	_, data, _ := closedRunDir(t, 6)
	cuts := lineCuts(data)
	dir := t.TempDir()
	writeSegmented(t, dir, data[:cuts[3]], nil)
	r, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	count := func() int {
		n := 0
		for _, err := range r.Lines() {
			if err != nil {
				t.Fatal(err)
			}
			n++
		}
		return n
	}
	if got := count(); got != 4 {
		t.Fatalf("first pass: %d lines, want 4", got)
	}
	if err := os.WriteFile(filepath.Join(dir, SegmentName(1)), data[cuts[3]:], 0o600); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != 8 {
		t.Fatalf("a pass after the next segment was created: %d lines, want 8", got)
	}
	if size, err := r.Size(); err != nil || size != int64(len(data)) {
		t.Fatalf("Size = %d, %v", size, err)
	}
}

// TestFollowerCrossesASegmentBoundary follows a run whose record is split while it is written: the test plays the
// Writer from the follower's idle callback, so every step happens when the follower has read everything there is.
func TestFollowerCrossesASegmentBoundary(t *testing.T) {
	one, data, _ := closedRunDir(t, 6)
	cuts := lineCuts(data) // 8 lines
	dir := filepath.Join(t.TempDir(), testRef.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, LockFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	seg := func(i int) string { return filepath.Join(dir, SegmentName(i)) }
	if err := os.WriteFile(seg(0), data[:cuts[2]], 0o600); err != nil { // lines 0-2
		t.Fatal(err)
	}
	lock := holdLock(t, dir)
	fl, err := Follow(dir, Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fl.Close() }()
	if mode, _ := fl.Wake(); mode != WakeInotify {
		t.Logf("wake mode %s: the poll backstop carries this test", mode)
	}
	step := 0
	fl.OnIdle(func() error {
		step++
		var err error
		switch step {
		case 1: // segment 0 grows, and segment 1 appears with its first lines
			err = appendFile(seg(0), data[cuts[2]:cuts[3]])
			if err == nil {
				err = os.WriteFile(seg(1), data[cuts[3]:cuts[4]], 0o600)
			}
		case 2: // the newest segment grows
			err = appendFile(seg(1), data[cuts[4]:cuts[5]])
		case 3: // an empty segment, then one with the rest, and the lock released
			err = os.WriteFile(seg(2), nil, 0o600)
			if err == nil {
				err = os.WriteFile(seg(3), data[cuts[5]:], 0o600)
			}
			if err == nil {
				err = sys.Flock(lock, unix.LOCK_UN)
				_ = lock.Close()
			}
		}
		return err
	})
	got := followAll(t, fl, 30*time.Second)
	if got.err != nil {
		t.Fatalf("follow across segments: %d lines, %v", len(got.lines), got.err)
	}
	if step < 3 {
		t.Fatalf("only %d idle steps ran", step)
	}
	equalLines(t, got.lines, storedLines(t, one))
	for i, c := range got.cursors {
		if c.Offset != int64(lineStart(cuts, i)) || c.Seq != uint64(i) {
			t.Fatalf("cursor %d = %+v, want offset %d seq %d", i, c, lineStart(cuts, i), i)
		}
	}
}

// lineStart is the offset where line i starts, from lineCuts.
func lineStart(cuts []int, i int) int {
	if i == 0 {
		return 0
	}
	return cuts[i-1]
}

func appendFile(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

// TestFollowerSegmentMadeBeforeTheLockProbeIsRead: the Writer finishes in a new segment between the follower's read
// that found the end and its lock probe. A lock seen free means every segment exists, so the follower must read the
// new one before it decides the run was lost.
func TestFollowerSegmentMadeBeforeTheLockProbeIsRead(t *testing.T) {
	_, data, _ := closedRunDir(t, 3)
	cuts := lineCuts(data)
	dir := filepath.Join(t.TempDir(), testRef.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, LockFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SegmentName(0)), data[:cuts[2]], 0o600); err != nil {
		t.Fatal(err)
	}
	lock := holdLock(t, dir)
	finished := false
	prev := beforeLockProbe
	beforeLockProbe = func() {
		if finished {
			return
		}
		finished = true
		if err := os.WriteFile(filepath.Join(dir, SegmentName(1)), data[cuts[2]:], 0o600); err != nil {
			t.Error(err)
		}
		_ = sys.Flock(lock, unix.LOCK_UN)
	}
	t.Cleanup(func() { beforeLockProbe = prev })
	fl, err := Follow(dir, Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fl.Close() }()
	got := followAll(t, fl, 20*time.Second)
	if !finished {
		t.Fatal("the probe hook never ran")
	}
	if got.err != nil || len(got.lines) != 5 {
		t.Fatalf("follow: %d lines, %v; want all 5 and a clean end", len(got.lines), got.err)
	}
}

// TestCursorOffsetsAreGlobal: a cursor taken over a split run is the cursor of the same line over the run as one
// file, and resuming from it, in either layout, delivers the same lines after it.
func TestCursorOffsetsAreGlobal(t *testing.T) {
	one, data, _ := closedRunDir(t, 9)
	split := t.TempDir()
	cuts := lineCuts(data)
	writeSegmented(t, split, data, []int{cuts[1], cuts[1], cuts[4], cuts[7]})
	for _, name := range []string{LockFile} {
		if b, err := os.ReadFile(filepath.Join(one, name)); err == nil {
			_ = os.WriteFile(filepath.Join(split, name), b, 0o600)
		}
	}
	follow := func(dir string, from Cursor) followed {
		t.Helper()
		fl, err := Follow(dir, from)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fl.Close() }()
		return followAll(t, fl, 20*time.Second)
	}
	whole, parts := follow(one, Cursor{}), follow(split, Cursor{})
	if whole.err != nil || parts.err != nil {
		t.Fatalf("follow: %v, %v", whole.err, parts.err)
	}
	equalLines(t, parts.lines, whole.lines)
	if !slices.Equal(parts.cursors, whole.cursors) {
		t.Fatalf("cursors differ:\n split %+v\n  one  %+v", parts.cursors, whole.cursors)
	}
	for _, k := range []int{0, 1, 3, 4, 6, 8} {
		a, b := follow(one, whole.cursors[k]), follow(split, whole.cursors[k])
		if a.err != nil || b.err != nil {
			t.Fatalf("resume from cursor %d: %v, %v", k, a.err, b.err)
		}
		equalLines(t, b.lines, a.lines)
		if len(b.lines) != len(whole.lines)-k-1 {
			t.Fatalf("resume from cursor %d delivered %d lines, want %d", k, len(b.lines), len(whole.lines)-k-1)
		}
	}
	// A cursor taken over the run as one file names a line the split run holds, and the other way round: a cursor
	// whose offset is inside a line is refused in both.
	bad := whole.cursors[3]
	bad.Offset++
	if got := follow(split, bad); !errors.Is(got.err, ErrCursorMismatch) {
		t.Fatalf("a cursor inside a line over a split run: %v, want ErrCursorMismatch", got.err)
	}
}

func TestVerifyNamesTheSegmentOfABreak(t *testing.T) {
	t.Run("hole", func(t *testing.T) {
		dir, _, anchor := splitRun(t, 5, everyLine)
		if err := os.Remove(filepath.Join(dir, SegmentName(3))); err != nil {
			t.Fatal(err)
		}
		r, err := OpenReader(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		rep, err := r.Verify(context.Background(), anchor)
		if !errors.Is(err, ErrUnverified) || !errors.Is(err, ErrCorruptChain) || !strings.Contains(err.Error(), SegmentName(3)) {
			t.Fatalf("Verify = %v; want an unverified chain-broken error naming %s", err, SegmentName(3))
		}
		if !rep.AtLine || rep.BrokenLine != 3 || rep.Lines != 3 {
			t.Errorf("report %+v: want the break at line 3 after 3 lines", rep)
		}
	})
	t.Run("a segment that does not end in a newline", func(t *testing.T) {
		dir, data, anchor := closedRunDir(t, 5)
		cuts := lineCuts(data)
		writeSegmented(t, dir, data, []int{cuts[1], cuts[2] + 9, cuts[4]}) // the second cut is inside line 3
		r, err := OpenReader(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		rep, err := r.Verify(context.Background(), anchor)
		if !errors.Is(err, ErrUnverified) || !errors.Is(err, record.ErrMalformedLine) || !strings.Contains(err.Error(), SegmentName(1)) {
			t.Fatalf("Verify = %v; want an unverified line-malformed error naming %s", err, SegmentName(1))
		}
		if !rep.AtLine || rep.BrokenLine != 3 {
			t.Errorf("report %+v: want the break at line 3, the fused one", rep)
		}
		if v, reason := chaincheck.Reason(rep, err, nil); v != "mismatch" || reason != "line-malformed" {
			t.Errorf("reason %s %s", v, reason)
		}
	})
	t.Run("a whole run and its anchor verify as one file", func(t *testing.T) {
		dir, _, anchor := splitRun(t, 5, func(cuts []int) []int { return []int{cuts[2], cuts[2], cuts[5]} })
		rep := verify(t, dir, anchor)
		if !rep.Anchored || !rep.Ended || rep.Lines != 7 {
			t.Errorf("report %+v", rep)
		}
	})
}

func TestMixedLayoutIsNeitherLayout(t *testing.T) {
	dir, data, anchor := closedRunDir(t, 3)
	if err := os.WriteFile(filepath.Join(dir, SegmentName(0)), recordOf(t, dir), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = data
	if _, err := OpenReader(dir); !errors.Is(err, ErrMixedLayout) {
		t.Fatalf("OpenReader of events.jsonl beside a segment = %v, want ErrMixedLayout", err)
	}
	if _, err := Follow(dir, Cursor{}); !errors.Is(err, ErrMixedLayout) {
		t.Fatalf("Follow = %v, want ErrMixedLayout", err)
	}
	for name, a := range map[string]ChainAnchor{"anchored": anchor, "unanchored": nil} {
		rep, err := VerifyRunDir(context.Background(), dir, a)
		if v, reason := chaincheck.Reason(rep, err, nil); v != "mismatch" || reason != "ledger-replaced" {
			t.Errorf("%s: VerifyRunDir = %s %s (%v), want mismatch ledger-replaced", name, v, reason, err)
		}
	}
}

func TestSegmentThatIsASymbolicLink(t *testing.T) {
	dir, anchor := closedRun(t, 4)
	data := recordOf(t, dir)
	cuts := lineCuts(data)
	writeSegmented(t, dir, data, []int{cuts[2]})
	if err := os.Remove(filepath.Join(dir, SegmentName(1))); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(SegmentName(0), filepath.Join(dir, SegmentName(1))); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReader(dir); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("OpenReader over a link segment = %v, want ELOOP", err)
	}
	rep, err := VerifyRunDir(context.Background(), dir, anchor)
	if v, reason := chaincheck.Reason(rep, err, nil); v != "mismatch" || reason != "ledger-replaced" {
		t.Errorf("anchored: %s %s (%v), want mismatch ledger-replaced", v, reason, err)
	} else if !strings.Contains(err.Error(), SegmentName(1)) {
		t.Errorf("the finding does not name %s: %v", SegmentName(1), err)
	}
	rep, err = VerifyRunDir(context.Background(), dir, nil)
	if v, reason := chaincheck.Reason(rep, err, nil); v != "cannot-check" || reason != "unreadable" {
		t.Errorf("unanchored: %s %s (%v), want cannot-check unreadable", v, reason, err)
	}
	// A FIFO is no regular file either, and opening the directory must not block on it.
	if err := os.Remove(filepath.Join(dir, SegmentName(1))); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, SegmentName(1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReader(dir); !errors.Is(err, errNotRegular) {
		t.Fatalf("OpenReader over a FIFO segment = %v, want a refusal", err)
	}
}

// TestWriterRefusesARecordThatIsNotOne: a directory whose record files are not one record is never appended to, and
// nothing is written into it: events.jsonl beside segments, and segments with a hole in their numbers. (A run split
// by the Writer itself is resumed: TestWriterResumesASplitRun.)
func TestWriterRefusesARecordThatIsNotOne(t *testing.T) {
	for _, tc := range []struct {
		name string
		cuts func(cuts []int) []int
		prep func(t *testing.T, dir string)
		want string
	}{
		{"events.jsonl beside segments", func(c []int) []int { return []int{c[1]} }, func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, EventsFile), []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, SegmentName(0)},
		{"a hole in the numbers", func(c []int) []int { return []int{c[0], c[1]} }, func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, SegmentName(1))); err != nil {
				t.Fatal(err)
			}
		}, SegmentName(1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, data, _ := closedRunDir(t, 3)
			cuts := lineCuts(data)
			live := data[:cuts[2]] // run_end dropped: a lost run a Writer could be asked to resume
			writeSegmented(t, dir, live, tc.cuts(cuts))
			tc.prep(t, dir)
			before := dirListing(t, dir)
			for _, opts := range [][]Option{{WithExistingRunDir()}, {WithExistingRunDir(), WithExistingFiles()}} {
				w, err := Open(dir, testRef, append([]Option{WithAnchor(&memAnchor{})}, opts...)...)
				if err == nil {
					_ = w.Close(record.RunEndPayload{Reason: record.RunEndExit})
					t.Fatal("a Writer opened a record that is not one")
				}
				if !errors.Is(err, ErrSplitRecord) || !errors.Is(err, ErrUnverified) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Open = %v, want ErrSplitRecord naming %s", err, tc.want)
				}
			}
			if after := dirListing(t, dir); !slices.Equal(after, before) {
				t.Fatalf("the refused Open changed the run directory:\n before %v\n after  %v", before, after)
			}
			if lock, err := os.OpenFile(filepath.Join(dir, LockFile), os.O_RDONLY, 0); err == nil {
				defer func() { _ = lock.Close() }()
				if err := sys.Flock(lock, unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatalf("the refused Open left the run's lock held: %v", err)
				}
			}
		})
	}
}

// dirListing is every name in dir with its size, to see that nothing was written.
func dirListing(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e.Name()+":"+info.Mode().String()+":"+time.Duration(info.Size()).String())
	}
	return out
}

// TestGCOnASplitFolder: the sweep ends a lost split run in its last segment and writes no other file, and retention
// removes a split run's folder whole, as it removes any run's.
func TestGCOnASplitFolder(t *testing.T) {
	root := t.TempDir()
	now := fixedStart.Add(40 * 24 * time.Hour)
	keep := 30 * 24 * time.Hour
	split := func(ref record.RunRef) {
		t.Helper()
		dir := filepath.Join(root, ref.ID)
		data := recordOf(t, dir)
		writeSegmented(t, dir, data, lineCuts(data)[:2])
	}
	ended := makeRun(t, root, fixedStart, "b00001", StateEnded)
	lost := makeRun(t, root, fixedStart.Add(time.Minute), "b00002", StateLost)
	split(ended)
	split(lost)
	if s := stateOf(t, filepath.Join(root, ended.ID)); s != StateEnded {
		t.Fatalf("a split ended run is %s", s)
	}
	if s := stateOf(t, filepath.Join(root, lost.ID)); s != StateLost {
		t.Fatalf("a split lost run is %s", s)
	}
	var hooked []string
	hook := func(_ context.Context, _ sys.Lender, run record.RunRef) error {
		hooked = append(hooked, run.ID)
		return nil
	}
	lostDir := filepath.Join(root, lost.ID)
	anchor := &memAnchor{}
	names := func() []string {
		ents, err := os.ReadDir(lostDir)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range ents {
			out = append(out, e.Name())
		}
		return out
	}
	before := names()
	// Not yet old enough to remove: the sweep alone.
	rep, err := GC(context.Background(), root, 100*24*time.Hour, false, WithNow(func() time.Time { return now }),
		WithSweepHook(hook), WithWriterOptions(WithAnchor(anchor)))
	if err != nil {
		t.Fatal(err)
	}
	if e := rep.Errors[lost.ID]; e != nil {
		t.Errorf("the sweep of a split lost run reported %v", e)
	}
	if !slices.Contains(rep.Swept, lost.ID) || !slices.Contains(hooked, lost.ID) {
		t.Errorf("a split lost run was not swept: %+v, hooked %v", rep, hooked)
	}
	if after := names(); !slices.Equal(after, before) {
		t.Fatalf("the sweep added or removed a file of a split run:\n before %v\n after  %v", before, after)
	}
	if s := stateOf(t, lostDir); s != StateEnded {
		t.Fatalf("the swept split run is %s, want ended", s)
	}
	if _, err := verifyErr(t, lostDir, anchor); err != nil {
		t.Fatalf("the swept split run does not verify against its anchor: %v", err)
	}
	// Old enough: both folders go, segments and all.
	rep, err = GC(context.Background(), root, keep, false, WithNow(func() time.Time { return now }),
		WithSweepHook(hook), WithWriterOptions(WithAnchor(&memAnchor{})))
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []record.RunRef{ended, lost} {
		if _, err := os.Stat(filepath.Join(root, ref.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run %s was not removed: %v (report %+v)", ref.ID, err, rep)
		}
	}
}

// --- further cases ---

// TestGCOfALostRunWithAStraySegment (F1): a lost one-file run into whose folder someone drops an empty segment name is
// no longer a run gc can read, but it is still a lost run: the sweep hook runs (the orphan's tree is killed), nothing
// is appended to it, the report says what the folder is, and retention removes it in its time.
func TestGCOfALostRunWithAStraySegment(t *testing.T) {
	root := t.TempDir()
	now := fixedStart.Add(40 * 24 * time.Hour)
	lost := makeRun(t, root, fixedStart, "c00001", StateLost)
	dir := filepath.Join(root, lost.ID)
	if err := os.WriteFile(filepath.Join(dir, SegmentName(0)), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var hooked []string
	hook := func(_ context.Context, _ sys.Lender, run record.RunRef) error {
		hooked = append(hooked, run.ID)
		return nil
	}
	opts := []GCOption{WithNow(func() time.Time { return now }), WithSweepHook(hook), WithWriterOptions(WithAnchor(&memAnchor{}))}
	before := dirListing(t, dir)
	rep, err := GC(context.Background(), root, 100*24*time.Hour, false, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(hooked, lost.ID) {
		t.Fatalf("the orphan's tree was not given to the sweep hook: %v (report %+v)", hooked, rep)
	}
	if e := rep.Errors[lost.ID]; !errors.Is(e, ErrMixedLayout) || !errors.Is(e, ErrSplitRecord) || !errors.Is(e, ErrUnverified) {
		t.Errorf("the report says %v, want the mixed layout (ErrMixedLayout, ErrSplitRecord, ErrUnverified)", e)
	}
	if slices.Contains(rep.Swept, lost.ID) || !slices.Contains(rep.Kept, lost.ID) {
		t.Errorf("a run that cannot be ended was not kept as it is: %+v", rep)
	}
	if after := dirListing(t, dir); !slices.Equal(after, before) {
		t.Fatalf("gc wrote into the folder:\n before %v\n after  %v", before, after)
	}
	hooked = nil
	rep, err = GC(context.Background(), root, 30*24*time.Hour, false, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retention did not remove the folder: %v (report %+v)", err, rep)
	}
	if !slices.Contains(hooked, lost.ID) {
		t.Errorf("the hook did not run before the removal: %v", hooked)
	}
}

// TestLiveRunWithAStraySegmentKeepsWriting (F1): a segment name that appears in a live one-file run's folder does not
// move its Writer, which keeps writing the file it holds and anchors at Close; readers say what the folder is, and say
// the record again once the stray file is gone; gc leaves the run running.
func TestLiveRunWithAStraySegmentKeepsWriting(t *testing.T) {
	w, dir, anchor := openTestWriter(t)
	startRun(t, w, 2)
	stray := filepath.Join(dir, SegmentName(0))
	if err := os.WriteFile(stray, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := w.Append(gapEvent("after" + strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := OpenReader(dir); !errors.Is(err, ErrMixedLayout) {
		t.Fatalf("OpenReader beside a stray segment = %v", err)
	}
	rep, err := VerifyRunDir(context.Background(), dir, anchor)
	if v, reason := chaincheck.Reason(rep, err, nil); v != "mismatch" || reason != "ledger-replaced" {
		t.Fatalf("verify of the mixed layout: %s %s (%v)", v, reason, err)
	}
	root := filepath.Dir(dir)
	g, err := GC(context.Background(), root, time.Hour, false, WithNow(func() time.Time { return fixedStart.Add(1000 * time.Hour) }))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(g.Kept, testRef.ID) || slices.Contains(g.Deleted, testRef.ID) {
		t.Fatalf("gc did not leave the live run alone: %+v", g)
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	if head, ok, _ := anchor.Head(testRef.ID); !ok || head == "" {
		t.Fatal("Close did not anchor the run")
	}
	if n := bytes.Count(recordOf(t, dir), []byte{'\n'}); n != 1+2+3+1 {
		t.Fatalf("events.jsonl holds %d lines, want the Writer's 7", n)
	}
	if err := os.Remove(stray); err != nil {
		t.Fatal(err)
	}
	if got := verify(t, dir, anchor); !got.Anchored || !got.Ended || got.Lines != 7 {
		t.Fatalf("with the stray file gone the record verifies as it was written: %+v", got)
	}
}

// TestRecordHelpersOnAFolderThatCannotBeListed (F2): a folder the caller may search and not read answers HasRecord,
// RecordStat and RecordSize by the name events.jsonl, as the readers do.
func TestRecordHelpersOnAFolderThatCannotBeListed(t *testing.T) {
	// As root the folder lists anyway and the answers are the same.
	for _, mode := range []os.FileMode{0o300, 0o100} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "run")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, EventsFile), []byte("abcd\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			if has, err := HasRecord(dir); err != nil || !has {
				t.Errorf("HasRecord = %v, %v; want true", has, err)
			}
			info, err := RecordStat(dir)
			if err != nil || info.Layout != LayoutOneFile || info.Size != 5 || info.Segments != 1 {
				t.Errorf("RecordStat = %+v, %v", info, err)
			}
			if n, err := RecordSize(dir); err != nil || n != 5 {
				t.Errorf("RecordSize = %d, %v", n, err)
			}
		})
	}
	// With no events.jsonl at all the answer is the plain one.
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if has, err := HasRecord(dir); err != nil || has {
		t.Errorf("an unlistable folder with no record: HasRecord = %v, %v", has, err)
	}
	if _, err := RecordStat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("RecordStat of one = %v, want os.ErrNotExist", err)
	}
}

// TestSegmentChangedAfterTheListingIsAFinding (W1, W2): a sealed segment replaced, or written to, between the listing
// and the read is the record changed, a finding (ledger-replaced) and not "cannot check"; a segment gone between the
// listing and its lstat is the same, not a missing ledger.
func TestSegmentChangedAfterTheListingIsAFinding(t *testing.T) {
	check := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, ErrUnverified) || !errors.Is(err, ErrCorruptLedger) || !errors.Is(err, chaincheck.ErrLedgerReplaced) {
			t.Fatalf("%v: want ErrUnverified, ErrCorruptLedger and ErrLedgerReplaced", err)
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrLedgerMissing) {
			t.Fatalf("%v reads as a missing ledger", err)
		}
	}
	for name, change := range map[string]func(t *testing.T, dir string){
		"replaced": func(t *testing.T, dir string) {
			p := filepath.Join(dir, SegmentName(1))
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p+".new", b, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(p+".new", p); err != nil {
				t.Fatal(err)
			}
		},
		"appended": func(t *testing.T, dir string) {
			if err := appendFile(filepath.Join(dir, SegmentName(1)), []byte("more\n")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _, anchor := splitRun(t, 6, func(cuts []int) []int { return []int{cuts[2], cuts[4]} })
			r, err := OpenReader(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			change(t, dir)
			rep, verr := r.Verify(context.Background(), anchor)
			check(t, verr)
			if v, reason := chaincheck.Reason(rep, verr, nil); v != "mismatch" || reason != "ledger-replaced" {
				t.Errorf("verify says %s %s, want mismatch ledger-replaced", v, reason)
			}
			if rep.AtLine {
				t.Errorf("a changed file is no line's finding: %+v", rep)
			}
			var read error
			for _, e := range r.Iter() {
				if e != nil {
					read = e
					break
				}
			}
			check(t, read)
		})
	}
	t.Run("gone after the listing", func(t *testing.T) {
		dir, _, anchor := splitRun(t, 4, everyLine)
		afterRecordListing = func() { _ = os.Remove(filepath.Join(dir, SegmentName(2))) }
		t.Cleanup(func() { afterRecordListing = func() {} })
		_, err := OpenReader(dir)
		check(t, err)
		afterRecordListing = func() {}
		afterRecordListing = func() { _ = os.Remove(filepath.Join(dir, SegmentName(3))) }
		rep, verr := VerifyRunDir(context.Background(), dir, anchor)
		check(t, verr)
		if v, reason := chaincheck.Reason(rep, verr, nil); v != "mismatch" || reason != "ledger-replaced" {
			t.Errorf("VerifyRunDir says %s %s", v, reason)
		}
		afterRecordListing = func() { _ = os.Remove(filepath.Join(dir, SegmentName(4))) }
		st, serr := (&fsRunRepository{root: filepath.Dir(dir)}).State(context.Background(), filepath.Base(dir))
		check(t, serr)
		if st == StateEmpty {
			t.Errorf("State of a folder whose segment vanished says %s", st)
		}
	})
}

// TestVerifyOfASegmentThatIsAFIFOOrADirectory (T-gap): neither is a regular file; with an anchor the record is
// replaced, without one it cannot be read, and the open does not block on the FIFO.
func TestVerifyOfASegmentThatIsAFIFOOrADirectory(t *testing.T) {
	for name, mk := range map[string]func(string) error{
		"fifo":      func(p string) error { return unix.Mkfifo(p, 0o600) },
		"directory": func(p string) error { return os.Mkdir(p, 0o700) },
	} {
		t.Run(name, func(t *testing.T) {
			dir, _, anchor := splitRun(t, 4, func(cuts []int) []int { return []int{cuts[2]} })
			p := filepath.Join(dir, SegmentName(1))
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := mk(p); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				rep, err := VerifyRunDir(context.Background(), dir, anchor)
				if v, reason := chaincheck.Reason(rep, err, nil); v != "mismatch" || reason != "ledger-replaced" {
					t.Errorf("anchored: %s %s (%v), want mismatch ledger-replaced", v, reason, err)
				}
				rep, err = VerifyRunDir(context.Background(), dir, nil)
				if v, reason := chaincheck.Reason(rep, err, nil); v != "cannot-check" || reason != "unreadable" {
					t.Errorf("unanchored: %s %s (%v), want cannot-check unreadable", v, reason, err)
				}
			}()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("verify blocked on the segment")
			}
		})
	}
}

// TestReaderSizeSeesASegmentCreatedAfterOpen (M1): a Reader held across a split must not report the sealed end of
// the segment it opened on.
func TestReaderSizeSeesASegmentCreatedAfterOpen(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SegmentName(0)), []byte("aaa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if n, err := r.Size(); err != nil || n != 4 {
		t.Fatalf("Size = %d, %v", n, err)
	}
	if err := os.WriteFile(filepath.Join(dir, SegmentName(1)), []byte("bbbbb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := r.Size(); err != nil || n != 10 {
		t.Fatalf("Size after the next segment appeared = %d, %v; want 10", n, err)
	}
}

// TestFollowDoesNotApplyTheNamingRules (the Follower decision): `--follow` checks the chain of the lines it reads,
// the joined bytes of the segments it finds by probing the next name. It does not apply the rule about a segment's
// missing newline (when the next segment opens with the newline, the joined bytes are the writer's); `--verify` applies
// it. A hole in the listing the Follower opened on it does see, and ends at it with ErrCorruptLedger once the lines
// before it are delivered, as every reader does (a hole that appears after the open is invisible to a probe for the next
// name). CHAIN.md §1 says so, and this pins it.
func TestFollowDoesNotApplyTheNamingRules(t *testing.T) {
	follow := func(t *testing.T, dir string) followed {
		t.Helper()
		fl, err := Follow(dir, Cursor{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fl.Close() }()
		return followAll(t, fl, 20*time.Second)
	}
	t.Run("a segment without its newline, the next one opening with it", func(t *testing.T) {
		dir, data, anchor := closedRunDir(t, 4)
		cuts := lineCuts(data)
		writeSegmented(t, dir, data, []int{cuts[1] - 1}) // the first segment ends one byte short of its newline
		got := follow(t, dir)
		if got.err != nil || len(got.lines) != 6 {
			t.Fatalf("follow: %d lines, %v; want all 6 and a clean end", len(got.lines), got.err)
		}
		rep, err := VerifyRunDir(context.Background(), dir, anchor)
		if v, reason := chaincheck.Reason(rep, err, nil); v != "mismatch" || reason != "line-malformed" {
			t.Fatalf("verify: %s %s (%v), want mismatch line-malformed", v, reason, err)
		}
	})
	t.Run("a hole that only empty segments follow, which follow sees", func(t *testing.T) {
		dir, data, anchor := closedRunDir(t, 4)
		writeSegmented(t, dir, data, []int{len(data)}) // 000000 holds the record, 000001 is empty
		if err := os.Rename(filepath.Join(dir, SegmentName(1)), filepath.Join(dir, SegmentName(2))); err != nil {
			t.Fatal(err)
		}
		got := follow(t, dir)
		if !errors.Is(got.err, ErrCorruptLedger) || len(got.lines) != 6 {
			t.Fatalf("follow: %d lines, %v; want all 6 and ErrCorruptLedger at the hole", len(got.lines), got.err)
		}
		rep, err := VerifyRunDir(context.Background(), dir, anchor)
		if v, reason := chaincheck.Reason(rep, err, nil); v != "mismatch" || reason != "chain-broken" {
			t.Fatalf("verify: %s %s (%v), want mismatch chain-broken", v, reason, err)
		}
	})
}
