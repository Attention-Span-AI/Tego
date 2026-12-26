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
	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// lentDir opens dir as a run directory a caller could lend: an O_PATH descriptor, as scan pins one.
func lentDir(t *testing.T, dir string) *sys.FD {
	t.Helper()
	d, err := sys.Own(unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// checkedOf is the list a caller that trust-checked the segments of dir would hand over: each one's name and identity.
func checkedOf(t *testing.T, dir string) []CheckedFile {
	t.Helper()
	_, segs, err := RecordFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []CheckedFile
	for _, g := range segs {
		out = append(out, CheckedFile{Name: g.Name, Dev: g.Dev, Ino: g.Ino})
	}
	return out
}

// liveRunDir is a running run of n lines past run_start, its writer kept open for the test's life, and the open lock
// file a scan would hold.
func liveRunDir(t *testing.T, n int) (dir string, w *Writer, lock *os.File) {
	t.Helper()
	w, dir, _ = openTestWriter(t)
	startRun(t, w, n)
	t.Cleanup(func() { _ = w.Abandon() })
	lock, err := os.Open(filepath.Join(dir, LockFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close() })
	return dir, w, lock
}

func linesOf(t *testing.T, r *Reader) [][]byte {
	t.Helper()
	var out [][]byte
	for l, err := range r.Lines() {
		if err != nil {
			t.Fatalf("Lines: %v", err)
		}
		out = append(out, bytes.Clone(l))
	}
	return out
}

// TestOpenReaderDirFilesReadsEitherLayout: the Reader tego scan opens over a lent run directory and its lock reads the
// record as OpenReader does, for a record that is one file and for the same record split into segments: the same lines,
// the same size, the same state (running while the lock is held, lost when it is not).
func TestOpenReaderDirFilesReadsEitherLayout(t *testing.T) {
	for _, parts := range []int{1, 3} {
		t.Run(map[int]string{1: "one segment", 3: "three segments"}[parts], func(t *testing.T) {
			dir, w, lock := liveRunDir(t, 8)
			ref, err := OpenReader(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ref.Close() }()
			want := linesOf(t, ref)
			wantSize, err := ref.Size()
			if err != nil {
				t.Fatal(err)
			}
			// A split record's directory holds no events.jsonl: the held lock is the live writer's.
			splitInPlace(t, dir, parts)
			r, err := OpenReaderDirFiles(lentDir(t, dir), lock, dir, checkedOf(t, dir))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			if got := linesOf(t, r); !sameLines(got, want) {
				t.Fatalf("lines differ: %d against %d", len(got), len(want))
			}
			if size, err := r.Size(); err != nil || size != wantSize {
				t.Fatalf("Size = %d, %v; want %d", size, err, wantSize)
			}
			if state, err := r.State(); err != nil || state != StateRunning {
				t.Fatalf("State = %s, %v; want running", state, err)
			}
			if err := w.Abandon(); err != nil {
				t.Fatal(err)
			}
			if state, err := r.State(); err != nil || state != StateLost {
				t.Fatalf("the lock was not probed again: %s, %v", state, err)
			}
			if r.Dir() != dir {
				t.Fatalf("Dir = %s", r.Dir())
			}
		})
	}
}

// splitInPlace is writeSegmented over what the directory's events.jsonl holds now, cut at the line starts.
func splitInPlace(t *testing.T, dir string, parts int) {
	t.Helper()
	b := recordOf(t, dir)
	cuts := lineCuts(b)
	var at []int
	for i := 1; i < parts; i++ {
		at = append(at, cuts[i*len(cuts)/parts-1])
	}
	writeSegmented(t, dir, b, at)
}

func sameLines(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// TestOpenReaderDirFilesRefusals: no directory, no lock, no list, a closed lent directory, a list that names no segment, a
// lock that is no regular file and a list of a file that is gone are refused.
func TestOpenReaderDirFilesRefusals(t *testing.T) {
	dir, _, lock := liveRunDir(t, 4)
	splitInPlace(t, dir, 3)
	list := checkedOf(t, dir)
	if _, err := OpenReaderDirFiles(nil, lock, dir, list); !errors.Is(err, sys.ErrClosed) {
		t.Errorf("no directory: %v", err)
	}
	if _, err := OpenReaderDirFiles(lentDir(t, dir), nil, dir, list); !errors.Is(err, sys.ErrClosed) {
		t.Errorf("no lock: %v", err)
	}
	if _, err := OpenReaderDirFiles(lentDir(t, dir), lock, dir, nil); !errors.Is(err, sys.ErrClosed) {
		t.Errorf("no list: %v", err)
	}
	d := lentDir(t, dir)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReaderDirFiles(d, lock, dir, list); err == nil {
		t.Error("a closed directory was opened")
	}
	for name, bad := range map[string][]CheckedFile{
		"events.jsonl is no segment": {{Name: EventsFile}},
		"out of order":               {list[1], list[0]},
		"a segment that is gone":     {list[0], {Name: SegmentName(7), Dev: list[0].Dev, Ino: 1}},
	} {
		if _, err := OpenReaderDirFiles(lentDir(t, dir), lock, dir, bad); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dirFile.Close() }()
	if _, err := OpenReaderDirFiles(lentDir(t, dir), dirFile, dir, list); err == nil {
		t.Error("a directory was taken for the lock")
	}
}

// TestOpenReaderDirFilesReadsTheCheckedFilesOnly: the Reader reads the files whose device and inode were checked, whatever
// the names hold by the time it opens them: a segment swapped for another file (a copy of the same bytes, made before) is
// refused before a byte is read, as ErrLedgerReplaced; a segment made after the list was taken is not discovered, so the
// record is read as it was checked.
func TestOpenReaderDirFilesReadsTheCheckedFilesOnly(t *testing.T) {
	for _, victim := range []int{0, 1, 2} {
		dir, _, lock := liveRunDir(t, 6)
		splitInPlace(t, dir, 3)
		list := checkedOf(t, dir)
		seg := filepath.Join(dir, SegmentName(victim))
		b, err := os.ReadFile(seg)
		if err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(dir, "other")
		if err := os.WriteFile(other, b, 0o600); err != nil {
			t.Fatal(err)
		}
		// The owner moves the checked file aside and puts a hard link of another file under its name.
		if err := os.Rename(seg, seg+".held"); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(other, seg); err != nil {
			t.Fatal(err)
		}
		_, err = OpenReaderDirFiles(lentDir(t, dir), lock, dir, list)
		if !errors.Is(err, chaincheck.ErrLedgerReplaced) {
			t.Fatalf("segment %d swapped: %v, want ErrLedgerReplaced before any read", victim, err)
		}
		// Put the checked file back: it opens, reads, and the swap is not what it read.
		if err := os.Remove(seg); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(seg+".held", seg); err != nil {
			t.Fatal(err)
		}
		r, err := OpenReaderDirFiles(lentDir(t, dir), lock, dir, list)
		if err != nil {
			t.Fatalf("segment %d put back: %v", victim, err)
		}
		before := len(linesOf(t, r))
		if err := os.WriteFile(filepath.Join(dir, SegmentName(3)), []byte("not a record\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if after := len(linesOf(t, r)); after != before {
			t.Errorf("segment %d: a segment made after the list was read: %d lines, then %d", victim, before, after)
		}
		_ = r.Close()
	}
}

// TestOpenReaderDirFilesNeedsNoReadRightOnTheDirectory: a run directory the caller may search and not list is read as the
// one file by name, as OpenReader reads it, and through a lent descriptor of the directory (an O_PATH one asks for
// nothing the by-name open did not). As root the directory reads anyway, and the answer is the same.
func TestOpenReaderDirFilesNeedsNoReadRightOnTheDirectory(t *testing.T) {
	dir, _, lock := liveRunDir(t, 3)
	splitInPlace(t, dir, 2)
	list := checkedOf(t, dir)
	d := lentDir(t, dir)
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	r, err := OpenReaderDirFiles(d, lock, dir, list)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if state, err := r.State(); err != nil || state != StateRunning {
		t.Fatalf("State = %s, %v", state, err)
	}
	if n := len(linesOf(t, r)); n != 4 {
		t.Fatalf("%d lines, want 4", n)
	}
}

// TestRecordFilesAndPath: the listing the callers take names both layouts in index order, falls back to events.jsonl for a
// directory that cannot be listed, and RecordDescription names events.jsonl for a record that is one file (every message that
// ever named it) and events.*.jsonl for a split one.
func TestRecordFilesAndPath(t *testing.T) {
	dir, _, _ := liveRunDir(t, 5)
	layout, segs, err := RecordFiles(dir)
	if err != nil || layout != LayoutOneFile || len(segs) != 1 || segs[0].Name != EventsFile {
		t.Fatalf("one file: %v %+v %v", layout, segs, err)
	}
	if got := RecordDescription(dir); got != filepath.Join(dir, EventsFile) {
		t.Errorf("RecordDescription = %s", got)
	}
	splitInPlace(t, dir, 3)
	layout, segs, err = RecordFiles(dir)
	if err != nil || layout != LayoutSegmented || len(segs) != 3 || segs[2].Name != SegmentName(2) {
		t.Fatalf("segments: %v %+v %v", layout, segs, err)
	}
	if got := RecordDescription(dir); got != filepath.Join(dir, "events.*.jsonl") {
		t.Errorf("RecordDescription = %s", got)
	}
	if layout, segs, err := RecordFilesAt(lentDir(t, dir), dir); err != nil || layout != LayoutSegmented || len(segs) != 3 {
		t.Errorf("RecordFilesAt: %v %+v %v", layout, segs, err)
	}
	empty := t.TempDir()
	if layout, segs, err := RecordFiles(empty); err != nil || layout != LayoutNone || len(segs) != 0 {
		t.Errorf("empty directory: %v %+v %v", layout, segs, err)
	}
	if got := RecordDescription(empty); got != filepath.Join(empty, EventsFile) {
		t.Errorf("RecordDescription of a directory with no record = %s", got)
	}
	if _, _, err := RecordFiles(filepath.Join(empty, "nothing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a directory that is not there: %v", err)
	}
}

// TestStreamHelpersOfAnOpenRecord: OpenStream and OpenStreamAt read the joined record; Stat is the newest file's; NameFacts
// is the naming rules' input for a split record and nil for one file.
func TestStreamHelpersOfAnOpenRecord(t *testing.T) {
	dir, _, _ := liveRunDir(t, 6)
	whole := recordOf(t, dir)
	one, err := OpenStream(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = one.Close() }()
	if facts, err := one.NameFacts(); facts != nil || err != nil {
		t.Errorf("one file's NameFacts = %v, %v", facts, err)
	}
	if fi, err := one.Stat(); err != nil || fi.Size() != int64(len(whole)) {
		t.Errorf("one file's Stat = %v, %v", fi, err)
	}
	splitInPlace(t, dir, 3)
	for name, open := range map[string]func() (*Stream, error){
		"OpenStream":   func() (*Stream, error) { return OpenStream(dir) },
		"OpenStreamAt": func() (*Stream, error) { return OpenStreamAt(lentDir(t, dir), dir) },
	} {
		s, err := open()
		if err != nil {
			t.Fatal(name, err)
		}
		size, err := s.Size()
		if err != nil || size != int64(len(whole)) {
			t.Fatalf("%s: Size = %d, %v; want %d", name, size, err, len(whole))
		}
		got := make([]byte, size)
		if n, err := s.ReadAt(got, 0); n != len(got) || (err != nil && !errors.Is(err, os.ErrClosed) && n != len(got)) || !bytes.Equal(got, whole) {
			t.Fatalf("%s: read %d bytes, %v; not the record", name, n, err)
		}
		facts, err := s.NameFacts()
		if err != nil || len(facts) != 3 || facts[0].Name != SegmentName(0) || !facts[0].EndsInNewline {
			t.Fatalf("%s: NameFacts = %+v, %v", name, facts, err)
		}
		fi, err := s.Stat()
		if err != nil || fi.Name() != SegmentName(2) {
			t.Fatalf("%s: Stat = %v, %v; want the newest segment", name, fi, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("%s: Stat after Close: %v", name, err)
		}
	}
	if _, err := OpenStreamAt(nil, dir); !errors.Is(err, sys.ErrClosed) {
		t.Errorf("OpenStreamAt(nil): %v", err)
	}
}
