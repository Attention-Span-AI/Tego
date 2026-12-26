// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// segmentFiles lists the segment files of dir, in order, and fails the test when a name is out of order.
func segmentFiles(t testing.TB, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if i, ok := ParseSegmentName(e.Name()); ok {
			if i != len(out) {
				t.Fatalf("segment %s is out of order: %v", e.Name(), out)
			}
			out = append(out, e.Name())
		}
	}
	return out
}

// joined is the bytes of dir's segments, in order.
func joined(t testing.TB, dir string) []byte {
	t.Helper()
	var all []byte
	for _, name := range segmentFiles(t, dir) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	return all
}

// logged is the text a Writer's logger got.
type logged struct{ bytes.Buffer }

func capturedLog() (*slog.Logger, *logged) {
	b := &logged{}
	return slog.New(slog.NewTextHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})), b
}

// bodyOfLength is a gap line whose why is n bytes long.
func bodyOfLength(n int) *record.Event { return gapEvent(strings.Repeat("w", n)) }

// writeLengths writes run_start, one body line for each length and run_end.
func writeLengths(t *testing.T, w *Writer, lens []int) {
	t.Helper()
	if err := w.WriteRunStart(startPayload()); err != nil {
		t.Fatalf("WriteRunStart: %v", err)
	}
	for i, n := range lens {
		if err := w.Append(bodyOfLength(n)); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// sameRunTwice writes the same lines once with rotation at rotate and once without, on the same clock, and says what
// each wrote. It is the equivalence of ADR 0170 decision 1: the segments joined are the file a never-rotating Writer
// writes.
func sameRunTwice(t *testing.T, rotate int64, lens []int) {
	t.Helper()
	// The supervisor lines carry the thread id the Writer was made on, which differs between two Writers.
	wOne, oneDir, oneAnchor := openTestWriter(t)
	wOne.tid = 4242
	writeLengths(t, wOne, lens)
	wSplit, splitDir, splitAnchor := openTestWriter(t, WithSegmentBytes(rotate))
	wSplit.tid = 4242
	writeLengths(t, wSplit, lens)

	one := recordOf(t, oneDir)
	segs := segmentFiles(t, splitDir)
	if len(segs) == 0 {
		t.Fatal("the rotating Writer wrote no segment")
	}
	if _, err := os.Stat(filepath.Join(splitDir, EventsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a split run has events.jsonl: %v", err)
	}
	if got := joined(t, splitDir); !bytes.Equal(got, one) {
		t.Fatalf("rotate %d, %d lines: the segments joined (%d bytes) are not the one-file record (%d bytes)", rotate, len(lens),
			len(got), len(one))
	}
	// A segment is closed by the first line that takes it to the rotate size, never before and never later.
	for i, name := range segs[:len(segs)-1] {
		b, err := os.ReadFile(filepath.Join(splitDir, name))
		if err != nil {
			t.Fatal(err)
		}
		lastLine := len(b) - 1 - bytes.LastIndexByte(b[:len(b)-1], '\n')
		if int64(len(b)) < rotate || int64(len(b)-lastLine) >= rotate {
			t.Fatalf("segment %d is %d bytes with a last line of %d: rotate %d", i, len(b), lastLine, rotate)
		}
	}
	if size, err := RecordSize(splitDir); err != nil || size != int64(len(one)) {
		t.Fatalf("RecordSize = %d, %v, want %d", size, err, len(one))
	}
	oneHead, _, _ := oneAnchor.Head(testRef.ID)
	splitHead, _, _ := splitAnchor.Head(testRef.ID)
	if oneHead == "" || oneHead != splitHead {
		t.Fatalf("anchored heads differ: one file %q, split %q", oneHead, splitHead)
	}
	for name, c := range map[string]struct {
		dir    string
		anchor ChainAnchor
	}{"one file": {oneDir, oneAnchor}, "split": {splitDir, splitAnchor}} {
		rep, err := verifyErr(t, c.dir, c.anchor)
		if err != nil {
			t.Fatalf("%s: Verify: %v", name, err)
		}
		if rep.Lines != uint64(len(lens)+2) {
			t.Fatalf("%s: Verify counted %d lines, want %d", name, rep.Lines, len(lens)+2)
		}
	}
}

// TestSplitRunIsTheOneFileRecordCutAtLineBoundaries: the same lines written with rotation on and off give a record
// that is the same bytes, anchored at the same head, and verifies the same.
func TestSplitRunIsTheOneFileRecordCutAtLineBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rotate int64
		lens   []int
	}{
		{"every line its own segment", 1, []int{5, 5, 5, 5}},
		{"a few segments", 1500, slices.Repeat([]int{40}, 30)},
		{"a line longer than the size", 300, []int{4000, 10, 5000, 10}},
		{"never reached", 1 << 20, []int{10, 20, 30}},
		{"no body lines", 100, nil},
	} {
		t.Run(tc.name, func(t *testing.T) { sameRunTwice(t, tc.rotate, tc.lens) })
	}
}

// lengthsFrom is count line lengths from a seed.
func lengthsFrom(seed uint64, count int, longest int) []int {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	lens := make([]int, count)
	for i := range lens {
		lens[i] = r.IntN(longest + 1)
	}
	return lens
}

// TestSplitRunEquivalenceOverRandomSizes: the equivalence over random rotate sizes and line lengths.
func TestSplitRunEquivalenceOverRandomSizes(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 11))
	for i := range 40 {
		rotate := int64(1 + r.IntN(4000))
		lens := lengthsFrom(uint64(i), r.IntN(60), 1+r.IntN(1500))
		t.Run(fmt.Sprintf("case%d", i), func(t *testing.T) { sameRunTwice(t, rotate, lens) })
	}
}

// FuzzSplitRunEquivalence is the same property over inputs the fuzzer picks; the seeds run in the unit set.
func FuzzSplitRunEquivalence(f *testing.F) {
	f.Add(uint64(1), uint16(1), uint8(5), uint16(10))
	f.Add(uint64(2), uint16(700), uint8(40), uint16(300))
	f.Add(uint64(3), uint16(65535), uint8(10), uint16(9000))
	f.Fuzz(func(t *testing.T, seed uint64, rotate uint16, count uint8, longest uint16) {
		if rotate == 0 || longest > 9000 {
			t.Skip()
		}
		sameRunTwice(t, int64(rotate), lengthsFrom(seed, int(count%64), int(longest)))
	})
}

// TestTheLayoutIsDecidedWhenTheWriterOpens: a new run is split when asked and one file otherwise; an existing record
// keeps its layout whatever the Writer is asked, and a split run is resumed as split.
func TestTheLayoutIsDecidedWhenTheWriterOpens(t *testing.T) {
	names := func(dir string) []string {
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range ents {
			if e.Name() == EventsFile || strings.HasPrefix(e.Name(), "events.") {
				out = append(out, e.Name())
			}
		}
		return out
	}
	t.Run("new, asked", func(t *testing.T) {
		w, dir, _ := openTestWriter(t, WithSegmentBytes(100))
		if got := names(dir); !slices.Equal(got, []string{SegmentName(0)}) {
			t.Fatalf("a new split run holds %v", got)
		}
		_ = w.Abandon()
	})
	t.Run("new, not asked", func(t *testing.T) {
		for _, n := range []int64{0, -5} {
			w, dir, _ := openTestWriter(t, WithSegmentBytes(n))
			if got := names(dir); !slices.Equal(got, []string{EventsFile}) {
				t.Fatalf("WithSegmentBytes(%d) made %v", n, got)
			}
			_ = w.Abandon()
		}
	})
	t.Run("a one-file run stays one file", func(t *testing.T) {
		w, dir, anchor := openTestWriter(t)
		startRun(t, w, 3)
		_ = w.Abandon()
		w, err := Open(dir, testRef, WithAnchor(anchor), WithExistingRunDir(), WithSegmentBytes(100))
		if err != nil {
			t.Fatal(err)
		}
		for range 20 {
			if err := w.Append(bodyOfLength(50)); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
			t.Fatal(err)
		}
		if got := names(dir); !slices.Equal(got, []string{EventsFile}) {
			t.Fatalf("a one-file run was split: %v", got)
		}
	})
	t.Run("a split run stays split without the size", func(t *testing.T) {
		w, dir, anchor := openTestWriter(t, WithSegmentBytes(300))
		if err := w.WriteRunStart(startPayload()); err != nil {
			t.Fatal(err)
		}
		for range 6 {
			if err := w.Append(bodyOfLength(100)); err != nil {
				t.Fatal(err)
			}
		}
		_ = w.Abandon()
		before := segmentFiles(t, dir)
		w, err := Open(dir, testRef, WithAnchor(anchor), WithExistingRunDir())
		if err != nil {
			t.Fatal(err)
		}
		if w.rotateBytes != 0 || w.segment != len(before)-1 {
			t.Fatalf("a resumed split run: rotate %d, segment %d of %d", w.rotateBytes, w.segment, len(before))
		}
		for range 10 {
			if err := w.Append(bodyOfLength(100)); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
			t.Fatal(err)
		}
		if after := segmentFiles(t, dir); !slices.Equal(after, before) {
			t.Fatalf("a Writer with no size made segments: before %v, after %v", before, after)
		}
		if _, err := verifyErr(t, dir, anchor); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
}

// abandonedSplit is a split run whose Writer died at a line boundary (Abandon writes nothing): lines are written until
// the last segment holds at least rotate bytes and there are at least segments of them.
func abandonedSplit(t *testing.T, rotate int64, segments int) (dir string, anchor *memAnchor) {
	t.Helper()
	w, dir, anchor := openTestWriter(t, WithSegmentBytes(rotate))
	if err := w.WriteRunStart(startPayload()); err != nil {
		t.Fatal(err)
	}
	// A line is more than 60 bytes, so this is several times the lines the segments need: a Writer that does not rotate
	// fails here in a moment and not at the package's timeout, with the disk filling.
	for lines := 0; w.segment+1 < segments || w.segSize < rotate; lines++ {
		if lines > 4*segments*int(rotate)/60+10 {
			t.Fatalf("segment %d of %d after %d lines of rotate size %d: the Writer does not rotate", w.segment, segments, lines, rotate)
		}
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Abandon(); err != nil {
		t.Fatal(err)
	}
	return dir, anchor
}

// endAndVerify resumes dir, writes more lines, closes it and verifies the whole record against the anchor.
func endAndVerify(t *testing.T, dir string, anchor *memAnchor, extra int, opts ...Option) (segments int, lines uint64) {
	t.Helper()
	w, err := Open(dir, testRef, append([]Option{WithAnchor(anchor), WithExistingRunDir()}, opts...)...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for range extra {
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rep, err := verifyErr(t, dir, anchor)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return len(segmentFiles(t, dir)), rep.Lines
}

// crashed is the panic value of a test that stops the Writer inside a rotation.
type crashed struct{ at string }

// crashIn runs f, which must stop in a crash (panic crashed), and gives back the step it stopped at.
func crashIn(t *testing.T, f func()) (at string) {
	t.Helper()
	defer func() {
		switch r := recover().(type) {
		case crashed:
			at = r.at
		case nil:
			t.Fatal("the Writer did not stop where the test made it stop")
		default:
			panic(r)
		}
	}()
	f()
	return ""
}

// untilDue writes lines until the next line starts a rotation.
func untilDue(t *testing.T, w *Writer) {
	t.Helper()
	if w.segSize == 0 {
		if err := w.WriteRunStart(startPayload()); err != nil {
			t.Fatal(err)
		}
	}
	for w.segSize < w.rotateBytes {
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestACrashInsideARotationLeavesARecordTheWriterResumes plants each crash window of a rotation on disk by stopping
// the Writer in it (the process is gone: Abandon writes nothing), then resumes with and without the size: no line is
// lost or doubled, and the record verifies against the anchor the resumed Writer wrote.
func TestACrashInsideARotationLeavesARecordTheWriterResumes(t *testing.T) {
	const rotate = 400
	steps := []struct {
		name string
		stop func(w *Writer)
		// segments and torn are what the disk holds when the Writer stopped.
		segments int
		check    func(t *testing.T, dir string)
	}{
		{"after the old segment's fsync, before the new one exists", func(w *Writer) {
			w.ops.create = func(*sys.FD, string, string) (*os.File, error) { panic(crashed{"create"}) }
		}, 1, func(t *testing.T, dir string) {
			if got := segmentFiles(t, dir); len(got) != 1 {
				t.Fatalf("segments %v", got)
			}
		}},
		{"after the new segment exists, before its first line", func(w *Writer) {
			w.ops.syncDir = func(*sys.FD) error { panic(crashed{"syncdir"}) }
		}, 2, func(t *testing.T, dir string) {
			if fi, err := os.Stat(filepath.Join(dir, SegmentName(1))); err != nil || fi.Size() != 0 {
				t.Fatalf("the new segment is %v, %v: want an empty file", fi, err)
			}
		}},
		{"a first line that did not finish", func(w *Writer) {
			w.ops.syncDir = func(*sys.FD) error { return nil }
			w.ops.create = func(at *sys.FD, dir, name string) (*os.File, error) {
				f, err := createSegmentAt(at, dir, name)
				w.out = &halfThenCrash{f: f}
				return f, err
			}
		}, 2, func(t *testing.T, dir string) {
			b, err := os.ReadFile(filepath.Join(dir, SegmentName(1)))
			if err != nil || len(b) == 0 || b[len(b)-1] == '\n' {
				t.Fatalf("the new segment holds %q, %v: want half a line", b, err)
			}
		}},
	}
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			w, dir, _ := openTestWriter(t, WithSegmentBytes(rotate))
			untilDue(t, w)
			st.stop(w)
			crashIn(t, func() { _ = w.Append(bodyOfLength(60)) })
			if err := w.Abandon(); err != nil {
				t.Fatal(err)
			}
			st.check(t, dir)
			if got := len(segmentFiles(t, dir)); got != st.segments {
				t.Fatalf("the crash left %d segments, want %d", got, st.segments)
			}
			lostLines := recordLines(t, dir)
			for _, opts := range [][]Option{nil, {WithSegmentBytes(rotate)}} {
				t.Run(fmt.Sprintf("resumed with %d options", len(opts)), func(t *testing.T) {
					copyDir := copyRunDir(t, dir)
					segs, lines := endAndVerify(t, copyDir, &memAnchor{}, 8, opts...)
					if len(opts) > 0 && segs < st.segments {
						t.Errorf("%d segments after a resume that rotates", segs)
					}
					torn := uint64(0)
					if strings.Contains(st.name, "did not finish") {
						torn = 1 // resume cut the half line and wrote a gap in its place
					}
					if want := uint64(lostLines) + 8 + 1 + torn; lines != want {
						t.Errorf("%d lines after the resume, want the %d that were whole, 8 more, run_end and %d gap", lines,
							lostLines, torn)
					}
				})
			}
		})
	}
}

// halfThenCrash writes half of a line and stops: a process killed inside write(2).
type halfThenCrash struct{ f *os.File }

func (h *halfThenCrash) Write(b []byte) (int, error) {
	_, _ = h.f.Write(b[:len(b)/2])
	panic(crashed{"write"})
}

// recordLines counts the whole lines of the record in dir.
func recordLines(t *testing.T, dir string) int {
	t.Helper()
	return bytes.Count(joined(t, dir), []byte("\n"))
}

// copyRunDir makes a copy of a run directory (the segments and the lock) so one planted state is resumed twice.
func copyRunDir(t *testing.T, dir string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), filepath.Base(dir))
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.IsDir() {
			if err := os.Mkdir(filepath.Join(dst, e.Name()), 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// TestAResumedSplitRunCutsATornTailOnlyInTheLastSegment: the last segment's torn tail is cut and recorded as a gap, as in
// a one-file run; the same bytes at the end of a segment that another follows are refused, with the directory left as
// it was and the lock free.
func TestAResumedSplitRunCutsATornTailOnlyInTheLastSegment(t *testing.T) {
	t.Run("last segment", func(t *testing.T) {
		dir, anchor := abandonedSplit(t, 400, 3)
		last := filepath.Join(dir, segmentFiles(t, dir)[2])
		appendBytes(t, last, []byte(`{"v":1,"seq":`))
		before := recordLines(t, dir)
		segs, lines := endAndVerify(t, dir, anchor, 2)
		if want := uint64(before) + 1 + 2 + 1; lines != want || segs < 3 {
			t.Fatalf("%d lines in %d segments, want %d (whole lines, the gap, 2 more, run_end)", lines, segs, want)
		}
		if b := joined(t, dir); bytes.Contains(b, []byte(`{"v":1,"seq":{`)) || !bytes.Contains(b, []byte("torn-tail")) {
			t.Fatal("the torn bytes were not cut, or the loss was not recorded")
		}
	})
	t.Run("a segment that another follows", func(t *testing.T) {
		for name, tear := range map[string]func(t *testing.T, path string){
			"half a line": func(t *testing.T, path string) { appendBytes(t, path, []byte(`{"v":1,"seq":`)) },
			"a whole line without its newline": func(t *testing.T, path string) {
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, b[:len(b)-1], 0o600); err != nil {
					t.Fatal(err)
				}
			},
		} {
			t.Run(name, func(t *testing.T) {
				dir, anchor := abandonedSplit(t, 400, 3)
				tear(t, filepath.Join(dir, SegmentName(0)))
				before := dirListing(t, dir)
				for _, opts := range [][]Option{{WithExistingRunDir()}, {WithExistingRunDir(), WithSegmentBytes(400)}} {
					w, err := Open(dir, testRef, append([]Option{WithAnchor(anchor)}, opts...)...)
					if err == nil {
						_ = w.Abandon()
						t.Fatal("a Writer resumed a run with a torn tail in a middle segment")
					}
					if !errors.Is(err, ErrUnverified) || !strings.Contains(err.Error(), SegmentName(0)) ||
						!strings.Contains(err.Error(), SegmentName(1)) || !strings.Contains(err.Error(), "newline") {
						t.Fatalf("Open = %v, want ErrUnverified naming %s, %s and the newline", err, SegmentName(0), SegmentName(1))
					}
				}
				if after := dirListing(t, dir); !slices.Equal(after, before) {
					t.Fatalf("the refused Open changed the directory:\n before %v\n after  %v", before, after)
				}
				lock, err := os.OpenFile(filepath.Join(dir, LockFile), os.O_RDONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = lock.Close() }()
				if err := sys.Flock(lock, unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatalf("the refused Open left the lock held: %v", err)
				}
			})
		}
	})
}

// TestAResumedSplitRunWithATornFirstLineOfTheOnlySegmentIsAFreshRun: run_start itself torn in segment 0.
func TestAResumedSplitRunWithATornFirstLineOfTheOnlySegmentIsAFreshRun(t *testing.T) {
	w, dir, anchor := openTestWriter(t, WithSegmentBytes(400))
	_ = w.Abandon()
	appendBytes(t, filepath.Join(dir, SegmentName(0)), []byte(`{"v":1,"seq":0,`))
	w, err := Open(dir, testRef, WithAnchor(anchor), WithExistingRunDir(), WithSegmentBytes(400))
	if err != nil {
		t.Fatal(err)
	}
	if w.started || w.Size() != 0 {
		t.Fatalf("started %v, size %d: want a fresh run", w.started, w.Size())
	}
	_ = w.Abandon()
}

func appendBytes(t *testing.T, path string, b []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestAFailedRotationIsSoft: a rotation that cannot be made loses no line and fails no Append; the run goes on in the
// segment it has, the cause is in the Writer's log, and the next attempt waits until the segment has grown, so a
// full disk is not an fsync per line. When the cause goes, the run rotates again and the record is still the one-file
// bytes.
func TestAFailedRotationIsSoft(t *testing.T) {
	const rotate = 8000
	faults := []struct {
		name   string
		break_ func(w *Writer, dir string) (repair func())
		want   string
		// closeErr is what Close reports once the cause is gone: a failed fsync is reported (rotate_sync_test.go), a
		// segment that could not be created is not a durability failure.
		closeErr error
	}{
		{"fsync of the old segment fails (EIO)", func(w *Writer, _ string) func() {
			w.ops.syncFile = func(*os.File) error { return unix.EIO }
			return func() { w.ops.syncFile = defaultSegmentOps().syncFile }
		}, "fsync " + SegmentName(0), unix.EIO},
		{"the new segment cannot be created (ENOSPC)", func(w *Writer, _ string) func() {
			w.ops.create = func(*sys.FD, string, string) (*os.File, error) { return nil, unix.ENOSPC }
			return func() { w.ops.create = createSegmentAt }
		}, "no space left", nil},
		{"the new name is taken (EEXIST)", func(w *Writer, dir string) func() {
			path := filepath.Join(dir, SegmentName(1))
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return func() {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
		}, "file exists", nil},
	}
	for _, f := range faults {
		t.Run(f.name, func(t *testing.T) {
			log, text := capturedLog()
			w, dir, anchor := openTestWriter(t, WithSegmentBytes(rotate), WithLogger(log))
			untilDue(t, w)
			repair := f.break_(w, dir)
			// Every attempt starts with the old segment's fsync, so the calls are the attempts.
			startSize := w.segSize
			syncs, inner := 0, w.ops.syncFile
			w.ops.syncFile = func(f *os.File) error { syncs++; return inner(f) }
			for range 30 {
				if err := w.Append(bodyOfLength(60)); err != nil {
					t.Fatalf("a failed rotation failed an Append: %v", err)
				}
			}
			if got := segmentFiles(t, dir); len(got) != 1 && !strings.Contains(f.name, "taken") {
				t.Fatalf("segments %v after a failed rotation", got)
			}
			if !strings.Contains(text.String(), "the next segment was not started") || !strings.Contains(text.String(), f.want) {
				t.Fatalf("the log does not say the rotation failed (%q):\n%s", f.want, text.String())
			}
			// The first attempt, then one each time the segment has grown by an eighth of the size.
			if limit := 2 + int((w.segSize-startSize)/(rotate/8)); syncs > limit {
				t.Fatalf("%d attempts while the segment grew %d bytes: a failed rotation is retried more often than every %d",
					syncs, w.segSize-startSize, rotate/8)
			}
			if size, err := RecordSize(dir); err != nil || size != w.Size() {
				t.Fatalf("RecordSize %d, %v; the Writer says %d", size, err, w.Size())
			}
			repair()
			for range 30 {
				if err := w.Append(bodyOfLength(60)); err != nil {
					t.Fatal(err)
				}
			}
			cerr := w.Close(record.RunEndPayload{Reason: record.RunEndExit})
			if (f.closeErr == nil && cerr != nil) || (f.closeErr != nil && !errors.Is(cerr, f.closeErr)) {
				t.Fatalf("Close = %v, want %v", cerr, f.closeErr)
			}
			if got := segmentFiles(t, dir); len(got) < 2 {
				t.Fatalf("the run never rotated after the cause was gone: %v", got)
			}
			rep, err := verifyErr(t, dir, anchor)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if lines := recordLines(t, dir); rep.Lines != uint64(lines) || lines < 1+30+30+1 {
				t.Fatalf("%d lines verified, %d on disk, want every one of the 62 written", rep.Lines, lines)
			}
		})
	}
}

// TestADirectoryFsyncThatFailsAfterTheSegmentExists: the new segment is used (a retry would find its name taken), the
// failure is logged and the line is written.
func TestADirectoryFsyncThatFailsAfterTheSegmentExists(t *testing.T) {
	log, text := capturedLog()
	w, dir, anchor := openTestWriter(t, WithSegmentBytes(400), WithLogger(log))
	untilDue(t, w)
	w.ops.syncDir = func(*sys.FD) error { return unix.EIO }
	if err := w.Append(bodyOfLength(60)); err != nil {
		t.Fatal(err)
	}
	if w.segment != 1 || w.segSize == 0 {
		t.Fatalf("segment %d of %d bytes: the new segment was not used", w.segment, w.segSize)
	}
	if !strings.Contains(text.String(), "fsync run directory after starting a segment") {
		t.Fatalf("the failure is not logged:\n%s", text.String())
	}
	w.ops.syncDir = defaultSegmentOps().syncDir
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyErr(t, dir, anchor); err != nil {
		t.Fatal(err)
	}
}

// TestAWriteThatFailsInTheNewSegmentCutsItThere: the line that opens a segment is cut back inside that segment, the
// error is returned for that line, and the next line starts the segment.
func TestAWriteThatFailsInTheNewSegmentCutsItThere(t *testing.T) {
	w, dir, anchor := openTestWriter(t, WithSegmentBytes(400))
	untilDue(t, w)
	realCreate := w.ops.create
	w.ops.create = func(at *sys.FD, dir, name string) (*os.File, error) {
		f, err := realCreate(at, dir, name)
		w.out = partialWriter{f, 10, unix.ENOSPC}
		w.ops.create = realCreate
		return f, err
	}
	if err := w.Append(bodyOfLength(60)); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("Append = %v, want the write's ENOSPC", err)
	}
	if w.segment != 1 || w.segSize != 0 {
		t.Fatalf("segment %d holds %d bytes: want the new segment, cut back to empty", w.segment, w.segSize)
	}
	if b, err := os.ReadFile(filepath.Join(dir, SegmentName(1))); err != nil || len(b) != 0 {
		t.Fatalf("the new segment holds %q, %v", b, err)
	}
	w.out = w.events
	if err := w.Append(bodyOfLength(60)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyErr(t, dir, anchor); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestASegmentThatHoldsExactlyTheSizeIsFull: the line after the one that brings a segment to the rotate size goes into the
// next segment, not into the same one (a segment is closed at the size, not past it).
func TestASegmentThatHoldsExactlyTheSizeIsFull(t *testing.T) {
	probe, _, _ := openTestWriter(t)
	probe.tid = 4242
	if err := probe.WriteRunStart(startPayload()); err != nil {
		t.Fatal(err)
	}
	first := probe.Size()
	_ = probe.Abandon()

	w, dir, _ := openTestWriter(t, WithSegmentBytes(first))
	w.tid = 4242
	if err := w.WriteRunStart(startPayload()); err != nil {
		t.Fatal(err)
	}
	if w.Size() != first {
		t.Fatalf("run_start is %d bytes here and %d in the probe", w.Size(), first)
	}
	if got := segmentFiles(t, dir); len(got) != 1 {
		t.Fatalf("segments %v before the second line: a segment is rotated before a line, never after one", got)
	}
	if err := w.Append(bodyOfLength(5)); err != nil {
		t.Fatal(err)
	}
	if got := segmentFiles(t, dir); len(got) != 2 || fileSize(t, filepath.Join(dir, got[0])) != first {
		t.Fatalf("segments %v: a segment of exactly %d bytes was not closed", got, first)
	}
	_ = w.Abandon()
}

// TestSizeCountsTheWholeRun: Size, LedgerBytes and a resumed Writer's counters are the run's record, not the segment,
// so record.max_run_bytes counts what the run wrote.
func TestSizeCountsTheWholeRun(t *testing.T) {
	w, dir, anchor := openTestWriter(t, WithSegmentBytes(400))
	untilDue(t, w)
	for range 15 {
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
	size, err := RecordSize(dir)
	if err != nil || len(segmentFiles(t, dir)) < 3 {
		t.Fatalf("RecordSize %d, %v; segments %v", size, err, segmentFiles(t, dir))
	}
	if w.Size() != size || w.LedgerBytes() != size {
		t.Fatalf("Size %d, LedgerBytes %d, record %d", w.Size(), w.LedgerBytes(), size)
	}
	if w.segSize >= size {
		t.Fatalf("the segment's size %d is the run's %d", w.segSize, size)
	}
	_ = w.Abandon()
	w, err = Open(dir, testRef, WithAnchor(anchor), WithExistingRunDir())
	if err != nil {
		t.Fatal(err)
	}
	if w.Size() != size || w.Seq() != uint64(recordLines(t, dir)) {
		t.Fatalf("a resumed Writer: size %d (want %d), seq %d (want %d)", w.Size(), size, w.Seq(), recordLines(t, dir))
	}
	_ = w.Abandon()
}

// TestTheLastSegmentNumberIsNotPassed: a run that has reached events.999999.jsonl goes on in it, once logged.
func TestTheLastSegmentNumberIsNotPassed(t *testing.T) {
	log, text := capturedLog()
	w, dir, _ := openTestWriter(t, WithSegmentBytes(100), WithLogger(log))
	untilDue(t, w)
	w.segment = MaxSegments - 1
	for range 5 {
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
	if got := segmentFiles(t, dir); len(got) != 1 {
		t.Fatalf("segments %v", got)
	}
	if n := strings.Count(text.String(), "the last segment number"); n != 1 {
		t.Fatalf("the log says it %d times:\n%s", n, text.String())
	}
	_ = w.Abandon()
}

// TestASegmentIsCreatedExclusively: createSegmentAt never writes into a name that is already there.
func TestASegmentIsCreatedExclusively(t *testing.T) {
	dir := t.TempDir()
	d, err := openRunDirForRead(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err := os.WriteFile(filepath.Join(dir, SegmentName(1)), []byte("theirs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := createSegmentAt(d, dir, SegmentName(1)); !errors.Is(err, os.ErrExist) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("createSegmentAt over a name that exists = %v, want EEXIST", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, SegmentName(1))); string(b) != "theirs\n" {
		t.Fatalf("the existing file was changed: %q", b)
	}
	if err := os.Symlink("elsewhere", filepath.Join(dir, SegmentName(2))); err != nil {
		t.Fatal(err)
	}
	if f, err := createSegmentAt(d, dir, SegmentName(2)); err == nil {
		_ = f.Close()
		t.Fatal("createSegmentAt followed a link")
	}
}

// TestASweepEndsASplitRunInsideItsLastSegment: gc's Writer (no size, a reaper's) ends a run this Writer split, and the
// chain.log head is the one head of the run.
func TestASweepEndsASplitRunInsideItsLastSegment(t *testing.T) {
	root := t.TempDir()
	ref := record.RunRef{ID: runID(fixedStart, "d00001"), Agent: "retriever"}
	dir := filepath.Join(root, ref.ID)
	w, err := Open(dir, ref, WithAnchor(&memAnchor{}), WithSegmentBytes(400),
		WithClock(newStepClock(fixedStart, 1_000_000_000, 1_000_000)))
	if err != nil {
		t.Fatal(err)
	}
	untilDue(t, w)
	for range 12 {
		if err := w.Append(bodyOfLength(60)); err != nil {
			t.Fatal(err)
		}
	}
	segs := segmentFiles(t, dir)
	if err := w.Abandon(); err != nil {
		t.Fatal(err)
	}
	anchor := &memAnchor{}
	rep, err := GC(context.Background(), root, 1000*24*time.Hour, false, WithNow(func() time.Time { return fixedStart.Add(time.Hour) }),
		WithWriterOptions(WithAnchor(anchor)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rep.Swept, ref.ID) || rep.Errors[ref.ID] != nil {
		t.Fatalf("the sweep: %+v", rep)
	}
	if after := segmentFiles(t, dir); len(after) != len(segs) {
		t.Fatalf("segments before %v, after %v", segs, after)
	}
	if _, err := os.Stat(filepath.Join(dir, EventsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the sweep wrote events.jsonl: %v", err)
	}
	if _, err := verifyErr(t, dir, anchor); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestARotationDoesItsStepsInOrder: the blobs are made durable before the segment that names them, the segment before the
// next one exists, and the directory entry after it, all before the line that opens the segment is written (ADR 0170
// decision 3; R6).
func TestARotationDoesItsStepsInOrder(t *testing.T) {
	w, dir, _ := openTestWriter(t, WithSegmentBytes(400))
	if err := w.WriteRunStart(startPayload()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Blob(bytes.Repeat([]byte("b"), 8192)); err != nil {
		t.Fatal(err)
	}
	var steps []string
	syncFile, create, syncDir := w.ops.syncFile, w.ops.create, w.ops.syncDir
	w.ops.syncFile = func(f *os.File) error {
		steps = append(steps, fmt.Sprintf("fsync segment (blobs pending %d)", pendingBlobs(w)))
		return syncFile(f)
	}
	w.ops.create = func(at *sys.FD, dir, name string) (*os.File, error) {
		steps = append(steps, "create "+name)
		return create(at, dir, name)
	}
	w.ops.syncDir = func(d *sys.FD) error {
		steps = append(steps, fmt.Sprintf("fsync directory (segment 1 holds %d bytes)", fileSize(t, filepath.Join(dir, SegmentName(1)))))
		return syncDir(d)
	}
	if err := w.Append(bodyOfLength(60)); err != nil {
		t.Fatal(err)
	}
	want := []string{"fsync segment (blobs pending 0)", "create " + SegmentName(1), "fsync directory (segment 1 holds 0 bytes)"}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
	_ = w.Abandon()
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}
