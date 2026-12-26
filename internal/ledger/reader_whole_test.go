// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// endedRunDir is an ended run of n gap lines past run_start, as one file.
func endedRunDir(t *testing.T, n int) string {
	t.Helper()
	w, dir, _ := openTestWriter(t)
	startRun(t, w, n)
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// damaged are the records whose names show that lines are not there or that the layout cannot be trusted. Each makes dir,
// an ended run of eleven lines, into one; want is what the error names.
var damaged = []struct {
	name   string
	make   func(t *testing.T, dir string)
	want   string // in every reader's error
	atOpen bool   // refused when the record is opened, not when it is read
}{
	{"a missing middle segment", func(t *testing.T, dir string) {
		splitInPlace(t, dir, 3)
		mustRemove(t, filepath.Join(dir, SegmentName(1)))
	}, SegmentName(1) + " is missing", false},
	{"a missing first segment", func(t *testing.T, dir string) {
		splitInPlace(t, dir, 3)
		mustRemove(t, filepath.Join(dir, SegmentName(0)))
	}, "the first segment, " + SegmentName(0) + ", is missing", false},
	{"a missing segment after empty ones", func(t *testing.T, dir string) {
		b := recordOf(t, dir)
		writeSegmented(t, dir, b, []int{len(b), len(b)}) // 000000 holds all, 000001 and 000002 are empty
		mustRemove(t, filepath.Join(dir, SegmentName(1)))
	}, SegmentName(1) + " is missing", false},
	{"a segment without its final newline", func(t *testing.T, dir string) {
		b := recordOf(t, dir)
		cuts := lineCuts(b)
		writeSegmented(t, dir, b, []int{cuts[3] - 5, cuts[6]}) // the first segment ends inside line 3
	}, SegmentName(0) + " does not end in a newline", false},
	{"events.jsonl beside a segment", func(t *testing.T, dir string) {
		if err := os.WriteFile(filepath.Join(dir, SegmentName(0)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}, "holds events.jsonl and segment files", true},
	{"a segment that is a link", func(t *testing.T, dir string) {
		splitInPlace(t, dir, 3)
		seg := filepath.Join(dir, SegmentName(1))
		mustRename(t, seg, seg+"-target")
		if err := os.Symlink(seg+"-target", seg); err != nil {
			t.Fatal(err)
		}
	}, SegmentName(1), true},
	{"a segment that is a FIFO", func(t *testing.T, dir string) {
		splitInPlace(t, dir, 3)
		seg := filepath.Join(dir, SegmentName(2))
		mustRemove(t, seg)
		if err := unix.Mkfifo(seg, 0o600); err != nil {
			t.Fatal(err)
		}
	}, SegmentName(2), true},
}

func mustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func mustRename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// TestReadersRefuseARecordThatIsNotWhole: over a record whose names show a missing segment, a segment without its final
// newline, both layouts at once or a segment that is no regular file, Lines, Iter, Entries, LinesFrom, Backward and State
// return ErrCorruptLedger, naming the segment and the command that reports the finding, and hand out no line: never
// the lines that are there as if they were the run.
func TestReadersRefuseARecordThatIsNotWhole(t *testing.T) {
	for _, tc := range damaged {
		t.Run(tc.name, func(t *testing.T) {
			dir := endedRunDir(t, 9)
			tc.make(t, dir)
			check := func(what string, got int, err error) {
				t.Helper()
				if got != 0 {
					t.Errorf("%s handed out %d lines of a record that is not whole", what, got)
				}
				if !errors.Is(err, ErrCorruptLedger) {
					t.Fatalf("%s: %v, want ErrCorruptLedger", what, err)
				}
				if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "tego events "+dir+" --verify") {
					t.Errorf("%s: %q does not name %q and the command that reports it", what, err, tc.want)
				}
			}
			r, err := OpenReader(dir)
			if tc.atOpen {
				check("OpenReader", 0, err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			n, err := 0, error(nil)
			for _, e := range r.Lines() {
				n++
				_ = e
			}
			for _, lerr := range r.Lines() {
				err = lerr
			}
			check("Lines", 0, err)
			n, err = 0, nil
			for e, ierr := range r.Iter() {
				if ierr != nil {
					err = ierr
					break
				}
				_ = e
				n++
			}
			check("Iter", n, err)
			n, err = 0, nil
			for _, eerr := range r.Entries() {
				if eerr != nil {
					err = eerr
					break
				}
				n++
			}
			check("Entries", n, err)
			n, err = 0, nil
			for _, lerr := range r.LinesFrom(1) {
				if lerr != nil {
					err = lerr
					break
				}
				n++
			}
			check("LinesFrom", n, err)
			n, err = 0, nil
			for _, berr := range r.Backward() {
				if berr != nil {
					err = berr
					break
				}
				n++
			}
			check("Backward", n, err)
			_, err = r.State()
			check("State", 0, err)
			if _, err := r.Size(); err != nil {
				t.Errorf("Size, which reads no line: %v", err)
			}
		})
	}
}

// TestVerifyKeepsTheExactFindingOfARecordThatIsNotWhole: the refusal of the readers does not touch Verify, which reports
// the finding of CHAIN.md §1a: chain-broken at the hole, line-malformed at the fused line, ledger-replaced for both
// layouts.
func TestVerifyKeepsTheExactFindingOfARecordThatIsNotWhole(t *testing.T) {
	for _, tc := range damaged {
		t.Run(tc.name, func(t *testing.T) {
			dir := endedRunDir(t, 9)
			tc.make(t, dir)
			rep, err := VerifyRunDir(context.Background(), dir, nil)
			if errors.Is(err, ErrCorruptLedger) && !errors.Is(err, ErrUnverified) {
				t.Fatalf("the finding became the reader's refusal: %v", err)
			}
			if swapped := tc.atOpen && !errors.Is(err, ErrMixedLayout) && !errors.Is(err, ErrUnverified); swapped {
				// A segment that is no regular file, with no anchor line to say it was recorded: not checked, as ever.
				if err == nil || !strings.Contains(err.Error(), "ledger: open events:") {
					t.Fatalf("VerifyRunDir = %+v, %v", rep, err)
				}
				return
			}
			if !errors.Is(err, ErrUnverified) {
				t.Fatalf("VerifyRunDir = %+v, %v; want a finding (ErrUnverified)", rep, err)
			}
		})
	}
}

// TestAWholeSplitRecordStillReads: a record whose segments are all there reads in every reader, an empty segment after
// the last one that holds bytes (a writer that has just started the next) included, and one that is one file is not
// looked at again.
func TestAWholeSplitRecordStillReads(t *testing.T) {
	for _, name := range []string{"three segments", "an empty trailing segment"} {
		dir := endedRunDir(t, 9)
		splitInPlace(t, dir, 3)
		if name != "three segments" {
			if err := os.WriteFile(filepath.Join(dir, SegmentName(3)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		r, err := OpenReader(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, err := range r.Lines() {
			if err != nil {
				t.Fatalf("%s: Lines: %v", name, err)
			}
			n++
		}
		if n != 11 {
			t.Errorf("%s: %d lines, want 11", name, n)
		}
		if st, err := r.State(); err != nil || st != StateEnded {
			t.Errorf("%s: State = %s, %v", name, st, err)
		}
		for _, err := range r.Backward() {
			if err != nil {
				t.Errorf("%s: Backward: %v", name, err)
			}
			break
		}
		_ = r.Close()
	}
}

// TestFollowerEndsAtAHoleItCanSee: a segment missing from the listing the Follower opened on is a hole it sees: it delivers
// the lines before the hole and ends with ErrCorruptLedger naming the segment, never reading the lines after it as if
// they came next. What it cannot see (a segment removed after the open; a segment without its final newline, which joins
// into the line the writer wrote) is the chain check's to end, and CHAIN.md §1 says so.
func TestFollowerEndsAtAHoleItCanSee(t *testing.T) {
	dir := endedRunDir(t, 9)
	splitInPlace(t, dir, 3)
	first, err := os.ReadFile(filepath.Join(dir, SegmentName(0)))
	if err != nil {
		t.Fatal(err)
	}
	mustRemove(t, filepath.Join(dir, SegmentName(1)))
	fl, err := Follow(dir, Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fl.Close() }()
	got := followAll(t, fl, 10*time.Second)
	if !errors.Is(got.err, ErrCorruptLedger) || !strings.Contains(got.err.Error(), SegmentName(1)+" is missing") {
		t.Fatalf("follow over a hole: %v, want ErrCorruptLedger naming %s", got.err, SegmentName(1))
	}
	if want := strings.Count(string(first), "\n"); len(got.lines) != want {
		t.Fatalf("delivered %d lines, want the %d before the hole", len(got.lines), want)
	}
}
