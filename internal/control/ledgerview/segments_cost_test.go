// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// counts is what a step of a test cost in the calls the read model counts: the lstat calls of a look (and of a read that resumes a
// kept Stream), the full openings of a split record (a listing of the directory and an lstat of every segment) and the looks for a
// stray segment beside events.jsonl.
type counts struct{ lstats, opens, strays int64 }

// costOf runs f and returns what it cost.
func costOf(f func()) counts {
	var n atomic.Int64
	lookLstatHook = func(string) { n.Add(1) }
	defer func() { lookLstatHook = nil }()
	o, s := streamOpens.Load(), strayProbes.Load()
	f()
	return counts{n.Load(), streamOpens.Load() - o, strayProbes.Load() - s}
}

// TestGrowingSplitPollCostIsConstant: a poll that finds a live split run grown costs the same however many segments it has, and
// lists nothing: the store keeps the Stream of the run, asks it for the segments made since, and reads on from where it stopped.
func TestGrowingSplitPollCostIsConstant(t *testing.T) {
	noRacy(t)
	run := func(segments int) (grow, split counts) {
		root := t.TempDir()
		all := fixtureLines(segRun, 2*segments+40)
		sizes := make([]int, segments-1)
		for i := range sizes {
			sizes[i] = 2
		}
		writeSplit(t, root, segRun, all[:2*segments], sizes...)
		markLive(t, root, segRun, true)
		s := Open(root)
		mustRun(t, s, segRun)
		newest := segments - 1
		appendSegment(t, root, segRun, newest, all[2*segments:2*segments+5]...)
		grow = costOf(func() {
			if r := mustRun(t, s, segRun); r.Lines != 2*segments+5 {
				t.Fatalf("%d lines", r.Lines)
			}
		})
		writeSegment(t, root, segRun, segments, all[2*segments+5:2*segments+10]...)
		split = costOf(func() {
			if r := mustRun(t, s, segRun); r.Lines != 2*segments+10 || r.SegmentCount() != segments+1 {
				t.Fatalf("%d lines in %d segments", r.Lines, r.SegmentCount())
			}
		})
		return grow, split
	}
	g3, s3 := run(3)
	g40, s40 := run(40)
	if g3 != g40 || s3 != s40 {
		t.Fatalf("a growing poll costs %+v (3 segments) and %+v (40); one that finds a new segment %+v and %+v", g3, g40, s3, s40)
	}
	if g3.opens != 0 || s3.opens != 0 || g3.strays != 0 {
		t.Fatalf("a growing poll listed the record (%+v, %+v)", g3, s3)
	}
	t.Logf("a poll that finds the newest segment grown: %d lstat calls; one that finds a new segment: %d", g3.lstats, s3.lstats)
}

// TestKnownOneFileRunIsNotLookedAtForStraySegments: a run found to be one file is asked about its layout again only when its
// file is another one: a read after an append, a line, an explanation, a download, an older window and a stamp make no look.
func TestKnownOneFileRunIsNotLookedAtForStraySegments(t *testing.T) {
	noRacy(t)
	root := t.TempDir()
	all := fixtureLines(segRun, 60)
	writeOne(t, root, segRun, all[:40])
	s := Open(root)
	if c := costOf(func() { mustRun(t, s, segRun) }); c.strays != 1 {
		t.Fatalf("the first read looks %d times, want once (the directory is listed)", c.strays)
	}
	appendLines(t, root, segRun, all[40:50]...)
	if c := costOf(func() { mustRun(t, s, segRun) }); c.strays != 0 || c.opens != 0 {
		t.Fatalf("the read of an append looks: %+v", c)
	}
	r := mustRun(t, s, segRun)
	c := costOf(func() {
		if _, err := Line(root, segRun, 20); err != nil {
			t.Fatal(err)
		}
		if _, err := Explain(root, r, 20); err != nil {
			t.Fatal(err)
		}
		snap, err := s.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		if len(downloadOf(snap, segRun)) == 0 {
			t.Fatal("no download")
		}
		if _, err := WindowBefore(root, r, 30); err != nil {
			t.Fatal(err)
		}
		if _, ok := StampRun(root, segRun); !ok {
			t.Fatal("no stamp")
		}
		evictWindow(s, r.st, 0)
		s.lines(r.st)
	})
	if c.strays != 0 {
		t.Fatalf("a line, an explanation, a download, a window and a stamp made %d looks for a stray segment", c.strays)
	}
	// The file replaced by another is asked again.
	tmp := filepath.Join(root, segRun, "events.new")
	b, _ := os.ReadFile(filepath.Join(root, segRun, "events.jsonl"))
	if err := os.WriteFile(tmp, append(b, strings.Join(all[50:55], "")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(root, segRun, "events.jsonl")); err != nil {
		t.Fatal(err)
	}
	if c := costOf(func() { mustRun(t, s, segRun) }); c.strays != 1 {
		t.Fatalf("the read of another file looks %d times, want once", c.strays)
	}
}
