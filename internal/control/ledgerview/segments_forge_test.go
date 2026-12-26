// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// A sealed segment is never written again, but any process of the record's owner can write it. A rewrite in place keeps its
// inode and its size, and utimes puts its mtime back; its ctime moves, and no call sets it back. These tests rewrite a
// segment that way (and without restoring mtime) after the dashboard has read an ended run and verified its chain, and hold
// every view to the same line: the verdict goes to broken, and no page, window or download shows forged bytes as the record
// the page was built from.

// settleStamps waits until the filesystem's clock has passed the last change of the file at path, so that the next
// change to it shows in its stamps. A kernel before 6.13 stamps a change with the time of the last timer tick (4 ms at
// HZ=250): a rewrite within that tick of the file's last change keeps its mtime (put back) and its ctime, and a test that
// rewrites straight after writing then compares two equal keys. That is the hole racySlack and the verdict's periodic
// check are for; a test of "a later rewrite is another key" has to make the rewrite later.
func settleStamps(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	was := fileIDOf(fi).ctime
	probe := filepath.Join(t.TempDir(), "probe")
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		pi, err := os.Lstat(probe)
		if err != nil {
			t.Fatal(err)
		}
		if fileIDOf(pi).ctime > was {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the filesystem's clock did not pass %s's last change in 5 s", path)
		}
	}
}

// rewriteInPlace replaces old by nw (the same length) in the file at path, writing into the same inode, and puts the mtime
// back when keep.
func rewriteInPlace(t *testing.T, path, old, nw string, keep bool) {
	t.Helper()
	if len(old) != len(nw) {
		t.Fatalf("%q and %q differ in length", old, nw)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(old)) {
		t.Fatalf("%s lacks %q", path, old)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Replace(b, []byte(old), []byte(nw), 1), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if keep {
		if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
			t.Fatal(err)
		}
	}
}

// backdate gives every file of dir an mtime an hour old, so that only the change time (now) is within the racy slack.
func backdate(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	for _, e := range ents {
		if err := os.Chtimes(filepath.Join(dir, e.Name()), past, past); err != nil {
			t.Fatal(err)
		}
	}
}

// download is the whole-run JSONL download of run id, with the first error it met in place of the bytes after it.
func download(t *testing.T, root, id string) []byte {
	t.Helper()
	snap, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	return downloadOf(snap, id)
}

// downloadOf is download from the page a snapshot is.
func downloadOf(snap *Snapshot, id string) []byte {
	var got []byte
	snap.Each(Filter{Run: id, Ledger: true}, OldestFirst, func(_ *Event, raw func() ([]byte, error)) bool {
		b, err := raw()
		if err != nil {
			got = append(got, []byte("ERR:"+err.Error())...)
			return false
		}
		got = append(append(got, b...), '\n')
		return true
	})
	return got
}

// pageShows reports whether a line of the run's page (its retained events) holds s.
func pageShows(r *Run, s string) bool {
	for _, e := range r.AllEvents() {
		if strings.Contains(e.Target+e.Raw, s) {
			return true
		}
	}
	return false
}

// rewriteCases are the files an in-place rewrite goes to: the one file of a run that is not split, and the middle, the last
// sealed and the newest segment of a run in three, with the line each holds that the rewrite edits.
var rewriteCases = []struct {
	name  string
	split bool
	seg   int
	file  string // the file name edited
	from  string
	to    string
}{
	{"one file", false, 0, ledger.EventsFile, "f3.md", "g3.md"},
	{"middle sealed segment", true, 0, segName(0), "f3.md", "g3.md"},
	{"last sealed segment", true, 1, segName(1), "f20.md", "g20.md"},
	{"newest segment", true, 2, segName(2), "f35.md", "g35.md"},
}

// TestSealedSegmentRewrittenInPlace: an ended run read and verified, then one file rewritten in place (mtime kept or not).
func TestSealedSegmentRewrittenInPlace(t *testing.T) {
	for _, c := range rewriteCases {
		for _, keep := range []bool{false, true} {
			name := c.name + ", mtime changed"
			if keep {
				name = c.name + ", mtime put back"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				anchor := filepath.Join(root, "chain.log")
				realChainRun(t, root, anchor, chainID, 40)
				if c.split {
					splitFile(t, root, chainID, 14, 14)
				}
				backdate(t, filepath.Join(root, chainID))
				time.Sleep(racySlack + 100*time.Millisecond) // the stamps of what was written are settled when it is read
				s := Open(root)
				r := mustRun(t, s, chainID)
				if v := VerifyRun(context.Background(), root, chainID, anchor, r); v.State != ChainVerified {
					t.Fatalf("before the rewrite: %+v", v)
				}
				before, _ := chainKeyOf(root, chainID, anchor, r)

				rewriteInPlace(t, filepath.Join(root, chainID, c.file), c.from, c.to, keep)

				r2 := mustRun(t, s, chainID) // a poll
				after, _ := chainKeyOf(root, chainID, anchor, r2)
				if after == before {
					t.Errorf("the chain verdict's key did not change: the cached verdict would stand for a rewritten record")
				}
				if v := VerifyRun(context.Background(), root, chainID, anchor, r2); v.State != ChainBroken {
					t.Errorf("the verdict after the rewrite is %v (%s), want broken", v.State, v.Reason)
				}
				shown := pageShows(r2, c.to)
				if got := download(t, root, chainID); bytes.Contains(got, []byte(c.to)) && !shown {
					t.Errorf("the download holds the rewritten line, which the page does not show, and no finding")
				}
				// The window is read again from the record: it is the record the page was built from, or a finding.
				st := r2.st
				evictWindow(s, st, 0)
				got := s.lines(st)
				forged := false
				for _, e := range got {
					forged = forged || strings.Contains(e.Target+e.Raw, c.to)
				}
				if forged && !shown {
					t.Errorf("the window reload shows the rewritten line the page does not show")
				}
				if !shown && st.rereadErr == nil && st.b.ReadError == "" {
					t.Errorf("no finding on the page after the rewrite (window reload: %d lines)", len(got))
				}
			})
		}
	}
}

// TestRewriteOfASealedSegmentRefusesDownloadAndExplanation: the page was built before the rewrite and has not reloaded:
// the download, a line's explanation and the line itself refuse in words that say so, and none hands out the rewritten bytes.
func TestRewriteOfASealedSegmentRefusesDownloadAndExplanation(t *testing.T) {
	for _, c := range rewriteCases[:3] { // the newest segment and the one file are seen by the poll, so the page reloads itself
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			anchor := filepath.Join(root, "chain.log")
			realChainRun(t, root, anchor, chainID, 40)
			if c.split {
				splitFile(t, root, chainID, 14, 14)
			}
			backdate(t, filepath.Join(root, chainID))
			time.Sleep(racySlack + 100*time.Millisecond)
			s := Open(root)
			snap, err := s.Snapshot() // the page: built before the rewrite, not reloaded after it
			if err != nil {
				t.Fatal(err)
			}
			r := snap.Find(chainID)
			seq := uint64(4) // a line of the first segment; line 21 of the last sealed one
			if c.seg == 1 {
				seq = 21
			}
			if _, err := Line(root, chainID, seq); err != nil {
				t.Fatal(err)
			}
			rewriteInPlace(t, filepath.Join(root, chainID, c.file), c.from, c.to, true)
			words := "the record changed since this page was built: reload"
			if got := downloadOf(snap, chainID); !strings.Contains(string(got), words) || bytes.Contains(got, []byte(c.to)) {
				t.Errorf("the download: %q", got)
			}
			if _, err := Explain(root, r, seq); err == nil || !strings.Contains(err.Error(), words) {
				t.Errorf("the explanation: %v", err)
			}
			if lf, err := Line(root, chainID, seq); err == nil || !strings.Contains(err.Error(), words) || lf != nil {
				t.Errorf("the line: %v %v", lf, err)
			}
			if _, err := WindowBefore(root, r, 30); err == nil || !strings.Contains(err.Error(), "changed") {
				t.Errorf("the older window: %v", err)
			}
		})
	}
}

// TestChainKeyHoldsEverySegment: the key of an ended split run's verdict changes when any one segment is rewritten in place,
// the middle one included, and does not when nothing is.
func TestChainKeyHoldsEverySegment(t *testing.T) {
	root := t.TempDir()
	anchor := filepath.Join(root, "chain.log")
	realChainRun(t, root, anchor, chainID, 40)
	splitFile(t, root, chainID, 10, 10, 10) // four segments
	backdate(t, filepath.Join(root, chainID))
	s := Open(root)
	r := mustRun(t, s, chainID)
	k0, _ := chainKeyOf(root, chainID, anchor, r)
	if k1, _ := chainKeyOf(root, chainID, anchor, r); k1 != k0 || k0.segments == ([32]byte{}) {
		t.Fatal("the key of an unchanged split run changed, or holds no digest of its segments")
	}
	prev := k0
	for i, from := range []string{"f1.md", "f12.md", "f22.md", "f32.md"} {
		settleStamps(t, filepath.Join(root, chainID, segName(i))) // backdate has just changed it: see settleStamps
		rewriteInPlace(t, filepath.Join(root, chainID, segName(i)), from, "g"+from[1:], true)
		k, _ := chainKeyOf(root, chainID, anchor, r)
		if k == prev {
			t.Errorf("rewriting segment %d in place left the key as it was", i)
		}
		prev = k
	}
}
