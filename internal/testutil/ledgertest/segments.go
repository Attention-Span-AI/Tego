// SPDX-License-Identifier: AGPL-3.0-only

package ledgertest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// oneFile is the name of a run directory's record when it is one file.
const oneFile = chaincheck.OneFileName

// SplitRecord rewrites the run directory dir's events.jsonl as parts segment files, events.000000.jsonl on, cut at line
// boundaries so that each holds about the same number of lines (a part with no line is an empty segment), and removes
// events.jsonl: the layout of CHAIN.md §1a. The joined segments are byte-for-byte the file that was there. It returns
// the segment names in order. A command that reads the record by its one file finds nothing afterwards; one that reads
// the run's record finds the same run.
func SplitRecord(t testing.TB, dir string, parts int) []string {
	t.Helper()
	if parts < 1 {
		t.Fatalf("SplitRecord: %d parts", parts)
	}
	path := filepath.Join(dir, oneFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
		lines = lines[:n-1] // SplitAfter's empty tail after the last "\n"
	}
	names := make([]string, parts)
	for i := range parts {
		from, to := i*len(lines)/parts, (i+1)*len(lines)/parts
		names[i] = chaincheck.SegmentName(i)
		if err := os.WriteFile(filepath.Join(dir, names[i]), bytes.Join(lines[from:to], nil), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	return names
}

// DropSegment removes segment index of dir: the hole of a missing middle (or first) segment.
func DropSegment(t testing.TB, dir string, index int) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, chaincheck.SegmentName(index))); err != nil {
		t.Fatal(err)
	}
}
