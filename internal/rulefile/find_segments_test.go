// SPDX-License-Identifier: AGPL-3.0-only

package rulefile

import (
	"testing"

	"path/filepath"

	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
)

// TestFindReadsASplitRecordAsTheOneFile: FindIn and FindAtIn find the same line of a run whether its record is one file or
// split into segments. A hint names the identity of one file, so over a split record every hint falls back to the scan and
// the answer is still the line asked for, never the line at an offset of another layout.
func TestFindReadsASplitRecordAsTheOneFile(t *testing.T) {
	g, contract := fixture(t)
	dir, offs := findRun(t, g.LedgerRoot, "r-find-0002", contract, filepath.Dir(contract), 6)
	hints := make([]Hint, len(offs))
	for i, off := range offs {
		hints[i] = hintOf(t, dir, off)
	}
	want := make([]*Found, len(offs))
	for seq := range offs {
		f, err := FindIn(dir, uint64(seq), g)
		if err != nil {
			t.Fatal(err)
		}
		want[seq] = f
	}
	ledgertest.SplitRecord(t, dir, 3)
	for seq := range offs {
		got, err := FindIn(dir, uint64(seq), g)
		if err != nil {
			t.Fatalf("FindIn seq %d: %v", seq, err)
		}
		sameFound(t, got, want[seq])
		at, err := FindAtIn(dir, uint64(seq), hints[seq], g)
		if err != nil {
			t.Fatalf("FindAtIn seq %d: %v", seq, err)
		}
		sameFound(t, at, want[seq])
	}
}
