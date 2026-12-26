// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/rulefile"
)

// TestHistoryOf50EntriesCost reads the history of a contract with 50 entries, the newest of which is the one the
// contract holds (so its Undo direction is computed from its two texts), and logs what a read takes: run it with -v
// to see the numbers. It asserts the entries, never a duration.
func TestHistoryOf50EntriesCost(t *testing.T) {
	f := realFixture(t)
	if err := os.MkdirAll(filepath.Join(f.proj, "more"), 0o700); err != nil {
		t.Fatal(err)
	}
	texts := [2]string{directionHead + "fs:\n  write: [./out/]\n", directionHead + "fs:\n  write: [./out/, ./more/]\n"}
	writeFile(t, f.contract, texts[0])
	g := rulefile.Guard{LedgerRoot: f.ledger, NoSymlinks: true}
	for i := range 50 {
		cur := f.ref(t, f.contract)
		if _, err := rulefile.Replace(t.Context(), g, f.contract, cur.Base, []byte(texts[(i+1)%2]), rulefile.Change{Via: Via, Direction: "mixed"}); err != nil {
			t.Fatal(err)
		}
	}
	ref := f.ref(t, f.contract).Ref
	const reads = 10
	var first, later time.Duration
	for i := range reads {
		start := time.Now()
		hs, err := f.s.History(ref)
		d := time.Since(start)
		if err != nil || len(hs) != 50 {
			t.Fatalf("%d entries: %v", len(hs), err)
		}
		if i == 0 {
			first = d
		} else {
			later += d
		}
	}
	t.Logf("History of 50 entries: the first read %v, the next %d reads %v on average", first, reads-1, later/(reads-1))
}
