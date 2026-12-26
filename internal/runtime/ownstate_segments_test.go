// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// TestRestoreOwnStateGivesBackTheSegmentsOfASplitRun: the owner's rights come back on a segment of a run whose record is
// split into segments (events.000000.jsonl, events.000001.jsonl, ...), as they do on its events.jsonl: an agent that took
// the mode of one left the run unreadable to tego status, events and the dashboard. The segment is the only thing the
// agent took here, so only the names the restore looks for finds it; and a name that only looks like a segment
// (events.1.jsonl, a seventh digit) is nothing tego makes: taken alone it stays as it is.
func TestRestoreOwnStateGivesBackTheSegmentsOfASplitRun(t *testing.T) {
	tr := newOwnStateTree(t)
	split := filepath.Join(tr.root, "r-0a0a0a0a-0000000000001-aaaaaa")
	if err := os.MkdirAll(filepath.Join(split, ledger.BlobsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	segs := []string{ledger.SegmentName(0), ledger.SegmentName(1), ledger.SegmentName(2)}
	lookalikes := []string{"events.1.jsonl", "events.0000001.jsonl", "events.000000.jsonl.bak"}
	for _, f := range append(append([]string{ledger.LockFile}, segs...), lookalikes...) {
		if err := os.WriteFile(filepath.Join(split, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	asOwnerOf(t, tr.root)
	t.Cleanup(func() { ownerRightsBack(tr.root) })
	restore := func() map[string]os.FileMode {
		t.Helper()
		got, err := RestoreOwnState(OwnState{Anchor: tr.anchor, Root: tr.root})
		if err != nil {
			t.Fatalf("RestoreOwnState: %v", err)
		}
		have := map[string]os.FileMode{}
		for _, m := range got {
			have[m.Path] = os.FileMode(m.To)
		}
		return have
	}
	for _, name := range lookalikes {
		chmodAll(t, 0, filepath.Join(split, name))
	}
	if have := restore(); len(have) != 0 {
		t.Errorf("names that are no segment were restored: %v", have)
	}
	for _, name := range lookalikes {
		if mode := modeOf(t, filepath.Join(split, name)); mode != 0 {
			t.Errorf("%s has mode %04o, want it left at 0000", name, mode)
		}
	}
	for _, i := range []int{0, 1, 2} {
		p := filepath.Join(split, segs[i])
		chmodAll(t, 0, p)
		have := restore()
		if have[p] != 0o600 || modeOf(t, p) != 0o600 {
			t.Errorf("%s: restored to %04o, now %04o; want 0600 (restored: %v)", segs[i], have[p], modeOf(t, p), have)
		}
	}
	if again := restore(); len(again) != 0 {
		t.Errorf("a pass over a run that lacks nothing restored %v", again)
	}
}
