// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/internal/liveblock"
)

// TestALiftedBlockLeavesASetOfItsOwn: once a block has been placed, the Set that blocks nothing is never the one from before
// it. An answer that covers a create holds only while the Set is the one it was given under, so it ends here too.
func TestALiftedBlockLeavesASetOfItsOwn(t *testing.T) {
	r := pauseRunner(t)
	b := &liveBlocks{}
	poll := func() *liveblock.Set {
		t.Helper()
		r.pollLiveBlocks(t.Context(), b)
		return b.Load()
	}
	last := poll()
	if last != nil {
		t.Fatalf("a run with no block has a Set: %+v", last)
	}
	place := func() { changeBlock(t, r, true, liveblock.KindWrite, "/srv/a") }
	lift := func() { changeBlock(t, r, false, liveblock.KindWrite, "/srv/a") }
	for _, step := range []struct {
		name string
		do   func()
	}{
		{"placed and lifted between two polls", func() { place(); lift() }},
		{"lifted", func() {
			place()
			if !poll().HasPath() {
				t.Fatal("the block is not in force")
			}
			lift()
		}},
		{"the overlay's file gone", func() {
			place()
			poll()
			if err := os.Remove(filepath.Join(r.dir, liveblock.FileName)); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		step.do()
		now := poll()
		if now == nil || now == last || now.HasPath() {
			t.Fatalf("%s: Set %p after %p (%+v), want another one that blocks nothing", step.name, now, last, now)
		}
		last = now
	}
	if now := poll(); now != last {
		t.Fatal("a poll with nothing new made another Set")
	}
}
