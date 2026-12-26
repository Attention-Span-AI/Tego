// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"context"
	"path/filepath"
	"testing"
)

// TestChainLandingRedrawsThePageTheCheckKeptWaiting: an overview opened while another request's check of a run is
// still running says "Verifying…" for it. When that check lands with a verdict that was not kept before, or with the
// one that was kept, no verdict "changed", and the store's revision used to stay where it was: the open overview stayed
// on "Verifying…" until something else moved it. The revision now moves when a check lands that an asker was told
// about. A check nobody was told about, which finds the verdict that was kept, moves nothing.
func TestChainLandingRedrawsThePageTheCheckKeptWaiting(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	root, anchor := filepath.Join(dir, "runs"), filepath.Join(dir, "chain.log")
	id := "r-3f9c2a1b-0dllq06ts7430-c4chex"
	chainRun(t, root, anchor, id)
	snap := mustSnapshot(t, root)
	k, why := chainKeyOf(root, id, anchor, snap.Find(id))
	if why != nil || k.dir == "" {
		t.Fatalf("test setup: the run has no cache key: %v", why)
	}
	chainMu.Lock()
	f := startFlight(k) // another request's check of the run, still running
	chainMu.Unlock()
	if lc := VerifySnapshot(ctx, snap, anchor); lc.Verifying != 1 {
		t.Fatalf("the overview: %+v, want the run counted as being verified", lc)
	}
	rev := Open(root).Rev()
	if c := finishFlight(ctx, root, k, f, nil); !c.Verified() {
		t.Fatalf("the check: %+v", c)
	}
	if got := Open(root).Rev(); got == rev {
		t.Error("the check the overview was told about landed and the revision did not move: the page stays on Verifying…")
	}
	if lc := VerifySnapshot(ctx, snap, anchor); lc.Checked != 1 || lc.Verifying != 0 {
		t.Fatalf("the overview after the check: %+v", lc)
	}

	// Checked again with the same verdict and nobody told about it: nothing to redraw.
	chainMu.Lock()
	was, f2 := chainVerdicts[k].c, startFlight(k)
	chainMu.Unlock()
	rev = Open(root).Rev()
	finishFlight(ctx, root, k, f2, &was)
	if got := Open(root).Rev(); got != rev {
		t.Error("a check nobody was told about, finding the verdict pages already show, moved the revision")
	}
}

// TestOtherVerdictCountsWhatAPageShows: a verdict that differs in what the overview or a run page shows of it
// (whether the anchor was checked, the break's kind) is another verdict, though its state and line are the same.
func TestOtherVerdictCountsWhatAPageShows(t *testing.T) {
	ok := Chain{Run: "r", State: ChainVerified, Lines: 9, Anchored: true, Ended: true}
	notAnchored := ok
	notAnchored.Anchored = false
	broke := Chain{Run: "r", State: ChainBroken, Lines: 4, Line: 3, AtLine: true, Reason: "id mismatch", Code: "id-mismatch"}
	otherCode := broke
	otherCode.Code, otherCode.Reason = "link-mismatch", "link mismatch"
	for _, tc := range []struct {
		name     string
		was, now Chain
		want     bool
	}{
		{"the same verdict", ok, ok, false},
		{"anchored became unanchored", ok, notAnchored, true},
		{"the same break", broke, broke, false},
		{"the same line broke another way", broke, otherCode, true},
		{"unchecked is no verdict", ok, unchecked("r", "the check was cut short"), false},
	} {
		if got := otherVerdict(tc.was, tc.now); got != tc.want {
			t.Errorf("%s: otherVerdict = %v, want %v", tc.name, got, tc.want)
		}
	}
}
