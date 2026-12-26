// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/internal/liveblock"
)

// errLost is the answer that never came.
var errLost = fmt.Errorf("%w: a busy disk", runact.ErrNoAnswer)

// TestPlacingNotAnswered: a block that was placed and whose answer never came is said as begun, never as "not placed";
// the journal keeps its begun line alone; and an Undo leaves the block in force and says so, since it cannot show that
// the change made it.
func TestPlacingNotAnswered(t *testing.T) {
	t.Parallel()
	lf := newLiftFixture(t)
	lf.live[runA2] = true
	place := lf.s.block
	lf.s.block = func(ctx context.Context, run, kind, value string) (runact.Blocked, error) {
		if _, err := place(ctx, run, kind, value); err != nil {
			t.Fatal(err)
		}
		return runact.Blocked{}, errLost
	}
	c := lf.ref(t, lf.contract)
	a, err := lf.applyReviewed(t, t.Context(), ChangeReq{Ref: c.Ref, Base: c.Base,
		Edits: []Edit{{"remove", "exec.allow", "cat"}}, AlsoNow: []string{runA2}})
	if err != nil || len(a.Live) != 1 || a.Live[0].OK || !a.Live[0].Pending {
		t.Fatalf("apply: %+v %v", a, err)
	}
	c, h := lf.current(t)
	if len(h.Live) != 1 || !h.Live[0].Pending || h.Live[0].OK {
		t.Errorf("the journal's outcome: %+v", h.Live)
	}
	// The run's own overlay says that the begun block was placed, so the change is neither offered again nor said to
	// have no live block.
	if p := lf.s.PendingOn(t.Context(), runA2, []string{a.ID})[a.ID]; !slices.Equal(p.Placed, []string{"exec:cat"}) || p.CanApply() {
		t.Errorf("a begun block the run holds: %+v", p)
	}
	held := lf.overlay[runA2]
	lf.overlay[runA2] = nil
	if p := lf.s.PendingOn(t.Context(), runA2, []string{a.ID})[a.ID]; len(p.Placed) != 0 || !p.CanApply() {
		t.Errorf("a begun block the run does not hold: %+v", p)
	}
	lf.overlay[runA2] = held
	r, err := lf.s.Revert(t.Context(), RevertReq{ID: a.ID, Base: c.Base, Ack: h.Ack, Lift: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(lf.lifts) != 0 || !slices.Equal(lf.keys(runA2), []string{"exec:cat"}) {
		t.Errorf("a block not shown to be the change's own was lifted: %v, the run holds %v", lf.lifts, lf.keys(runA2))
	}
	if len(r.Lifted) != 0 || len(r.Kept) != 1 || r.Kept[0].Block != "exec:cat" {
		t.Errorf("the Undo does not say the block stays: %+v", r)
	}
}

// TestLiftNotAnswered: a lift that was made and whose answer never came is said as not known, and its begun line stands.
func TestLiftNotAnswered(t *testing.T) {
	t.Parallel()
	lf := newLiftFixture(t)
	lf.live[runA2] = true
	id := lf.narrowNow(t, "cat")
	c, h := lf.current(t)
	lift := lf.s.unblock
	lf.s.unblock = func(ctx context.Context, run, kind, value string, own liveblock.Own) error {
		if err := lift(ctx, run, kind, value, own); err != nil {
			t.Fatal(err)
		}
		return errLost
	}
	r, err := lf.s.Revert(t.Context(), RevertReq{ID: id, Base: c.Base, Ack: h.Ack, Lift: true})
	if err != nil || len(r.Lifted) != 1 || r.Lifted[0].OK || !r.Lifted[0].Pending || !r.Lifted[0].Lift {
		t.Fatalf("revert: %+v %v", r, err)
	}
	hs, err := lf.s.History(c.Ref)
	if err != nil || len(hs[0].Live) != 1 || !hs[0].Live[0].Pending || !hs[0].Live[0].Lift {
		t.Errorf("the journal's outcome: %+v %v", hs[0].Live, err)
	}
}
