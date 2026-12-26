// SPDX-License-Identifier: AGPL-3.0-only

package runact

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/runscope"
)

// adjustableStart is a run_start of an Adjustable run at record minor 26 whose fence lists a read that is new access
// and a program the contract refused.
var adjustableStart = `"tier":"cgroup","command":["sh"],"record_minor":26,"fs_reads":{"reads":"held","why":"contract"},` +
	`"live_mode":"adjustable","live_fence":{"sha256":"` + strings.Repeat("0a", 32) + `","entries":[` +
	`{"kind":"read","value":"/srv/exports","source":"new","rule":"live.fence[read:/srv/exports]"},` +
	`{"kind":"exec","value":"/usr/bin/psql","source":"deny","rule":"live.fence[exec:/usr/bin/psql]"}]}`

func outsideRun(t *testing.T) {
	t.Helper()
	old := selfAnswer
	selfAnswer = answerOutside
	t.Cleanup(func() { selfAnswer = old })
}

// TestBlockUntil: a time limit is refused on a run whose launcher predates it (record_minor 25), held to its bounds,
// and written with the block, or as the instant an unblocked block refuses again.
func TestBlockUntil(t *testing.T) {
	outsideRun(t)
	ctx := context.Background()
	until := time.Now().Add(72 * time.Hour).UTC()
	root, dir := liveDir(t, `"tier":"landlock","command":["sh"],"record_minor":25`)
	holdRunLock(t, dir)
	if _, err := BlockUntil(ctx, root, liveRun, "exec", "/bin/ls", true, until, "cli"); !errors.Is(err, ErrNoTimeLimits) {
		t.Fatalf("a limit at record_minor 25: %v, want ErrNoTimeLimits", err)
	}
	if _, err := BlockUntil(ctx, root, liveRun, "exec", "/bin/ls", true, time.Time{}, "cli"); err != nil {
		t.Fatalf("no limit at record_minor 25: %v", err)
	}
	root, dir = liveDir(t, `"tier":"landlock","command":["sh"],"record_minor":26`)
	holdRunLock(t, dir)
	if _, err := BlockUntil(ctx, root, liveRun, "exec", "/bin/ls", true, time.Now().Add(10*time.Second), "cli"); !errors.Is(err, liveblock.ErrInvalid) {
		t.Fatalf("a 10 s limit: %v, want ErrInvalid", err)
	}
	b, err := BlockUntil(ctx, root, liveRun, "exec", "/bin/ls", true, until, "cli")
	if err != nil || b.Word != "blocked" || !b.Until.Equal(until) || b.Serial != 1 {
		t.Fatalf("BlockUntil = %+v, %v", b, err)
	}
	back := time.Now().Add(time.Hour).UTC()
	b, err = BlockUntil(ctx, root, liveRun, "exec", "/bin/ls", false, back, "dashboard")
	if err != nil || b.Word != "block removed" || b.Serial != 2 {
		t.Fatalf("an unblock for an hour = %+v, %v", b, err)
	}
	o, err := liveblock.Read(dir, liveRun)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Blocks) != 1 || !o.Blocks[0].Until.Equal(until) || !o.Blocks[0].From.Equal(back) || o.V != liveblock.VersionTimed {
		t.Fatalf("overlay %+v", o)
	}
	if c := o.Changes[0]; !c.Until.Equal(until) || !strings.HasSuffix(c.By, " cli") {
		t.Fatalf("the add %+v", c)
	}
	if c := o.Changes[1]; c.Op != liveblock.OpRemove || !c.Until.Equal(back) || !strings.HasSuffix(c.By, " dashboard") {
		t.Fatalf("the remove %+v", c)
	}
}

// TestLiftRefusals: a lift is refused inside a run (and when that cannot be told), for a Locked run, outside the fence
// and with no key; a restore is refused for a Locked run and outside the fence, but not inside a run.
func TestLiftRefusals(t *testing.T) {
	ctx := context.Background()
	defer func(f func() runscope.Answer) { selfAnswer = f }(selfAnswer)
	root, dir := liveDir(t, adjustableStart)
	holdRunLock(t, dir)
	for _, in := range []func() runscope.Answer{answerGoverned, answerUnknown, func() runscope.Answer { return runscope.Answer{} }} {
		selfAnswer = in
		if _, err := Lift(ctx, root, liveRun, "read", "/srv/exports", time.Time{}, "cli"); !errors.Is(err, ErrGoverned) {
			t.Fatalf("a lift inside a run: %v, want ErrGoverned", err)
		}
	}
	selfAnswer = answerOutside
	if _, err := Lift(ctx, root, liveRun, "read", "/srv/exports", time.Time{}, "cli"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("a lift with no key: %v, want ErrNoKey", err)
	}
	if _, err := Lift(ctx, root, liveRun, "net", "api.stripe.com:443", time.Time{}, "cli"); !errors.Is(err, ErrOutsideFence) {
		t.Fatalf("a lift outside the fence: %v, want ErrOutsideFence", err)
	}
	if _, err := Restore(ctx, root, liveRun, "net", "api.stripe.com:443", "cli"); !errors.Is(err, ErrOutsideFence) {
		t.Fatalf("a restore outside the fence: %v, want ErrOutsideFence", err)
	}
	lroot, ldir := liveDir(t, `"tier":"cgroup","command":["sh"],"record_minor":26`)
	holdRunLock(t, ldir)
	if _, err := Lift(ctx, lroot, liveRun, "read", "/srv/exports", time.Time{}, "cli"); !errors.Is(err, ErrLocked) {
		t.Fatalf("a lift of a Locked run: %v, want ErrLocked", err)
	}
	if _, err := Restore(ctx, lroot, liveRun, "read", "/srv/exports", "cli"); !errors.Is(err, ErrLocked) {
		t.Fatalf("a restore of a Locked run: %v, want ErrLocked", err)
	}
	// An Adjustable run_start below 26 is not read as Adjustable.
	oroot, odir := liveDir(t, strings.Replace(adjustableStart, `"record_minor":26`, `"record_minor":25`, 1))
	holdRunLock(t, odir)
	if _, err := Lift(ctx, oroot, liveRun, "read", "/srv/exports", time.Time{}, "cli"); !errors.Is(err, ErrLocked) {
		t.Fatalf("a lift of a run below 26: %v, want ErrLocked", err)
	}
	sroot, _ := liveDir(t, adjustableStart)
	if _, err := Lift(ctx, sroot, liveRun, "read", "/srv/exports", time.Time{}, "cli"); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("a lift of a run that is not running: %v, want ErrNotRunning", err)
	}
}

// TestLiftAndRestoreWrite: a lift writes op lift with its limit and a MAC that checks under the run's key, worded by
// the entry's source; a restore, allowed from inside a run, writes op restore.
func TestLiftAndRestoreWrite(t *testing.T) {
	outsideRun(t)
	ctx := context.Background()
	root, dir := liveDir(t, adjustableStart)
	holdRunLock(t, dir)
	key, err := liveblock.WriteKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(3 * 24 * time.Hour).UTC()
	l, err := Lift(ctx, root, liveRun, "read", "/srv/exports/", until, "dashboard")
	if err != nil || l.Word != WordGrantAsked || l.Rule != "live.fence[read:/srv/exports]" || l.Serial != 1 || !l.Until.Equal(until) {
		t.Fatalf("Lift = %+v, %v", l, err)
	}
	l, err = Lift(ctx, root, liveRun, "exec", "/usr/bin/psql", time.Time{}, "cli")
	if err != nil || l.Word != WordLiftAsked || l.Source != "deny" || l.Serial != 2 {
		t.Fatalf("Lift of a contract refusal = %+v, %v", l, err)
	}
	selfAnswer = answerGoverned
	r, err := Restore(ctx, root, liveRun, "read", "/srv/exports", "cli")
	if err != nil || r.Word != WordRestoreAsked || r.Serial != 3 {
		t.Fatalf("Restore inside a run = %+v, %v", r, err)
	}
	o, err := liveblock.Read(dir, liveRun)
	if err != nil {
		t.Fatal(err)
	}
	if o.V != liveblock.VersionModes || len(o.Blocks) != 0 || len(o.Changes) != 3 {
		t.Fatalf("overlay %+v", o)
	}
	c := o.Changes[0]
	if c.Op != liveblock.OpLift || c.Value != "/srv/exports" || !c.Until.Equal(until) || !liveblock.LiftMACOK(key, liveRun, c) {
		t.Fatalf("the lift %+v", c)
	}
	if c := o.Changes[2]; c.Op != liveblock.OpRestore || c.MAC != "" {
		t.Fatalf("the restore %+v", c)
	}
}

// TestGovernedBlockCannotShorten: a block from inside a run is allowed because it narrows, so it must never shorten an
// operator's block: a re-add with a limit of a block held with no end leaves it as it was, and only a longer limit
// lengthens one.
func TestGovernedBlockCannotShorten(t *testing.T) {
	defer func(f func() runscope.Answer) { selfAnswer = f }(selfAnswer)
	selfAnswer = answerOutside
	ctx := context.Background()
	root, dir := liveDir(t, `"tier":"landlock","command":["sh"],"record_minor":26`)
	holdRunLock(t, dir)
	if _, err := BlockUntil(ctx, root, liveRun, "exec", "/usr/bin/curl", true, time.Time{}, "cli"); err != nil {
		t.Fatal(err)
	}
	selfAnswer = answerGoverned
	b, err := BlockUntil(ctx, root, liveRun, "exec", "/usr/bin/curl", true, time.Now().Add(5*time.Minute), "cli")
	if err != nil || b.Word != "already blocked" || !b.Until.IsZero() || b.Serial != 1 {
		t.Fatalf("a governed re-add with a limit = %+v, %v; want the operator's block left with no end", b, err)
	}
	o, err := liveblock.Read(dir, liveRun)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := o.Find(liveblock.KindExec, "/usr/bin/curl"); !e.Until.IsZero() || len(o.Changes) != 1 {
		t.Fatalf("the operator's block became %+v, changes %+v", e, o.Changes)
	}
	// A limit on a timed block lengthens it only: the shorter one leaves it, the longer one moves its end.
	week := time.Now().Add(7 * 24 * time.Hour).UTC().Round(time.Millisecond)
	if _, err := BlockUntil(ctx, root, liveRun, "net", "api.example.com", true, week, "cli"); err != nil {
		t.Fatal(err)
	}
	if b, err := BlockUntil(ctx, root, liveRun, "net", "api.example.com", true, time.Now().Add(3*time.Minute), "cli"); err != nil ||
		b.Word != "already blocked" || !b.Until.Equal(week) {
		t.Fatalf("a shorter limit = %+v, %v; want the block to keep its week", b, err)
	}
	later := week.Add(time.Hour)
	if b, err := BlockUntil(ctx, root, liveRun, "net", "api.example.com", true, later, "cli"); err != nil ||
		b.Word != "blocked" || !b.Until.Equal(later) {
		t.Fatalf("a longer limit = %+v, %v", b, err)
	}
}

// TestCheckLoosening: a running Locked run and one whose run_start is below the modes are refused ErrLocked in the words
// a Locked lift gets; one with no ledger to read yet is refused ErrStarting, never ErrLocked; a running Adjustable run is not; a run no launcher holds, Locked
// or Adjustable, is refused ErrNotRunning, so no caller can take a free lock for a go-ahead.
func TestCheckLoosening(t *testing.T) {
	lift := liveblock.CheckFence(liveblock.Target{Run: liveRun, Running: true, Timed: true}, liveblock.KindRead, "/srv/x", time.Time{})
	for name, start := range map[string]string{
		"Locked":   `"tier":"cgroup","command":["sh"],"record_minor":26`,
		"below 26": strings.Replace(adjustableStart, `"record_minor":26`, `"record_minor":25`, 1),
	} {
		_, dir := liveDir(t, start)
		holdRunLock(t, dir)
		if err := CheckLoosening(dir, liveRun); !errors.Is(err, ErrLocked) || err.Error() != lift.Error() {
			t.Fatalf("%s: %v, want %v", name, err, lift)
		}
	}
	_, dir := liveDir(t, adjustableStart)
	holdRunLock(t, dir)
	if err := CheckLoosening(dir, liveRun); err != nil {
		t.Fatalf("an Adjustable run: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, ledger.EventsFile)); err != nil {
		t.Fatal(err)
	}
	if err := CheckLoosening(dir, liveRun); !errors.Is(err, ErrStarting) || errors.Is(err, ErrLocked) {
		t.Fatalf("a run with no ledger: %v, want ErrStarting", err)
	}
	// A first line that is there and is no run_start this tego reads: ErrStartUnreadable, never ErrStarting, whose
	// words say to try again; an empty file is still starting.
	for text, want := range map[string]error{"{\n": ErrStartUnreadable, "": ErrStarting, `{"v":1`: ErrStarting} {
		if err := os.WriteFile(filepath.Join(dir, ledger.EventsFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		other := map[error]error{ErrStarting: ErrStartUnreadable, ErrStartUnreadable: ErrStarting}[want]
		if err := CheckLoosening(dir, liveRun); !errors.Is(err, want) || errors.Is(err, other) || errors.Is(err, ErrLocked) {
			t.Fatalf("first line %q: %v, want %v", text, err, want)
		}
	}
	for name, start := range map[string]string{"Locked": `"tier":"cgroup","command":["sh"],"record_minor":26`, "Adjustable": adjustableStart} {
		_, ended := liveDir(t, start)
		if err := CheckLoosening(ended, liveRun); !errors.Is(err, ErrNotRunning) {
			t.Fatalf("a %s run that is not running: %v, want ErrNotRunning", name, err)
		}
	}
}

// TestBlockUntilNeedsThePlaneClock: an unblock for a while of a file block is refused (ErrNoPlaneClock, in the words
// every writer says) on a run whose plane holds file blocks (its launcher's live-plane mark) and whose launcher has not
// made the mark that it can give the plane the kernel's clock; with the mark, or with no time limit, it is taken, and a
// block's own end is never refused for it. The refusal crosses the control process boundary as a cause too.
func TestBlockUntilNeedsThePlaneClock(t *testing.T) {
	outsideRun(t)
	ctx := context.Background()
	root, dir := liveDir(t, `"tier":"cgroup","command":["sh"],"record_minor":26`)
	holdRunLock(t, dir)
	if _, err := BlockUntil(ctx, root, liveRun, "write", "/srv/a", true, time.Time{}, "cli"); err != nil {
		t.Fatal(err)
	}
	// A launcher of an earlier build has the plane mark and no held mark: a timed unblock is judged as it always was.
	if err := liveblock.MarkPlane(dir); err != nil {
		t.Fatal(err)
	}
	early := time.Now().Add(time.Hour).UTC()
	if _, err := BlockUntil(ctx, root, liveRun, "write", "/srv/a", false, early, "dashboard"); errors.Is(err, ErrNoPlaneClock) {
		t.Fatalf("an earlier build's launcher was refused for the plane clock: %v", err)
	}
	if _, err := BlockUntil(ctx, root, liveRun, "write", "/srv/a", true, time.Time{}, "cli"); err != nil {
		t.Fatal(err)
	}
	if err := liveblock.MarkPlaneHeld(dir); err != nil {
		t.Fatal(err)
	}
	back := time.Now().Add(time.Hour).UTC()
	_, err := BlockUntil(ctx, root, liveRun, "write", "/srv/a", false, back, "dashboard")
	if !errors.Is(err, ErrNoPlaneClock) || err.Error() != liveblock.ErrNoPlaneClock.Error() ||
		!strings.Contains(liveblock.RunWords(err), liveRun+": the kernel keeps time on a clock this run's launcher cannot read") {
		t.Fatalf("an unblock for a while without the plane clock: %v, want ErrNoPlaneClock in its words", err)
	}
	if o, err := liveblock.Read(dir, liveRun); err != nil || len(o.Blocks) != 1 || !o.Blocks[0].From.IsZero() {
		t.Fatalf("overlay %+v, %v: want the block untouched", o, err)
	}
	if !slices.Contains(blockErrors, ErrNoPlaneClock) {
		t.Error("the control process boundary does not carry ErrNoPlaneClock")
	}
	if _, err := BlockUntil(ctx, root, liveRun, "write", "/srv/b", true, back, "cli"); err != nil {
		t.Errorf("a timed block (its end is the launcher's own): %v", err)
	}
	if err := liveblock.MarkPlaneClock(dir); err != nil {
		t.Fatal(err)
	}
	if b, err := BlockUntil(ctx, root, liveRun, "write", "/srv/a", false, back, "dashboard"); err != nil || b.Word != "block removed" {
		t.Fatalf("an unblock for a while with the plane clock: %+v, %v", b, err)
	}
	if o, err := liveblock.Read(dir, liveRun); err != nil || len(o.Blocks) != 2 {
		t.Fatalf("overlay %+v, %v", o, err)
	} else if e, ok := o.Find(liveblock.KindWrite, "/srv/a"); !ok || !e.From.Equal(back) {
		t.Errorf("the block %+v (found %v): want it dormant until %s", e, ok, back)
	}
}
