// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"errors"
	"log/slog"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/runtime/deputy"
	"github.com/attention-span-ai/tego/internal/runtime/enforce/api"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// exemptingHandle is a tier handle that records the deputy exemptions it is asked to write.
type exemptingHandle struct {
	api.Handle
	exempt []int
}

func (h *exemptingHandle) ExemptDeputy(pid int, _ uint64) error {
	h.exempt = append(h.exempt, pid)
	return nil
}

// deputyPlaceFixture is a launched run's runner holding a deputy client whose pid is this test's own, with the move,
// the kill and the identity read replaced: a unit test moves and signals no process.
type deputyPlaceFixture struct {
	r       *runner
	h       *exemptingHandle
	moved   []int
	killed  []int
	warned  []string
	started uint64 // what the identity read answers; the runner holds 100 from keepDeputy
	moveErr error
}

func newDeputyPlaceFixture(t *testing.T, withLeaves bool) *deputyPlaceFixture {
	t.Helper()
	launcher, stage, err := deputy.Socketpair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(stage) })
	if err := deputy.SayHello(stage); err != nil {
		t.Fatal(err)
	}
	client, err := deputy.Hello(launcher, 5*time.Second)
	if err != nil {
		_ = unix.Close(launcher)
		t.Fatal(err)
	}
	f := &deputyPlaceFixture{h: &exemptingHandle{}, started: 100}
	f.r = &runner{log: slog.New(slog.DiscardHandler), deputy: client, deputyStart: 100, handle: f.h,
		deps: Deps{Warn: func(code, what string) { f.warned = append(f.warned, code) }}}
	if withLeaves {
		f.r.cg = cgroup.Cgroup{Path: "/sys/fs/cgroup/fake/run-x.scope", Agent: &cgroup.Cgroup{}, Deputy: &cgroup.Cgroup{}}
	}
	oldM, oldK, oldI := deputyMove, deputyKill, deputyIdentity
	t.Cleanup(func() { deputyMove, deputyKill, deputyIdentity = oldM, oldK, oldI })
	deputyMove = func(_ cgroup.Cgroup, pid int) error { f.moved = append(f.moved, pid); return f.moveErr }
	deputyKill = func(pid int) error { f.killed = append(f.killed, pid); return nil }
	deputyIdentity = func(int) (uint64, error) { return f.started, nil }
	return f
}

// The deputy is moved into its leaf once, before it is named to the plane, and nothing is ended.
func TestSettleDeputyMovesThenExempts(t *testing.T) {
	f := newDeputyPlaceFixture(t, true)
	if err := f.r.settleDeputy(); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	if len(f.moved) != 1 || f.moved[0] != pid {
		t.Errorf("moved %v, want the deputy %d once", f.moved, pid)
	}
	if len(f.h.exempt) != 1 || f.h.exempt[0] != pid {
		t.Errorf("exempted %v, want the deputy %d once, after the move", f.h.exempt, pid)
	}
	if len(f.killed) != 0 || f.r.deputy == nil {
		t.Errorf("the deputy was ended: killed %v, deputy %v", f.killed, f.r.deputy)
	}
}

// A scope without leaves has nowhere to move to and moves nothing.
func TestSettleDeputyWithoutLeavesMovesNothing(t *testing.T) {
	f := newDeputyPlaceFixture(t, false)
	if err := f.r.settleDeputy(); err != nil {
		t.Fatal(err)
	}
	if len(f.moved) != 0 || len(f.h.exempt) != 1 {
		t.Errorf("moved %v, exempted %v", f.moved, f.h.exempt)
	}
}

// A move that fails, or whose start time reads back different, is a deputy that did not start: it is ended, the run has
// none, it is not named to the plane, and a run that holds its reads is refused before run_start while a gate-only run
// degrades, said in a warning.
func TestSettleDeputyFailedMoveIsADeputyThatDidNotStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(f *deputyPlaceFixture)
	}{
		{"the move is refused", func(f *deputyPlaceFixture) { f.moveErr = errors.New("write cgroup.procs: permission denied") }},
		{"the start time changed", func(f *deputyPlaceFixture) { f.started = 101 }},
	} {
		for _, held := range []bool{true, false} {
			name := tc.name + ", a gate-only run"
			if held {
				name = tc.name + ", a run that holds its reads"
			}
			t.Run(name, func(t *testing.T) {
				f := newDeputyPlaceFixture(t, true)
				if held {
					f.r.rt = &agent.RuleTable{Reads: agent.HeldReads{Mode: agent.ReadsHeld}, Tier: "landlock"}
				}
				tc.fail(f)
				err := f.r.settleDeputy()
				if held != errors.Is(err, ErrHeldReadsUnavailable) || !held && err != nil {
					t.Errorf("settleDeputy = %v; held reads refused: %v", err, held)
				}
				if len(f.killed) != 1 || f.killed[0] != os.Getpid() {
					t.Errorf("killed %v, want the deputy once", f.killed)
				}
				if f.r.deputy != nil {
					t.Error("the run kept a deputy it could not place")
				}
				if len(f.h.exempt) != 0 {
					t.Errorf("a deputy that was not placed was named to the plane: %v", f.h.exempt)
				}
				if !held && (len(f.warned) != 1 || f.warned[0] != WarnHeldUnavailable) {
					t.Errorf("warnings %v, want the held-unavailable degrade", f.warned)
				}
			})
		}
	}
}

// closeDeputy ends a deputy that does not exit once its socket is closed (one the agent stopped), by its pinned pid, and
// reaps it: the wait for the scope to empty that follows would otherwise wait for it for ever.
func TestCloseDeputyEndsADeputyThatDoesNotExit(t *testing.T) {
	f := newDeputyPlaceFixture(t, true)
	oldWait, oldReaped := deputyExitWait, deputyReaped
	t.Cleanup(func() { deputyExitWait, deputyReaped = oldWait, oldReaped })
	deputyExitWait = 30 * time.Millisecond
	deputyReaped = func(int) bool { return len(f.killed) > 0 } // it exits only once it is ended
	f.r.closeDeputy()
	if len(f.killed) != 1 || f.killed[0] != os.Getpid() {
		t.Errorf("killed %v, want the deputy once", f.killed)
	}
	if f.r.deputy != nil {
		t.Error("the run kept the deputy")
	}
}

// A deputy that exits by itself is not signalled.
func TestCloseDeputyLeavesADeputyThatExits(t *testing.T) {
	f := newDeputyPlaceFixture(t, true)
	oldReaped := deputyReaped
	t.Cleanup(func() { deputyReaped = oldReaped })
	deputyReaped = func(int) bool { return true }
	f.r.closeDeputy()
	if len(f.killed) != 0 {
		t.Errorf("killed %v a deputy that had exited", f.killed)
	}
}
