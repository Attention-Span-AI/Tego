// SPDX-License-Identifier: AGPL-3.0-only

package liveblock

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const checkRun = "r-3f9c2a1b-0dllq06ts7402-check1"

// TestCheckBlock holds the one set of checks every writer of a block makes (runact for the dashboard, `tego block` and
// `tego unblock`): which rule refuses, with which sentinel, in which words, and that a run that has ended is refused a
// removal as it is a block.
func TestCheckBlock(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	full := Target{Run: checkRun, Running: true, Timed: true, NarrowKinds: true, ReadsSeen: true}
	for _, tc := range []struct {
		name  string
		t     Target
		kind  Kind
		add   bool
		until time.Time
		want  error
		words string // RunWords' sentence; Error says "the run" in place of the run's id
	}{
		{"block on an ended run", Target{Run: checkRun}, KindExec, true, time.Time{}, ErrNotRunning,
			checkRun + " is not running, so a live block would enforce nothing"},
		{"unblock on an ended run", Target{Run: checkRun}, KindExec, false, time.Time{}, ErrNotRunning,
			checkRun + " is not running: its live blocks ended with it, so there is nothing to remove"},
		{"unblock for a while on an ended run", Target{Run: checkRun, Timed: true}, KindPath, false, soon, ErrNotRunning,
			checkRun + " is not running: its live blocks ended with it, so there is nothing to remove"},
		{"a limit an older launcher does not read", Target{Run: checkRun, Running: true}, KindExec, true, soon, ErrNoTimeLimits,
			checkRun + ": " + ErrNoTimeLimits.Error()},
		{"an unblock's limit too", Target{Run: checkRun, Running: true}, KindExec, false, soon, ErrNoTimeLimits,
			checkRun + ": " + ErrNoTimeLimits.Error()},
		{"a read block on an older launcher", Target{Run: checkRun, Running: true, ReadsSeen: true}, KindRead, true, time.Time{},
			ErrOldLauncher, checkRun + " was started by an older tego that has no read blocks, so it would not put this one in force"},
		{"a write block on an older launcher", Target{Run: checkRun, Running: true}, KindWrite, true, time.Time{}, ErrOldLauncher,
			checkRun + " was started by an older tego that has no write blocks, so it would not put this one in force"},
		{"a read block whose reads are unseen", Target{Run: checkRun, Running: true, NarrowKinds: true}, KindRead, true,
			time.Time{}, ErrReadsUnseen,
			checkRun + " does not see its reads (they are neither held nor recorded), so a read block would refuse nothing"},
		{"the older kinds on an older launcher", Target{Run: checkRun, Running: true}, KindPath, true, time.Time{}, nil, ""},
		{"a write block whose reads are unseen", Target{Run: checkRun, Running: true, NarrowKinds: true}, KindWrite, true,
			time.Time{}, nil, ""},
		{"removing a read block on an older launcher", Target{Run: checkRun, Running: true}, KindRead, false, time.Time{}, nil, ""},
		{"a timed read block on a full run", full, KindRead, true, soon, nil, ""},
		// An unblock for a while of a file block where the plane holds file blocks and its launcher gives the kernel no clock:
		// the kernel would keep refusing it while the record says it is lifted.
		{"a timed unblock of a write block without the plane clock", Target{Run: checkRun, Running: true, Timed: true, NarrowKinds: true,
			PlaneHeld: true}, KindWrite, false, soon, ErrNoPlaneClock,
			checkRun + ": the kernel keeps time on a clock this run's launcher cannot read, so an unblock for a while would not take " +
				"effect at this protection level; unblock it without a time limit"},
		{"a timed unblock of a path block without the plane clock", Target{Run: checkRun, Running: true, Timed: true, PlaneHeld: true},
			KindPath, false, soon, ErrNoPlaneClock,
			checkRun + ": the kernel keeps time on a clock this run's launcher cannot read, so an unblock for a while would not take " +
				"effect at this protection level; unblock it without a time limit"},
		{"a timed unblock of a read block without the plane clock", Target{Run: checkRun, Running: true, Timed: true, NarrowKinds: true,
			PlaneHeld: true}, KindRead, false, soon, ErrNoPlaneClock,
			checkRun + ": the kernel keeps time on a clock this run's launcher cannot read, so an unblock for a while would not take " +
				"effect at this protection level; unblock it without a time limit"},
		{"a timed unblock with the plane clock", Target{Run: checkRun, Running: true, Timed: true, NarrowKinds: true, PlaneHeld: true,
			PlaneClock: true}, KindWrite, false, soon, nil, ""},
		{"an unblock with no limit without the plane clock", Target{Run: checkRun, Running: true, Timed: true, NarrowKinds: true,
			PlaneHeld: true}, KindWrite, false, time.Time{}, nil, ""},
		{"a timed block (not an unblock) without the plane clock: its end is the launcher's own", Target{Run: checkRun, Running: true,
			Timed: true, NarrowKinds: true, PlaneHeld: true}, KindWrite, true, soon, nil, ""},
		{"a timed unblock of an exec block without the plane clock: no plane row", Target{Run: checkRun, Running: true, Timed: true,
			PlaneHeld: true}, KindExec, false, soon, nil, ""},
		{"a timed unblock on a run with no plane blocks", Target{Run: checkRun, Running: true, Timed: true, NarrowKinds: true}, KindWrite,
			false, soon, nil, ""},
		// The four combinations of the launcher's marks: only a launcher of this build (held mark) that made no clock mark is
		// refused; one without the held mark (v0.1.3, the release candidates) is treated as it always was, clock mark or not.
		{"no held mark, no clock mark (an earlier build's launcher)", Target{Run: checkRun, Running: true, Timed: true, NarrowKinds: true},
			KindWrite, false, soon, nil, ""},
		{"no held mark, a clock mark", Target{Run: checkRun, Running: true, Timed: true, NarrowKinds: true, PlaneClock: true},
			KindWrite, false, soon, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckBlock(tc.t, tc.kind, tc.add, tc.until)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("CheckBlock = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) || RunWords(err) != tc.words {
				t.Fatalf("CheckBlock = %v (%q), want %v in the words %q", err, RunWords(err), tc.want, tc.words)
			}
			if page := strings.Replace(tc.words, checkRun, "the run", 1); tc.want == ErrNoTimeLimits || tc.want == ErrNoPlaneClock {
				if err.Error() != tc.want.Error() {
					t.Errorf("Error = %q, want %v's own words", err, tc.want)
				}
			} else if err.Error() != page {
				t.Errorf("Error = %q, want %q", err, page)
			}
		})
	}
}

// TestCheckFence holds the checks of a lift, a grant and a restore, in their order: not running, a limit the launcher
// does not read, Locked, outside the fence.
func TestCheckFence(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name  string
		t     Target
		until time.Time
		want  error
		words string
	}{
		{"an ended run", Target{Run: checkRun, Adjustable: true, Fenced: true}, time.Time{}, ErrNotRunning,
			checkRun + " is not running, so nothing would apply it; a run's fence starts refused again in its next run"},
		{"a limit before Locked", Target{Run: checkRun, Running: true}, soon, ErrNoTimeLimits, checkRun + ": " + ErrNoTimeLimits.Error()},
		{"a Locked run", Target{Run: checkRun, Running: true, Timed: true}, soon, ErrLocked,
			checkRun + " is Locked: it keeps to its contract while it runs, so nothing loosens until its next run"},
		{"outside the fence", Target{Run: checkRun, Running: true, Timed: true, Adjustable: true}, time.Time{}, ErrOutsideFence,
			"read:/srv/x is outside " + checkRun + "'s fence, so it cannot change while the run runs"},
		{"inside the fence", Target{Run: checkRun, Running: true, Timed: true, Adjustable: true, Fenced: true}, soon, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckFence(tc.t, KindRead, "/srv/x", tc.until)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("CheckFence = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) || RunWords(err) != tc.words {
				t.Fatalf("CheckFence = %v (%q), want %v in the words %q", err, RunWords(err), tc.want, tc.words)
			}
			if tc.want != ErrNoTimeLimits && err.Error() != strings.Replace(tc.words, checkRun, "the run", 1) {
				t.Errorf("Error = %q, want the words with \"the run\"", err)
			}
		})
	}
}

// TestCheckLoosening: a running Locked run (and a running run with no facts, which is Locked) refuses a loosening in
// the words a lift of a Locked run is refused with, both on the terminal and on the page; a running Adjustable run lets
// the writer go on; a run that is not running, Locked or not, is refused ErrNotRunning first, as CheckFence orders it.
func TestCheckLoosening(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	lift := CheckFence(Target{Run: checkRun, Running: true, Timed: true}, KindRead, "/srv/x", soon)
	for _, tg := range []Target{{Run: checkRun, Running: true, Timed: true}, {Run: checkRun, Running: true}} {
		err := CheckLoosening(tg)
		if !errors.Is(err, ErrLocked) || RunWords(err) != RunWords(lift) || err.Error() != lift.Error() {
			t.Fatalf("CheckLoosening(%+v) = %v (%q), want the Locked lift's %v (%q)", tg, err, RunWords(err), lift, RunWords(lift))
		}
	}
	if err := CheckLoosening(Target{Run: checkRun, Running: true, Timed: true, Adjustable: true}); err != nil {
		t.Fatalf("an Adjustable run: %v", err)
	}
	for _, tg := range []Target{{Run: checkRun}, {Run: checkRun, Timed: true, Adjustable: true}} {
		err := CheckLoosening(tg)
		if !errors.Is(err, ErrNotRunning) || RunWords(err) != checkRun+" is not running, so nothing would apply it" {
			t.Fatalf("CheckLoosening(%+v) = %v (%q), want ErrNotRunning", tg, err, RunWords(err))
		}
	}
}

// TestLiftKey: a key that cannot be read is ErrNoKey, keeping why (the file's own error) both in the words and for
// errors.Is; a key the launcher made is read.
func TestLiftKey(t *testing.T) {
	dir := t.TempDir()
	_, err := LiftKey(dir, checkRun)
	if !errors.Is(err, ErrNoKey) || !errors.Is(err, os.ErrNotExist) ||
		!strings.HasPrefix(RunWords(err), checkRun+"'s live key cannot be read, so no lift can be asked: ") ||
		!strings.HasPrefix(err.Error(), "the run's live key cannot be read") {
		t.Fatalf("LiftKey with no key = %v (%q), want ErrNoKey naming the run", err, RunWords(err))
	}
	want, err := WriteKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := LiftKey(dir, checkRun); err != nil || string(got) != string(want) {
		t.Fatalf("LiftKey = %x, %v", got, err)
	}
	if RunWords(errors.New("plain")) != "plain" {
		t.Error("RunWords of another error is not its Error")
	}
}

// TestBlockWord: the words of an add and a removal, changed or not.
func TestBlockWord(t *testing.T) {
	for _, tc := range []struct {
		add, changed bool
		want         string
	}{{true, true, "blocked"}, {true, false, "already blocked"}, {false, true, "block removed"}, {false, false, "was not blocked"}} {
		if got := BlockWord(tc.add, tc.changed); got != tc.want {
			t.Errorf("BlockWord(%t, %t) = %q, want %q", tc.add, tc.changed, got, tc.want)
		}
	}
}

// TestCheckStarting: a running run whose run_start cannot be read yet (Target.Starting) is refused, as ErrStarting and
// never as ErrLocked or as an older launcher, every change that decides on a fact it does not know: a loosening, a lift,
// a grant, a restore, a time limit, a read or write block. A plain block needs none and is taken; a run that is not
// running is still ErrNotRunning (an Adjustable run read as Locked while it started).
func TestCheckStarting(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	st := Target{Run: checkRun, Running: true, Starting: true}
	words := checkRun + " is still starting: its first record line (run_start) cannot be read yet, so what it takes while it runs " +
		"is not known; nothing was changed; try again in a few seconds"
	for name, err := range map[string]error{
		"loosening":     CheckLoosening(st),
		"lift":          CheckFence(st, KindNet, "127.0.0.1:9", time.Time{}),
		"grant":         CheckFence(st, KindNet, "127.0.0.1:9", soon),
		"timed block":   CheckBlock(st, KindExec, true, soon),
		"timed unblock": CheckBlock(st, KindExec, false, soon),
		"read block":    CheckBlock(st, KindRead, true, time.Time{}),
		"write block":   CheckBlock(st, KindWrite, true, time.Time{}),
	} {
		if !errors.Is(err, ErrStarting) || errors.Is(err, ErrLocked) || errors.Is(err, ErrOldLauncher) || errors.Is(err, ErrNoTimeLimits) {
			t.Errorf("%s: %v, want ErrStarting alone", name, err)
		} else if RunWords(err) != words {
			t.Errorf("%s: %q, want %q", name, RunWords(err), words)
		}
	}
	for name, err := range map[string]error{
		"plain block":   CheckBlock(st, KindExec, true, time.Time{}),
		"plain unblock": CheckBlock(st, KindPath, false, time.Time{}),
	} {
		if err != nil {
			t.Errorf("%s: %v, want nil", name, err)
		}
	}
	if err := CheckLoosening(Target{Run: checkRun, Starting: true}); !errors.Is(err, ErrNotRunning) {
		t.Errorf("not running: %v, want ErrNotRunning", err)
	}
}

// TestCheckStartUnreadable: a running run whose first record line is there and is not a run_start this tego reads
// (Target.StartUnreadable) is refused what TestCheckStarting refuses, as ErrStartUnreadable alone: never ErrStarting,
// whose words promise the line soon ("try again in a few seconds"), which waiting never makes true,
// and never Locked or an older launcher. A plain block is still taken.
func TestCheckStartUnreadable(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	st := Target{Run: checkRun, Running: true, Starting: true, StartUnreadable: true}
	for name, err := range map[string]error{
		"loosening":   CheckLoosening(st),
		"lift":        CheckFence(st, KindNet, "127.0.0.1:9", time.Time{}),
		"grant":       CheckFence(st, KindNet, "127.0.0.1:9", soon),
		"timed block": CheckBlock(st, KindExec, true, soon),
		"read block":  CheckBlock(st, KindRead, true, time.Time{}),
	} {
		words := RunWords(err)
		switch {
		case !errors.Is(err, ErrStartUnreadable) || errors.Is(err, ErrStarting) || errors.Is(err, ErrLocked) ||
			errors.Is(err, ErrOldLauncher) || errors.Is(err, ErrNoTimeLimits):
			t.Errorf("%s: %v, want ErrStartUnreadable alone", name, err)
		case !strings.HasPrefix(words, checkRun+"'s first record line is not a run_start this tego can read") ||
			!strings.HasSuffix(words, "; tego events "+checkRun+" --verify checks its record") ||
			strings.Contains(words, "try again") || strings.Contains(words, " yet"):
			t.Errorf("%s: %q", name, words)
		case strings.Contains(err.Error(), checkRun) || !strings.HasPrefix(err.Error(), "the run's first record line"):
			t.Errorf("%s: the page's words %q", name, err.Error())
		}
	}
	if err := CheckBlock(st, KindExec, true, time.Time{}); err != nil {
		t.Errorf("plain block: %v, want nil", err)
	}
}

// TestCheckPause: the one rule `tego pause`, `tego resume` and the dashboard's Pause share: a run no launcher holds
// has none to freeze it, and a launcher that did not mark that it reads a pause would refuse the overlay that lists
// one. A running run whose launcher reads a pause is let through. RunWords names the run for the terminal.
func TestCheckPause(t *testing.T) {
	for _, tc := range []struct {
		name string
		t    Target
		want error
	}{
		{"a launcher that reads a pause", Target{Run: "r-1", Running: true, TakesPause: true}, nil},
		{"no launcher", Target{Run: "r-1", TakesPause: true}, ErrNotRunning},
		{"no launcher, and none that reads a pause", Target{Run: "r-1"}, ErrNotRunning},
		{"an older launcher", Target{Run: "r-1", Running: true}, ErrNoPause},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckPause(tc.t)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("CheckPause(%+v) = %v, want %v", tc.t, err, tc.want)
			}
			if err != nil && !strings.HasPrefix(RunWords(err), "r-1") {
				t.Errorf("RunWords %q does not name the run", RunWords(err))
			}
			if err != nil && !strings.HasPrefix(err.Error(), "the run") {
				t.Errorf("Error %q does not say the run", err.Error())
			}
		})
	}
}
