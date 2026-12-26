// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// The security review's findings (F1 to F6), each as a test that fails without its fix.

// TestKeyChangingDuringTheProbeKeepsNothing (F1): a run files its answer under the key it read at D1. A field that
// changes while the rows load or the plane fires (root sets kernel.ftrace_enabled to 1 and back) leaves an answer
// proven under another key, and filing it under the first would hand it to every asker that reads that one. The key is
// read again after D7, after the plane and before the write; any difference keeps nothing.
func TestKeyChangingDuringTheProbeKeepsNothing(t *testing.T) {
	cases := map[string]func(k *runCacheKey, base runCacheKey, ch *checks){
		"changed in the plane's probe and left changed": func(k *runCacheKey, _ runCacheKey, ch *checks) {
			inner := ch.plane
			ch.plane = func(root bool, uid int, release, pin string, keep bool) (*PlaneState, []HookResult) {
				k.Ftrace = "1"
				return inner(root, uid, release, pin, keep)
			}
		},
		"changed in D7 and restored before the plane": func(k *runCacheKey, base runCacheKey, ch *checks) {
			innerP, innerPl := ch.programs, ch.plane
			ch.programs = func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult) {
				k.Ftrace = "1"
				return innerP(root, uid, kernel, tier, capture)
			}
			ch.plane = func(root bool, uid int, release, pin string, keep bool) (*PlaneState, []HookResult) {
				*k = base // back to the first reading before the write: only the read between D7 and the plane sees it
				return innerPl(root, uid, release, pin, keep)
			}
		},
		"changed after the plane and before D8": func(k *runCacheKey, _ runCacheKey, ch *checks) {
			inner := ch.fanotify
			ch.fanotify = func(root bool, kernel Version) (Result, FanotifyState) {
				k.JITHarden = "2"
				return inner(root, kernel)
			}
		},
		"unreadable after the probe": nil,
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			c, k := splitCache(t)
			k.Ftrace = "0"
			base := *k
			n := &calls{}
			ch := splitChecks(n)
			if edit != nil {
				edit(k, base, &ch)
			} else {
				inner := ch.fanotify
				calls := 0
				c.key = func(string, int) (runCacheKey, bool) { calls++; return *k, calls <= 2 } // D1 and the flight's re-read, then none
				ch.fanotify = func(root bool, kernel Version) (Result, FanotifyState) { return inner(root, kernel) }
			}
			scope{reach: backend.TierCgroup, root: true, checks: ch, cache: c}.run(context.Background())
			*k = base
			c.key = func(string, int) (runCacheKey, bool) { return *k, true }
			if _, _, ok := c.loadMachine(base.machine()); ok {
				t.Error("an answer probed under a key that changed was filed under the first")
			}
			if _, err := os.Stat(processFile(c, base)); !os.IsNotExist(err) {
				t.Errorf("a process half was kept: %v", err)
			}
			if _, n2 := runSplit(c, nil); !probedInFull(n2) {
				t.Errorf("the next run did not probe: D7 %v plane %d", n2.progCalls, n2.plane)
			}
		})
	}
}

// TestDoctorKeepsNothingWhenTheKeyChangedAroundTheProbe (F1, doctor): doctor read its key after the probe only. It reads
// it at D1, between D7 and the plane and again before the write, and keeps nothing unless every reading is equal.
func TestDoctorKeepsNothingWhenTheKeyChangedAroundTheProbe(t *testing.T) {
	state := func(c *runCache, edit func(*checks)) probeState {
		n := &calls{}
		ch := splitChecks(n)
		if edit != nil {
			edit(&ch)
		}
		return scope{root: true, checks: ch, publish: c}.run(context.Background())
	}
	t.Run("equal readings keep the half", func(t *testing.T) {
		c, k := splitCache(t)
		state(c, nil).publishMachine(c, 1000)
		if _, _, ok := c.loadMachine(k.machine()); !ok {
			t.Fatal("an unchanged key kept nothing")
		}
	})
	t.Run("changed after the probe, before the write", func(t *testing.T) {
		c, k := splitCache(t)
		k.Ftrace = "1"
		st := state(c, nil)
		first := *k
		k.Ftrace = "0"
		st.publishMachine(c, 1000)
		for _, kk := range []runCacheKey{first, *k} {
			if _, _, ok := c.loadMachine(kk.machine()); ok {
				t.Error("doctor filed an answer probed under another key")
			}
		}
	})
	t.Run("changed during D7 and restored before the plane", func(t *testing.T) {
		c, k := splitCache(t)
		base := *k
		st := state(c, func(ch *checks) {
			innerP, innerPl := ch.programs, ch.plane
			ch.programs = func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult) {
				k.Ftrace = "1"
				return innerP(root, uid, kernel, tier, capture)
			}
			ch.plane = func(root bool, uid int, release, pin string, keep bool) (*PlaneState, []HookResult) {
				*k = base
				return innerPl(root, uid, release, pin, keep)
			}
		})
		st.publishMachine(c, 1000)
		if _, _, ok := c.loadMachine(base.machine()); ok {
			t.Error("doctor filed an answer whose rows loaded under another key")
		}
	})
	t.Run("a state that was not read at D1", func(t *testing.T) {
		c, k := splitCache(t)
		n := &calls{}
		st := scope{root: true, checks: splitChecks(n)}.run(context.Background()) // no publish: no key at D1
		st.publishMachine(c, 1000)
		if _, _, ok := c.loadMachine(k.machine()); ok {
			t.Error("doctor kept an answer with no reading before its probe")
		}
	})
}

// TestAnAdoptedPlaneNeverReachesTheMachineHalf (F2): the plane answer a run adopts from a pinned build was not proven by
// a firing test under this key, and a pin can outlive the state it was proven in. It is never filed machine-wide: the
// half carries no plane, and a reader answers the plane itself (adopting again, or probing).
func TestAnAdoptedPlaneNeverReachesTheMachineHalf(t *testing.T) {
	c, k := splitCache(t)
	adopt := func(pin string) (*PlaneState, bool) {
		p := passingPlane(pin)
		p.Source = planeSourcePin
		return p, true
	}
	run := func() (probeState, *calls) {
		n := &calls{}
		return scope{reach: backend.TierCgroup, root: true, checks: splitChecks(n), cache: c, adopt: adopt}.run(context.Background()), n
	}
	st, n := run()
	if n.plane != 0 || st.plane == nil || st.plane.Source != planeSourcePin {
		t.Fatalf("setup: the plane was not adopted: probes %d, plane %+v", n.plane, st.plane)
	}
	m, _, ok := c.loadMachine(k.machine())
	if !ok {
		t.Fatal("the tracing rows were not kept")
	}
	if m.Plane != nil || m.PlaneRows != nil {
		t.Errorf("an adopted plane answer was filed machine-wide: %+v", m.Plane)
	}
	// A second asker reads the half and answers the plane itself: it adopts again here, and still files none.
	k.Process.Cgroup = "0::/system.slice/other.service"
	if st2, n2 := run(); n2.plane != 0 || st2.plane == nil || st2.plane.Source != planeSourcePin {
		t.Errorf("the second asker did not answer the plane itself: probes %d", n2.plane)
	}
	if m2, _, ok := c.loadMachine(k.machine()); !ok || m2.Plane != nil || m2.Nonce != m.Nonce {
		t.Errorf("the second asker changed the half: plane %v nonce kept %v", m2.Plane != nil, m2.Nonce == m.Nonce)
	}
	// A plane proven by a firing test in the probe is filed, whatever a later asker adopts.
	c2, k2 := splitCache(t)
	runSplit(c2, nil)
	if m3, _, ok := c2.loadMachine(k2.machine()); !ok || m3.Plane == nil {
		t.Error("a probed plane was not filed")
	}
}

// lsmOnlyPlane makes a probe whose plane answer holds LSM mode alone, which a run pinned to fmod_ret cannot read.
func lsmOnlyPlane(ch *checks) {
	ch.plane = func(_ bool, _ int, _, pin string, _ bool) (*PlaneState, []HookResult) {
		p := passingPlane(pin)
		p.Modes = p.Modes[:1]
		selectPlane(p)
		return p, passingPlaneRows()
	}
}

// failingMachineRow returns checks whose D7 fails the first tracing row with detail.
func failingMachineRow(detail string) func(*checks) {
	return func(ch *checks) {
		inner := ch.programs
		ch.programs = func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult) {
			_, rows := inner(root, uid, kernel, tier, capture)
			for i := range rows {
				if rows[i].Hook == machineHooks()[0].Name {
					rows[i].Loaded, rows[i].Attached, rows[i].Detail = false, false, detail
				}
			}
			return programsVerdict(rows), rows
		}
	}
}

// TestAFailureThePlaceExplainsLeavesTheMachineHalf (F3): the invoking user owns the desktop terminal's scope and can
// lower its memory.max, so a load that fails ENOMEM there says nothing against the machine half other askers read. The
// rule: a failure of the asker's own place (a failed load proof; ENOMEM, EPERM or EACCES from a load or an attach)
// removes only the asker's process half; a failure of a row the machine half vouches for, for any other reason, removes
// both. Both directions, at the probe and at the launch.
func TestAFailureThePlaceExplainsLeavesTheMachineHalf(t *testing.T) {
	newAnswer := func(t *testing.T) (*runCache, *runCacheKey, machineEntry, halfID) {
		c, k := splitCache(t)
		runSplit(c, nil)
		m, id, ok := c.loadMachine(k.machine())
		if !ok {
			t.Fatal("setup: no machine half")
		}
		return c, k, m, id
	}
	t.Run("a failed proof leaves the half and its nonce", func(t *testing.T) {
		c, k, m, id := newAnswer(t)
		k.Process.Cgroup = "0::/user.slice/user-1000.slice/vte-spawn-low-memory.scope"
		st, n := runSplit(c, func(ch *checks) {
			ch.loadProof = func(*PlaneState) []HookResult {
				return []HookResult{{Hook: proofRowPrefix + "program/fexit", Detail: "load: cannot allocate memory"}}
			}
		})
		if len(n.progCalls) != 2 || st.cacheNote == "" {
			t.Fatalf("D7 handed %v, note %q", n.progCalls, st.cacheNote)
		}
		m2, id2, ok := c.loadMachine(k.machine())
		if !ok || m2.Nonce != m.Nonce || id2 != id {
			t.Errorf("the failed proof of one asker touched the machine half: ok %v, nonce kept %v, file kept %v", ok, m2.Nonce == m.Nonce, id2 == id)
		}
		if _, _, ok := c.loadProcess(*k, m.Nonce); !ok {
			t.Error("the asker's own half, proven by its full probe, was not kept")
		}
	})
	t.Run("a failed proof beside a machine row that failed for the machine's reason removes the half", func(t *testing.T) {
		c, k, m, _ := newAnswer(t)
		k.Process.Cgroup = "0::/system.slice/other.service"
		bad := failingMachineRow("load: invalid argument: verifier says no")
		runSplit(c, func(ch *checks) {
			bad(ch)
			ch.loadProof = func(*PlaneState) []HookResult { return []HookResult{{Hook: proofRowPrefix + "program/x"}} }
		})
		if _, _, ok := c.loadMachine(k.machine()); ok {
			t.Errorf("a tracing row that no longer loads left the machine half (nonce %s)", m.Nonce)
		}
	})
	t.Run("a probe whose rows fail ENOMEM keeps nothing and removes nothing", func(t *testing.T) {
		c, k := splitCache(t)
		runSplit(c, lsmOnlyPlane)
		m, id, _ := c.loadMachine(k.machine())
		// A full probe by an asker whose pin differs, so that the half cannot answer it: its rows fail ENOMEM.
		n := &calls{}
		ch := splitChecks(n)
		failingMachineRow("load: cannot allocate memory")(&ch)
		scope{reach: backend.TierCgroup, root: true, checks: ch, cache: c, planePin: "fmod_ret"}.run(context.Background())
		m2, id2, ok := c.loadMachine(k.machine())
		if !ok || m2.Nonce != m.Nonce || id2 != id {
			t.Errorf("ENOMEM in one asker's probe changed the half: ok %v", ok)
		}
	})
	t.Run("a probe whose row fails for the machine's reason removes the half", func(t *testing.T) {
		c, k := splitCache(t)
		runSplit(c, lsmOnlyPlane)
		n := &calls{}
		ch := splitChecks(n)
		failingMachineRow("load: invalid argument")(&ch)
		scope{reach: backend.TierCgroup, root: true, checks: ch, cache: c, planePin: "fmod_ret"}.run(context.Background())
		if _, _, ok := c.loadMachine(k.machine()); ok {
			t.Error("a tracing row the verifier refuses left the machine half")
		}
	})
	t.Run("what the place explains", func(t *testing.T) {
		for text, want := range map[string]bool{
			"load: cannot allocate memory":                   true,
			"attach: operation not permitted":                true,
			"load: permission denied":                        true,
			"load: invalid argument":                         false,
			"attach: no such file or directory":              false,
			"program x: the verifier rejected it: back-edge": false,
			"": false,
		} {
			if got := placeExplainedText(text); got != want {
				t.Errorf("%q: %v, want %v", text, got, want)
			}
		}
		for err, want := range map[error]bool{
			fmt.Errorf("load program: %w", unix.ENOMEM):    true,
			fmt.Errorf("attach: %w", unix.EPERM):           true,
			fmt.Errorf("attach: %w", unix.EACCES):          true,
			errors.New("prepare: operation not permitted"): true,
			fmt.Errorf("load: %w", unix.EINVAL):            false,
			errors.New("the agent's command is not found"): false,
			nil: false,
		} {
			if got := placeExplainedErr(err); got != want {
				t.Errorf("%v: %v, want %v", err, got, want)
			}
		}
	})
	t.Run("a launch that failed ENOMEM drops only the process half", func(t *testing.T) {
		c, k, _, _ := newAnswer(t)
		k.Process.Cgroup = "0::/system.slice/other.service"
		st, n := runSplit(c, nil)
		if !probedProcessHalf(n) {
			t.Fatal("setup: the second scope did not read the machine half")
		}
		allBuilt(&st)
		st.report(nil, "").DiscardCacheAfter(fmt.Errorf("load program: %w", unix.ENOMEM))
		if _, _, ok := c.loadMachine(k.machine()); !ok {
			t.Error("a user's low memory.max removed the machine half every asker reads")
		}
		if _, err := os.Stat(processFile(c, *k)); !os.IsNotExist(err) {
			t.Errorf("the asker's own half stayed: %v", err)
		}
	})
	t.Run("a launch that failed for another reason drops both", func(t *testing.T) {
		c, k, _, _ := newAnswer(t)
		k.Process.Cgroup = "0::/system.slice/other.service"
		st, _ := runSplit(c, nil)
		allBuilt(&st)
		st.report(nil, "").DiscardCacheAfter(errors.New("load program: invalid argument: the verifier refused it"))
		if _, _, ok := c.loadMachine(k.machine()); ok {
			t.Error("a failure that is not the place's left the machine half")
		}
		if _, err := os.Stat(processFile(c, *k)); !os.IsNotExist(err) {
			t.Errorf("the process half stayed: %v", err)
		}
	})
	t.Run("a whole entry goes either way", func(t *testing.T) {
		c, path := testCache(t)
		k := testKey()
		p, rows, fan, fs := vouchingAnswer()
		c.record(k, p, rows, passingPlane(""), nil, fan, fs)
		if _, ok := c.load(k); !ok {
			t.Fatal("setup")
		}
		var n calls
		st := scope{reach: backend.TierCgroup, root: true, checks: passingChecks(&n), cache: c}.run(context.Background())
		allBuilt(&st)
		st.report(nil, "").DiscardCacheAfter(unix.ENOMEM)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("a whole entry stayed: %v", err)
		}
	})
}

// TestOnlyTheFilesOwnerIsWrong (F6a): the directory is root's and right; the file in it is another user's, 0600 and
// otherwise valid, a copy of a real answer. The directory check passes, so the file's owner check alone must refuse it.
// It needs root to hand a file to another uid.
func TestOnlyTheFilesOwnerIsWrong(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("handing a file to another uid needs root")
	}
	c, k := splitCache(t)
	runSplit(c, nil)
	for _, p := range []string{machineFile(c, *k), processFile(c, *k)} {
		if err := os.Chown(p, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := c.openDir(false)
	if err != nil {
		t.Fatalf("the directory is right and must be accepted: %v", err)
	}
	_ = unix.Close(fd)
	if _, _, ok := c.loadMachine(k.machine()); ok {
		t.Error("a machine half owned by another uid was read")
	}
	if _, n := runSplit(c, nil); !probedInFull(n) {
		t.Errorf("the run that met it did not probe in full: D7 %v", n.progCalls)
	}
}

// TestARootProbeDoesNotFallBackToTheTemporaryDirectory (F5d): when /run/tego cannot be made, a root probe's fixtures are
// not put under $TMPDIR, which `sudo -E` carries from the invoking user.
func TestARootProbeDoesNotFallBackToTheTemporaryDirectory(t *testing.T) {
	oldRoot, oldRefuse := fixtureRoot, fixtureFallbackRefused
	t.Cleanup(func() { fixtureRoot, fixtureFallbackRefused = oldRoot, oldRefuse })
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fixtureRoot = filepath.Join(blocker, "tego") // a path below a file cannot be made
	fixtureFallbackRefused = func() bool { return true }
	t.Setenv("TMPDIR", t.TempDir())
	if dir, err := makeFixtureDir("tego-test-"); err == nil {
		_ = os.RemoveAll(dir)
		t.Errorf("a root probe made its fixtures at %s", dir)
	} else if !strings.Contains(err.Error(), "does not fall back") {
		t.Errorf("the refusal's words: %v", err)
	}
	fixtureFallbackRefused = func() bool { return false }
	dir, err := makeFixtureDir("tego-test-")
	if err != nil {
		t.Fatalf("an unprivileged probe lost its fallback: %v", err)
	}
	_ = os.RemoveAll(dir)
}
