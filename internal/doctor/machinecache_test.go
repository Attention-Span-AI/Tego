// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// splitCache is a run-probe cache whose process shares the machine half (the gate holds for any key that carries the
// test key's full capability set), and the key it reads, which a test edits to become another asker.
func splitCache(t testing.TB) (*runCache, *runCacheKey) {
	t.Helper()
	c, _ := testCache(t)
	k := testKey()
	full := k.Process.CapEff
	c.key = func(string, int) (runCacheKey, bool) { return k, true }
	c.gate = func(x runCacheKey) bool { return x.Process.CapEff == full }
	return c, &k
}

// splitChecks is passingChecks with a D7 that answers as the real one does (programsVerdict over its rows), counts
// the rows each call was handed, and a load proof that holds.
func splitChecks(n *calls) checks {
	ch := passingChecks(n)
	inner := ch.programs
	ch.programs = func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult) {
		_, rows := inner(root, uid, kernel, tier, capture)
		var names []string
		for _, h := range tier {
			names = append(names, h.Name)
		}
		n.progCalls = append(n.progCalls, names)
		return programsVerdict(rows), rows
	}
	ch.loadProof = func(*PlaneState) []HookResult {
		n.proof++
		return []HookResult{{Hook: proofRowPrefix + "program/x", Loaded: true}}
	}
	return ch
}

// runSplit is one root run at reach cgroup against c, with checks edited by edit when it is not nil.
func runSplit(c *runCache, edit func(*checks)) (probeState, *calls) {
	n := &calls{}
	ch := splitChecks(n)
	if edit != nil {
		edit(&ch)
	}
	st := scope{reach: backend.TierCgroup, root: true, checks: ch, cache: c}.run(context.Background())
	return st, n
}

// probedInFull: D7 was handed every tier-2 row, the plane was probed, and no proof was taken.
func probedInFull(n *calls) bool {
	return len(n.progCalls) == 1 && len(n.progCalls[0]) == len(tierHooks(backend.TierCgroup)) && n.plane == 1 &&
		n.proof == 0 && n.n[CheckFanotify] == 1
}

// probedProcessHalf: D7 was handed the cgroup rows alone, the plane was not probed, one proof was taken, and D8 ran.
func probedProcessHalf(n *calls) bool {
	return len(n.progCalls) == 1 && len(n.progCalls[0]) == len(cgroupHooks()) && n.plane == 0 && n.proof == 1 &&
		n.n[CheckFanotify] == 1
}

// readBoth reports nothing was probed: no D7, no plane, no proof, no D8.
func readBoth(n *calls) bool {
	return len(n.progCalls) == 0 && n.plane == 0 && n.proof == 0 && n.n[CheckFanotify] == 0 && n.n[CheckBTF] == 0
}

func machineFile(c *runCache, k runCacheKey) string {
	return filepath.Join(c.base, "run", "tego", c.machineName(k.machine()))
}
func processFile(c *runCache, k runCacheKey) string {
	return filepath.Join(c.base, "run", "tego", c.processName(k))
}

// TestSplitFirstRunProbesInFullAndKeepsBothHalves: the first root run of a boot probes as before the split and keeps
// the machine half (D7's tracing rows, the plane, D2) and its own process half (the cgroup rows and D8), both 0600.
func TestSplitFirstRunProbesInFullAndKeepsBothHalves(t *testing.T) {
	c, k := splitCache(t)
	st, n := runSplit(c, nil)
	if !probedInFull(n) || st.cached != nil {
		t.Fatalf("the first run did not probe in full: %v %v cached=%v", n.progCalls, n.plane, st.cached != nil)
	}
	for _, p := range []string{machineFile(c, *k), processFile(c, *k)} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v", filepath.Base(p), fi, err)
		}
	}
	m, _, ok := c.loadMachine(k.machine())
	if !ok || m.Plane == nil || m.BTF == nil || m.KernelFuncs == nil || m.Writer.Cmd != "run" || !machineVouches(m.Hooks) {
		t.Fatalf("machine half: %+v, %v", m, ok)
	}
	for _, h := range m.Hooks {
		for _, cg := range cgroupHooks() {
			if h.Hook == cg.Name {
				t.Errorf("the machine half holds the cgroup row %s, which is about the asker's place", h.Hook)
			}
		}
	}
	p, _, ok := c.loadProcess(*k, m.Nonce)
	if !ok || len(p.Hooks) != len(cgroupHooks()) || p.Machine != m.Nonce {
		t.Fatalf("process half: %+v, %v", p, ok)
	}
	// The legacy entry of earlier builds is not written for a process that shares the machine half.
	if _, err := os.Stat(filepath.Join(c.base, "run", "tego", c.name(*k))); !os.IsNotExist(err) {
		t.Errorf("a whole entry was kept beside the halves: %v", err)
	}
}

// TestProcessHalfOnlyForANewScope: a second root run from another cgroup (another terminal's scope, a service)
// reads the machine half and probes only its own place: D7's cgroup rows, one proof and D8, never the tracing rows or
// the plane. A third run from that cgroup probes nothing. A run from the first cgroup still probes nothing.
func TestProcessHalfOnlyForANewScope(t *testing.T) {
	c, k := splitCache(t)
	_, n1 := runSplit(c, nil)
	if !probedInFull(n1) {
		t.Fatal("the first run did not probe in full")
	}
	first := *k
	k.Process.Cgroup = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-1.scope"
	st2, n2 := runSplit(c, nil)
	if !probedProcessHalf(n2) || n2.n[CheckBTF] != 0 || n2.funcs != 0 || st2.cached == nil {
		t.Fatalf("the second scope: D7 handed %v, plane %d, proofs %d, D8 %d, BTF %d", n2.progCalls, n2.plane, n2.proof,
			n2.n[CheckFanotify], n2.n[CheckBTF])
	}
	if _, n3 := runSplit(c, nil); !readBoth(n3) {
		t.Errorf("the second scope's next run probed: %v plane %d proof %d", n3.progCalls, n3.plane, n3.proof)
	}
	*k = first
	if _, n4 := runSplit(c, nil); !readBoth(n4) {
		t.Errorf("the first scope's next run probed after another scope's: %v plane %d", n4.progCalls, n4.plane)
	}
	// A third scope, as another uid in the same cgroup: its own place too.
	k.Process.UID = 1001
	if _, n5 := runSplit(c, nil); !probedProcessHalf(n5) {
		t.Errorf("another uid did not probe its process half alone: %v", n5.progCalls)
	}
}

// TestMachineKeyEachFieldMisses is the dependency table of the ADR note, one field at a time: every field the machine
// half depends on, flipped, is no answer, and the run probes in full. A field about the asker's place alone leaves the
// machine half in use and re-probes the process half. A capability set that is not the full one shares nothing.
func TestMachineKeyEachFieldMisses(t *testing.T) {
	machine := map[string]func(*runCacheKey){
		"format":            func(k *runCacheKey) { k.Version++ },
		"boot":              func(k *runCacheKey) { k.BootID = "6f0b3a7e-0000-4000-8000-000000000002" },
		"kernel":            func(k *runCacheKey) { k.Kernel = "6.17.1-test" },
		"lsm list":          func(k *runCacheKey) { k.LSM = []string{"lockdown", "capability", "landlock"} },
		"lockdown":          func(k *runCacheKey) { k.Lockdown = "none integrity [confidentiality]" },
		"build (bpf hash)":  func(k *runCacheKey) { k.BPFHash = "0123456789abcdef" },
		"memfd_noexec":      func(k *runCacheKey) { k.MemfdNoexec = "2" },
		"preemption mode":   func(k *runCacheKey) { k.Preempt = "none voluntary (full)" },
		"preempt waiver":    func(k *runCacheKey) { k.PreemptWaived = true },
		"binary content":    func(k *runCacheKey) { k.Binary = "sha256:" + strings.Repeat("0", 64) },
		"jit enable":        func(k *runCacheKey) { k.JITEnable = "0" },
		"jit harden":        func(k *runCacheKey) { k.JITHarden = "2" },
		"ftrace":            func(k *runCacheKey) { k.Ftrace = "0" },
		"livepatch":         func(k *runCacheKey) { k.Livepatch = "livepatch_fix:1:0" },
		"user namespace":    func(k *runCacheKey) { k.Process.UserNS = "4:4026532100" },
		"mount namespace":   func(k *runCacheKey) { k.Process.MountNS = "4:4026532200" },
		"cgroup namespace":  func(k *runCacheKey) { k.Process.CgroupNS = "4:4026532201" },
		"capability set":    func(k *runCacheKey) { k.Process.CapEff = "0000013fffdfefff" },
		"capability subset": func(k *runCacheKey) { k.Process.CapEff = "000001fffffffffe" },
	}
	for name, edit := range machine {
		t.Run(name, func(t *testing.T) {
			c, k := splitCache(t)
			if _, n := runSplit(c, nil); !probedInFull(n) {
				t.Fatal("the first run did not probe in full")
			}
			base := *k
			edit(k)
			if c.machineName(k.machine()) == c.machineName(base.machine()) {
				t.Fatalf("a key with another %s names the machine half's file", name)
			}
			_, n := runSplit(c, nil)
			full := probedInFull(n)
			if name == "capability set" || name == "capability subset" {
				// A process without the full set shares nothing: it keeps a whole entry of its own, as before the split,
				// and probes in full the first time.
				full = len(n.progCalls) == 1 && len(n.progCalls[0]) == len(tierHooks(backend.TierCgroup)) && n.plane == 1
				if _, err := os.Stat(machineFile(c, *k)); !os.IsNotExist(err) {
					t.Errorf("a process that shares no machine half kept one: %v", err)
				}
				if _, err := os.Stat(filepath.Join(c.base, "run", "tego", c.name(*k))); err != nil {
					t.Errorf("it kept no entry of its own: %v", err)
				}
			}
			if !full {
				t.Errorf("a run with another %s was answered from the machine half: D7 handed %v, plane %d", name, n.progCalls, n.plane)
			}
			// The flipped run's answer is another file: the first machine half is as it was. Its process half's file name
			// is the asker's (it does not name the boot or the sysctls), so the flipped run replaced it, and the first
			// asker probes its own place again, never the machine.
			*k = base
			if _, _, ok := c.loadMachine(base.machine()); !ok {
				t.Error("the flipped run removed the first machine half")
			}
			if _, n := runSplit(c, nil); !readBoth(n) && !probedProcessHalf(n) {
				t.Errorf("the flipped run disturbed the first answer: D7 %v plane %d", n.progCalls, n.plane)
			}
		})
	}
	process := map[string]func(*runCacheKey){
		"lsm label": func(k *runCacheKey) { k.Process.Labels = []string{"current=tego-confined (enforce)"} },
		"cgroup":    func(k *runCacheKey) { k.Process.Cgroup = "0::/system.slice/agent-runner.service" },
		"uid":       func(k *runCacheKey) { k.Process.UID = 1001 },
	}
	for name, edit := range process {
		t.Run(name, func(t *testing.T) {
			c, k := splitCache(t)
			runSplit(c, nil)
			base := *k
			edit(k)
			if c.machineName(k.machine()) != c.machineName(base.machine()) {
				t.Fatalf("a key with another %s names another machine half: it is the asker's place, not the machine", name)
			}
			if _, n := runSplit(c, nil); !probedProcessHalf(n) {
				t.Errorf("another %s: D7 handed %v, plane %d, proofs %d", name, n.progCalls, n.plane, n.proof)
			}
		})
	}
}

// TestMachineGateNeedsFullCapsAndInitNamespaces holds machineQualifiesWith to its facts: every capability the
// kernel has and the initial user namespace.
func TestMachineGateNeedsFullCapsAndInitNamespaces(t *testing.T) {
	const last40 = (uint64(1) << 41) - 1
	k := testKey()
	cases := []struct {
		name string
		capE string
		init bool
		full uint64
		want bool
	}{
		{"full set, initial namespace", "000001ffffffffff", true, last40, true},
		{"full set, another user namespace", "000001ffffffffff", false, last40, false},
		{"lost CAP_BPF and CAP_SYS_ADMIN", "0000013fffdfefff", true, last40, false},
		{"one bit short", "000001fffffffffe", true, last40, false},
		{"more than the kernel has", "000003ffffffffff", true, last40, false},
		{"an older kernel's full set", "000001ffffffffff", true, (uint64(1) << 40) - 1, false},
		{"unparsable", "full", true, last40, false},
		{"empty", "", true, last40, false},
	}
	for _, tc := range cases {
		k.Process.CapEff = tc.capE
		if got := machineQualifiesWith(k, tc.init, tc.full); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if m, err := fullCapMask(); err == nil && (m == 0 || m&(m+1) != 0) {
		t.Errorf("this kernel's full mask %#x is not bits 0..n", m)
	}
}

// TestSplitAnswerEqualsTheFullProbe: the answer a run builds from the machine half and its own process half is the
// answer a full probe gives: the same D7 result, the same rows in the same order, the same plane, D8 and tiers.
func TestSplitAnswerEqualsTheFullProbe(t *testing.T) {
	c, k := splitCache(t)
	probed, _ := runSplit(c, nil)
	k.Process.Cgroup = "0::/system.slice/other.service"
	process, n2 := runSplit(c, nil)
	if !probedProcessHalf(n2) {
		t.Fatal("the second scope did not read the machine half")
	}
	hit, n3 := runSplit(c, nil)
	if !readBoth(n3) {
		t.Fatal("the third run probed")
	}
	allBuilt(&probed)
	ra := probed.report(nil, "")
	for name, st := range map[string]probeState{"machine half and a process half probed": process, "both halves read": hit} {
		allBuilt(&st)
		rb := st.report(nil, "")
		// The plane's clause says where the answer came from ("[from the runcache]"), as it does for a whole entry.
		got, want := st.byID[CheckPrograms], probed.byID[CheckPrograms]
		got.Detail = strings.ReplaceAll(got.Detail, " [from the runcache]", "")
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: D7 %+v, full probe %+v", name, got, want)
		}
		if !reflect.DeepEqual(st.hooks, probed.hooks) {
			t.Errorf("%s: rows differ from the full probe's", name)
		}
		if !reflect.DeepEqual(st.byID[CheckFanotify], probed.byID[CheckFanotify]) || st.fanotify != probed.fanotify {
			t.Errorf("%s: D8 differs", name)
		}
		if st.plane.Selected != probed.plane.Selected || !reflect.DeepEqual(st.plane.Modes, probed.plane.Modes) {
			t.Errorf("%s: the plane differs: %q against %q", name, st.plane.Selected, probed.plane.Selected)
		}
		for _, tier := range backend.Tiers() {
			if ra.Probe()[tier] != rb.Probe()[tier] || ra.WhyNot(tier) != rb.WhyNot(tier) {
				t.Errorf("%s: tier %s: probed %v %q, split %v %q", name, tier, ra.Probe()[tier], ra.WhyNot(tier),
					rb.Probe()[tier], rb.WhyNot(tier))
			}
		}
	}
	// The verdict is a function of the rows alone: the machine half's rows and the process half's, merged, give the
	// verdict the full row list gives.
	m, p, ok := splitRows(probed.hooks[:len(tierHooks(backend.TierCgroup))])
	merged, mok := mergeRows(m, p)
	if !ok || !mok || !reflect.DeepEqual(merged, probed.hooks[:len(merged)]) ||
		!reflect.DeepEqual(programsVerdict(merged), programsVerdict(probed.hooks[:len(merged)])) {
		t.Error("splitting and merging the rows changed them")
	}
}

// refusals are the ways a file of the cache can fail to be root's. Each is no answer: the run probes in full.
func refusals() map[string]func(t *testing.T, c *runCache, path string) {
	return map[string]func(t *testing.T, c *runCache, path string){
		"a file others may read": func(t *testing.T, _ *runCache, path string) {
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a file others may write": func(t *testing.T, _ *runCache, path string) {
			if err := os.Chmod(path, 0o602); err != nil {
				t.Fatal(err)
			}
		},
		"a file with a second link": func(t *testing.T, _ *runCache, path string) {
			if err := os.Link(path, path+".2"); err != nil {
				t.Fatal(err)
			}
		},
		"a file that is a link": func(t *testing.T, _ *runCache, path string) {
			if err := os.Rename(path, path+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".real", path); err != nil {
				t.Fatal(err)
			}
		},
		"a file owned by someone else": func(_ *testing.T, c *runCache, _ string) { c.owner++ },
		"a directory others may write": func(t *testing.T, _ *runCache, path string) {
			if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
				t.Fatal(err)
			}
		},
		"a directory that is a link": func(t *testing.T, _ *runCache, path string) {
			dir := filepath.Dir(path)
			if err := os.Rename(dir, dir+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dir+".real", dir); err != nil {
				t.Fatal(err)
			}
		},
		"a parent others may write": func(t *testing.T, _ *runCache, path string) {
			if err := os.Chmod(filepath.Dir(filepath.Dir(path)), 0o777); err != nil {
				t.Fatal(err)
			}
		},
		"a sticky parent others may write": func(t *testing.T, _ *runCache, path string) {
			if err := os.Chmod(filepath.Dir(filepath.Dir(path)), 0o777|os.ModeSticky); err != nil {
				t.Fatal(err)
			}
		},
		"a field this binary does not know": func(t *testing.T, _ *runCache, path string) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(b), `{"key":`, `{"planted":true,"key":`, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"an entry larger than any answer": func(t *testing.T, _ *runCache, path string) {
			if err := os.WriteFile(path, make([]byte, maxRunCacheBytes+1), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"an empty file": func(t *testing.T, _ *runCache, path string) {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a truncated file": func(t *testing.T, _ *runCache, path string) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, b[:len(b)/2], 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
}

// TestMachineEntryRefusedWhenNotRootOwned: a machine half that is not exactly what root leaves is no answer, whatever
// it says: not root's (here: not the cache's owner), readable or writable by others, a second link, a symlink, in a
// directory or below a parent others may write, a directory that is a link, a field of another build, a file too
// large, empty or cut short. The run that meets it probes in full.
func TestMachineEntryRefusedWhenNotRootOwned(t *testing.T) {
	for name, tamper := range refusals() {
		t.Run(name, func(t *testing.T) {
			c, k := splitCache(t)
			runSplit(c, nil)
			path := machineFile(c, *k)
			if _, _, ok := c.loadMachine(k.machine()); !ok {
				t.Fatal("the answer just kept is not read back")
			}
			tamper(t, c, path)
			if _, _, ok := c.loadMachine(k.machine()); ok {
				t.Fatalf("read a machine half from %s", name)
			}
			_, n := runSplit(c, nil)
			if len(n.progCalls) == 0 || len(n.progCalls[0]) != len(tierHooks(backend.TierCgroup)) || n.plane != 1 {
				t.Errorf("the run that met %s did not probe in full: D7 %v plane %d", name, n.progCalls, n.plane)
			}
		})
	}
}

// TestProcessEntryRefusedWhenNotRootOwned is the same for the process half: the machine half stays in use, and the
// run probes its own place.
func TestProcessEntryRefusedWhenNotRootOwned(t *testing.T) {
	for name, tamper := range refusals() {
		t.Run(name, func(t *testing.T) {
			c, k := splitCache(t)
			runSplit(c, nil)
			tamper(t, c, processFile(c, *k))
			st, n := runSplit(c, nil)
			if strings.Contains(name, "directory") || strings.Contains(name, "parent") || name == "a file owned by someone else" {
				// The directory or the owner is wrong for both halves: the whole cache is refused.
				if len(n.progCalls) == 0 || len(n.progCalls[0]) != len(tierHooks(backend.TierCgroup)) {
					t.Errorf("%s: D7 handed %v", name, n.progCalls)
				}
				return
			}
			if !probedProcessHalf(n) || st.cached == nil {
				t.Errorf("%s: D7 handed %v, proofs %d", name, n.progCalls, n.proof)
			}
		})
	}
}

// TestPlantedAnswersNeverSkipAProbeThatWouldFail is the attack of an invoking user's rights against a root-tier run:
// make the run believe the hooks work on a machine where its own probe would fail them. The attacker forges a
// perfectly valid answer (a real one, copied from a machine where everything passes) and puts it where the run reads.
// Three ways: a planted file, a planted directory, and a link swapped in between the checks and the read. Each
// fails: the run probes, the probe finds what is there to find, and tier cgroup is not offered.
func TestPlantedAnswersNeverSkipAProbeThatWouldFail(t *testing.T) {
	failing := func(ch *checks) {
		inner := ch.programs
		ch.programs = func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult) {
			_, rows := inner(root, uid, kernel, tier, capture)
			for i := range rows { // every program the verifier refuses
				rows[i].Loaded, rows[i].Attached = false, false
				rows[i].Detail = "load: permission denied"
			}
			return programsVerdict(rows), rows
		}
	}
	offered := func(t *testing.T, st probeState) bool {
		t.Helper()
		allBuilt(&st)
		return st.report(nil, "").Probe()[backend.TierCgroup]
	}
	// A real answer from a machine where the hooks work.
	forge := func(t *testing.T) (forged map[string][]byte, k runCacheKey) {
		t.Helper()
		src, kp := splitCache(t)
		runSplit(src, nil)
		forged = map[string][]byte{}
		for _, p := range []string{machineFile(src, *kp), processFile(src, *kp)} {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			forged[filepath.Base(p)] = b
		}
		return forged, *kp
	}
	scenario := func(t *testing.T, plant func(t *testing.T, c *runCache, forged map[string][]byte)) {
		t.Helper()
		forged, _ := forge(t)
		c, _ := splitCache(t)
		plant(t, c, forged)
		st, n := runSplit(c, failing)
		if len(n.progCalls) == 0 || len(n.progCalls[0]) != len(tierHooks(backend.TierCgroup)) || st.cached != nil {
			t.Fatalf("the run used the planted answer: D7 handed %v, cached=%v", n.progCalls, st.cached != nil)
		}
		if offered(t, st) {
			t.Fatal("tier cgroup was offered on a machine whose probe fails")
		}
	}
	// What an unprivileged attacker's file looks like to the checks: its default mode lets others read it (umask 022).
	plantFiles := func(t *testing.T, c *runCache, forged map[string][]byte, mode os.FileMode) {
		t.Helper()
		dir := filepath.Join(c.base, "run", "tego")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, b := range forged {
			if err := os.WriteFile(filepath.Join(dir, name), b, mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dir, name), mode); err != nil { // umask must not decide the mode under test
				t.Fatal(err)
			}
		}
	}
	t.Run("a planted file", func(t *testing.T) {
		scenario(t, func(t *testing.T, c *runCache, forged map[string][]byte) { plantFiles(t, c, forged, 0o644) })
	})
	t.Run("a planted file the attacker can still write", func(t *testing.T) {
		scenario(t, func(t *testing.T, c *runCache, forged map[string][]byte) { plantFiles(t, c, forged, 0o620) })
	})
	t.Run("a planted directory", func(t *testing.T) {
		// The attacker's own directory where /run/tego is: writable by its owner and by no other component's rule.
		scenario(t, func(t *testing.T, c *runCache, forged map[string][]byte) {
			plantFiles(t, c, forged, 0o600)
			if err := os.Chmod(filepath.Join(c.base, "run", "tego"), 0o770); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("a planted directory behind a link", func(t *testing.T) {
		scenario(t, func(t *testing.T, c *runCache, forged map[string][]byte) {
			elsewhere := filepath.Join(c.base, "attacker")
			if err := os.Mkdir(elsewhere, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, b := range forged {
				if err := os.WriteFile(filepath.Join(elsewhere, name), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(elsewhere, filepath.Join(c.base, "run", "tego")); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("a link swapped between the check and the read", func(t *testing.T) {
		// The name flips, as fast as the attacker can, between the real file and a link to a forged answer in the
		// attacker's own directory. Every read is through a descriptor opened O_NOFOLLOW below the directory's: a
		// link is refused where it is opened, and there is no later path lookup that a swap could redirect. No read
		// returns the forged half; a read that meets the real file reads it whole.
		src, kp := splitCache(t)
		runSplit(src, nil)
		realBytes, err := os.ReadFile(machineFile(src, *kp))
		if err != nil {
			t.Fatal(err)
		}
		var real machineEntry
		if err := json.Unmarshal(realBytes, &real); err != nil {
			t.Fatal(err)
		}
		c, k := splitCache(t)
		dir := filepath.Join(c.base, "run", "tego")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		forgedEntry := real
		forgedEntry.Writer.Cmd = "forged"
		forgedEntry.Nonce = strings.Repeat("f", 32)
		fb, _ := json.Marshal(forgedEntry)
		attacker := filepath.Join(c.base, "attacker")
		if err := os.Mkdir(attacker, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(attacker, "forged.json"), fb, 0o600); err != nil {
			t.Fatal(err)
		}
		name := c.machineName(k.machine())
		if err := os.WriteFile(filepath.Join(dir, name), realBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			linkPath, filePath := filepath.Join(dir, ".swap-link"), filepath.Join(dir, ".swap-file")
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = os.Remove(linkPath)
				if os.Symlink(filepath.Join(attacker, "forged.json"), linkPath) == nil {
					_ = os.Rename(linkPath, filepath.Join(dir, name)) // the name is a link
				}
				_ = os.WriteFile(filePath, realBytes, 0o600)
				_ = os.Rename(filePath, filepath.Join(dir, name)) // and the real file again
			}
		}()
		sawReal, sawNone := 0, 0
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			e, _, ok := c.loadMachine(k.machine())
			switch {
			case !ok:
				sawNone++
			case e.Writer.Cmd == "forged" || e.Nonce == forgedEntry.Nonce:
				close(stop)
				wg.Wait()
				t.Fatal("a read returned the forged half through a swapped link")
			default:
				sawReal++
			}
		}
		close(stop)
		wg.Wait()
		if sawReal == 0 {
			t.Errorf("no read met the real file in the race (%d refused): the test did not exercise it", sawNone)
		}
		t.Logf("the race: %d reads of the real file, %d refusals, 0 forged", sawReal, sawNone)
	})
}

// TestFailedLaunchDropsBothHalves: a run that read an answer and then could not start drops the machine half and the
// process half it read, so a stale "works" cannot keep failing runs; the process halves other scopes built on that
// machine half go out of use with it (they name its nonce), and a report that was probed and not read discards
// nothing another run kept.
func TestFailedLaunchDropsBothHalves(t *testing.T) {
	c, k := splitCache(t)
	probed, _ := runSplit(c, nil)
	first := *k
	machine, firstProc := machineFile(c, first), processFile(c, first)
	stale, err := os.ReadFile(firstProc) // a process half that completes the first machine half
	if err != nil {
		t.Fatal(err)
	}
	k.Process.Cgroup = "0::/system.slice/other.service"
	second := *k
	st, n := runSplit(c, nil)
	if !probedProcessHalf(n) {
		t.Fatal("the second scope did not read the machine half")
	}
	allBuilt(&st)
	allBuilt(&probed)
	// A report that was probed has no answer of its own to discard.
	probed.report(nil, "").DiscardCache()
	if _, err := os.Stat(machine); err != nil {
		t.Fatalf("a probed report's DiscardCache removed the answer another run kept: %v", err)
	}
	st.report(nil, "").DiscardCache()
	for _, p := range []string{machine, processFile(c, second)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("DiscardCache left %s: %v", filepath.Base(p), err)
		}
	}
	// The first scope's process half is still a file, and out of use: the machine half it completes is gone.
	if _, err := os.Stat(firstProc); err != nil {
		t.Fatalf("setup: the first scope's half is gone: %v", err)
	}
	*k = first
	if _, n := runSplit(c, nil); !probedInFull(n) {
		t.Errorf("a run after a failed launch did not probe in full: D7 %v plane %d", n.progCalls, n.plane)
	}
	// A new machine half has a new nonce: a process half built on the old one is not read, even though its key is
	// this asker's.
	k.Process.Cgroup = "0::/system.slice/third.service"
	runSplit(c, nil) // third scope: reads the new machine half
	*k = first
	if err := os.WriteFile(processFile(c, first), stale, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, n := runSplit(c, nil); !probedProcessHalf(n) {
		t.Errorf("a process half built on a dropped machine half was read: D7 %v", n.progCalls)
	}
	// A discard removes only the files it read, and only while they are still those files: another run's fresh
	// answer renamed over the name is not the answer the caller doubts.
	st2, _ := runSplit(c, nil)
	allBuilt(&st2)
	rep := st2.report(nil, "")
	c.dropMachine(k.machine())
	runSplit(c, nil) // another run's fresh answer
	rep.DiscardCache()
	if _, err := os.Stat(machine); err != nil {
		t.Errorf("a discard removed a fresh answer another run kept: %v", err)
	}
}

// TestSplitFailedProofIsNoAnswer: a load that is refused to this asker (a proof row that did not load) means the
// machine half is not used: the run probes in full, says why, and still keeps what that probe found.
func TestSplitFailedProofIsNoAnswer(t *testing.T) {
	for name, proof := range map[string]func(*PlaneState) []HookResult{
		"a type refused": func(*PlaneState) []HookResult {
			return []HookResult{{Hook: proofRowPrefix + "program/fexit", Loaded: true},
				{Hook: proofRowPrefix + "program/fentry", Detail: "load: permission denied"}}
		},
		"no proof": func(*PlaneState) []HookResult { return nil },
		"nil":      nil,
	} {
		t.Run(name, func(t *testing.T) {
			c, k := splitCache(t)
			runSplit(c, nil)
			k.Process.Cgroup = "0::/system.slice/confined.service"
			st, n := runSplit(c, func(ch *checks) { ch.loadProof = proof })
			if len(n.progCalls) != 2 || len(n.progCalls[0]) != len(cgroupHooks()) ||
				len(n.progCalls[1]) != len(tierHooks(backend.TierCgroup)) || n.plane != 1 {
				t.Fatalf("D7 handed %v, plane %d", n.progCalls, n.plane)
			}
			if st.cached != nil || st.cacheNote == "" || !strings.Contains(st.cacheNote, "was not used") {
				t.Errorf("cached=%v note=%q", st.cached != nil, st.cacheNote)
			}
		})
	}
}

// TestSplitOldFilesAreIgnored: a file of an earlier build in the directory, under whatever name, is never read, and
// the next answer is written beside it safely.
func TestSplitOldFilesAreIgnored(t *testing.T) {
	c, k := splitCache(t)
	old := *k
	old.Version = runCacheVersion - 1
	// An earlier build's whole entry under its own name, and under the names of this build's halves.
	p, rows, fan, fs := vouchingAnswer()
	e := runCacheEntry{Key: old, Programs: p, Hooks: rows, Plane: passingPlane(""), Fanotify: fan, FanotifyState: fs}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{c.name(*k), c.name(old), c.machineName(k.machine()), c.processName(*k)} {
		if _, err := c.writeFile(name, b); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, ok := c.loadMachine(k.machine()); ok {
		t.Error("an earlier build's entry was read as the machine half")
	}
	st, n := runSplit(c, nil)
	if !probedInFull(n) || st.cached != nil {
		t.Fatalf("the run read an earlier build's file: D7 %v", n.progCalls)
	}
	if _, n := runSplit(c, nil); !readBoth(n) {
		t.Error("the answer written over an earlier build's file is not read back")
	}
	// A machine half whose key is this build's but whose content is a hand-made one for another key is refused.
	m, _, _ := c.loadMachine(k.machine())
	m.Key.Version = runCacheVersion - 1
	bb, _ := json.Marshal(m)
	if _, err := c.writeFile(c.machineName(k.machine()), bb); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := c.loadMachine(k.machine()); ok {
		t.Error("a machine half carrying an older format was read")
	}
}

// TestRacingWritersLeaveOneWholeAnswer: two launchers (here many) that write the same half at once never leave a torn
// file: a reader sees one writer's whole answer or none, each writer's rename wins or loses cleanly, and the last
// answer is a valid one.
func TestRacingWritersLeaveOneWholeAnswer(t *testing.T) {
	c, k := splitCache(t)
	n := &calls{}
	ch := splitChecks(n)
	_, rows := ch.programs(true, 0, Version{6, 17, 0}, tierHooks(backend.TierCgroup), nil)
	const writers = 16
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var readerWG sync.WaitGroup
	torn := make(chan string, 1)
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			// A name that exists is read whole or refused as a whole; a read that finds a file finds a valid answer.
			if b, _, ok := c.readFile(c.machineName(k.machine())); ok {
				var e machineEntry
				if json.Unmarshal(b, &e) != nil || !validNonce(e.Nonce) {
					select {
					case torn <- string(b):
					default:
					}
				}
			}
		}
	}()
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each launcher is a process with a cache value of its own over the one directory.
			own := &runCache{base: c.base, dir: c.dir, owner: c.owner, gate: c.gate}
			h, nonce := own.writeMachine(*k, newMachineWriter("run", 1000+i), rows, passingPlane(""), passingPlaneRows(),
				kernelAnswers{}, "")
			if h == nil || !validNonce(nonce) {
				t.Errorf("writer %d kept nothing", i)
			}
		}()
	}
	wg.Wait()
	close(stop)
	readerWG.Wait()
	select {
	case b := <-torn:
		t.Fatalf("a reader met a torn answer: %.80q", b)
	default:
	}
	m, _, ok := c.loadMachine(k.machine())
	if !ok || m.Writer.UID < 1000 || m.Writer.UID >= 1000+writers {
		t.Fatalf("the surviving answer: %+v, %v", m.Writer, ok)
	}
	entries, err := os.ReadDir(filepath.Join(c.base, "run", "tego"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("a writer left its temporary file %s", e.Name())
		}
	}
}

// TestRacingRunsBothProceed: two runs of one machine that start together, one of them under another cgroup, both
// finish with the answer a lone run gets, one probe in full between them under the flight on the machine key, and
// the second reading the first's machine half and probing only its own place.
func TestRacingRunsBothProceed(t *testing.T) {
	c, k := splitCache(t)
	other := *k
	other.Process.Cgroup = "0::/system.slice/other.service"
	runAs := func(key runCacheKey) (probeState, *calls) {
		n := &calls{}
		// Each run has a cache value of its own over the one directory, as two processes have.
		cc := &runCache{base: c.base, dir: c.dir, owner: c.owner, gate: c.gate,
			key: func(string, int) (runCacheKey, bool) { return key, true }}
		return scope{reach: backend.TierCgroup, root: true, checks: splitChecks(n), cache: cc}.run(context.Background()), n
	}
	type result struct {
		st probeState
		n  *calls
	}
	out := make(chan result, 2)
	for _, key := range []runCacheKey{*k, other} {
		go func() { st, n := runAs(key); out <- result{st, n} }()
	}
	var full, process, hit int
	var rows [][]HookResult
	for i := 0; i < 2; i++ {
		r := <-out
		switch {
		case probedInFull(r.n):
			full++
		case probedProcessHalf(r.n):
			process++
		case readBoth(r.n):
			hit++
		default:
			t.Errorf("a run probed something else: D7 %v plane %d proofs %d", r.n.progCalls, r.n.plane, r.n.proof)
		}
		allBuilt(&r.st)
		if !r.st.report(nil, "").Probe()[backend.TierCgroup] {
			t.Error("a run was not offered tier cgroup")
		}
		rows = append(rows, r.st.hooks)
	}
	if full != 1 || process != 1 {
		t.Errorf("full probes %d, process-half probes %d, reads %d; want one full probe and one process-half probe", full, process, hit)
	}
	if !reflect.DeepEqual(rows[0], rows[1]) {
		t.Error("the two runs hold different rows")
	}
}

// TestSplitFlightOnMachineKeyWaitsForBootProbe: a run that starts while another probes in full (a boot unit, a first
// terminal) waits on the flight of the machine key and, when the holder has kept its answer, reads it instead of
// probing beside it.
func TestSplitFlightOnMachineKeyWaitsForBootProbe(t *testing.T) {
	c, k := splitCache(t)
	holder := mustFlight(t, c, k.machine())
	waiting := make(chan struct{}, 1)
	c.waiting = func(string) {
		select {
		case waiting <- struct{}{}:
		default:
		}
	}
	done := make(chan *calls, 1)
	go func() { _, n := runSplit(c, nil); done <- n }()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("the run did not wait on the machine key's flight")
	}
	// The holder's probe ends: it keeps the machine half and a process half for the very asker that waits.
	src, kp := splitCache(t)
	runSplit(src, nil)
	for _, p := range []string{machineFile(src, *kp), processFile(src, *kp)} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		// The holder is another process: a cache value of its own over the same directory.
		pub := &runCache{base: c.base, dir: c.dir, owner: c.owner}
		if _, err := pub.writeFile(filepath.Base(p), b); err != nil {
			t.Fatal(err)
		}
	}
	holder.close()
	select {
	case n := <-done:
		if len(n.progCalls) != 0 || n.plane != 0 || n.proof != 0 || n.n[CheckFanotify] != 0 {
			t.Errorf("the waiter probed beside the holder: D7 %v plane %d proofs %d D8 %d", n.progCalls, n.plane, n.proof,
				n.n[CheckFanotify])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter did not finish")
	}
}

// TestSplitEveryFaultLeavesAFullProbe: a half that cannot be read, or cannot be written, never fails a run and never
// leaves it without an answer: the machine half's faults mean a full probe, the process half's a probe of the place.
func TestSplitEveryFaultLeavesAFullProbe(t *testing.T) {
	t.Run("an unreadable directory", func(t *testing.T) {
		if testutil.RerunAsOrdinaryUser(t) {
			return // root reads a 0300 directory: the test runs as the ordinary user it is about
		}
		c, _ := splitCache(t)
		runSplit(c, nil)
		dir := filepath.Join(c.base, "run", "tego")
		if err := os.Chmod(dir, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		st, n := runSplit(c, nil)
		if len(n.progCalls) == 0 || len(n.progCalls[0]) != len(tierHooks(backend.TierCgroup)) {
			t.Errorf("D7 %v", n.progCalls)
		}
		allBuilt(&st)
		if !st.report(nil, "").Probe()[backend.TierCgroup] {
			t.Error("a cache that cannot be read took the answer away")
		}
	})
	t.Run("a directory that cannot be written", func(t *testing.T) {
		if testutil.RerunAsOrdinaryUser(t) {
			return // root writes a 0500 directory: the test runs as the ordinary user it is about
		}
		c, _ := splitCache(t)
		dir := filepath.Join(c.base, "run", "tego")
		if err := os.MkdirAll(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		st, n := runSplit(c, nil)
		if !probedInFull(n) || st.cacheNote == "" {
			t.Errorf("D7 %v note %q", n.progCalls, st.cacheNote)
		}
		allBuilt(&st)
		if !st.report(nil, "").Probe()[backend.TierCgroup] {
			t.Error("a cache that cannot be written took the answer away")
		}
	})
	t.Run("a corrupt machine half beside a good process half", func(t *testing.T) {
		c, k := splitCache(t)
		runSplit(c, nil)
		if err := os.WriteFile(machineFile(c, *k), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, n := runSplit(c, nil); !probedInFull(n) {
			t.Errorf("D7 %v", n.progCalls)
		}
		if _, n := runSplit(c, nil); !readBoth(n) {
			t.Error("the answer was not rewritten")
		}
	})
}

// TestSplitFaultedPlaneCompletesTheMachineHalf: a plane probe that faulted keeps the machine half's tracing rows
// without its plane answer; a run that reads it answers the plane alone, completes the half under the same nonce, and
// the process halves built on it stay in use.
func TestSplitFaultedPlaneCompletesTheMachineHalf(t *testing.T) {
	c, k := splitCache(t)
	faulted := func(ch *checks) {
		ch.plane = func(_ bool, _ int, _, pin string, _ bool) (*PlaneState, []HookResult) {
			p := passingPlane(pin)
			p.Modes[0].Faulted = true
			return p, passingPlaneRows()
		}
	}
	runSplit(c, faulted)
	m, _, ok := c.loadMachine(k.machine())
	if !ok || m.Plane != nil || m.PlaneRows != nil {
		t.Fatalf("a faulted plane was kept: %+v, %v", m.Plane != nil, ok)
	}
	st, n := runSplit(c, nil)
	if len(n.progCalls) != 0 || n.plane != 1 || st.cached == nil {
		t.Fatalf("the plane was not answered alone: D7 %v plane %d", n.progCalls, n.plane)
	}
	m2, _, ok := c.loadMachine(k.machine())
	if !ok || m2.Plane == nil || m2.Nonce != m.Nonce {
		t.Fatalf("the half was not completed under its nonce: %v %v", ok, m2.Nonce == m.Nonce)
	}
	if _, n := runSplit(c, nil); !readBoth(n) {
		t.Errorf("the completed answer was not read: D7 %v plane %d", n.progCalls, n.plane)
	}
}

// TestSplitPlaneThatDoesNotAnswerThePinProbesInFull: a machine half whose plane answers another bpf.plane pin is no
// answer for this run, as an entry was not.
func TestSplitPlaneThatDoesNotAnswerThePinProbesInFull(t *testing.T) {
	c, _ := splitCache(t)
	runSplit(c, func(ch *checks) {
		ch.plane = func(_ bool, _ int, _, pin string, _ bool) (*PlaneState, []HookResult) {
			p := passingPlane(pin)
			p.Modes = p.Modes[:1] // only lsm probed
			selectPlane(p)
			return p, passingPlaneRows()
		}
	})
	n := &calls{}
	st := scope{reach: backend.TierCgroup, root: true, checks: splitChecks(n), cache: c, planePin: "fmod_ret"}.run(context.Background())
	if len(n.progCalls) == 0 || len(n.progCalls[0]) != len(tierHooks(backend.TierCgroup)) || n.plane != 1 || st.cached != nil {
		t.Errorf("D7 %v plane %d", n.progCalls, n.plane)
	}
}

// TestDoctorKeepsTheMachineHalfAndOnlyWhatItProbed: a root doctor keeps the machine half, never reads it, and keeps
// only what it probed itself: tracing rows that passed and the plane, not the cgroup rows (whose attach is the
// asker's place), not capture's rows; a row that failed, or a plane that did not run, keeps nothing and removes what
// was kept.
func TestDoctorKeepsTheMachineHalfAndOnlyWhatItProbed(t *testing.T) {
	doctorState := func(c *runCache, edit func(*checks)) probeState {
		n := &calls{}
		ch := splitChecks(n)
		if edit != nil {
			edit(&ch)
		}
		return scope{root: true, checks: ch, publish: c}.run(context.Background())
	}
	t.Run("what it keeps", func(t *testing.T) {
		c, k := splitCache(t)
		// An answer another process kept: doctor replaces it without looking at it.
		if err := os.MkdirAll(filepath.Join(c.base, "run", "tego"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(machineFile(c, *k), []byte("an answer doctor never reads"), 0o600); err != nil {
			t.Fatal(err)
		}
		doctorState(c, nil).publishMachine(c, 1000)
		m, _, ok := c.loadMachine(k.machine())
		if !ok || m.Writer.Cmd != "doctor" || m.Writer.UID != 1000 || m.Plane == nil || len(m.Plane.Modes) != len(bpfobj.PlaneModes) {
			t.Fatalf("the half doctor kept: %+v %v", m.Writer, ok)
		}
		if len(m.Hooks) != len(machineHooks()) {
			t.Errorf("rows kept: %d, want the %d tracing rows", len(m.Hooks), len(machineHooks()))
		}
		for _, r := range m.Hooks {
			if r.Capture || r.Plane != "" {
				t.Errorf("a row doctor did not vouch for the machine with: %+v", r)
			}
		}
		if _, err := os.Stat(processFile(c, *k)); !os.IsNotExist(err) {
			t.Errorf("doctor kept a process half: %v", err)
		}
		// A run reads it: the machine half is in use and the run probes its own place.
		if _, n := runSplit(c, nil); !probedProcessHalf(n) {
			t.Errorf("a run after doctor: D7 %v plane %d", n.progCalls, n.plane)
		}
	})
	t.Run("a row that failed keeps nothing and removes what was kept", func(t *testing.T) {
		c, k := splitCache(t)
		doctorState(c, nil).publishMachine(c, 1000)
		bad := doctorState(c, func(ch *checks) {
			inner := ch.programs
			ch.programs = func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult) {
				_, rows := inner(root, uid, kernel, tier, capture)
				rows[0].Loaded, rows[0].Attached = false, false // a tracing row (fexit/security_file_open)
				return programsVerdict(rows), rows
			}
		})
		bad.publishMachine(c, 1000)
		if _, err := os.Stat(machineFile(c, *k)); !os.IsNotExist(err) {
			t.Errorf("a doctor that saw a tracing row fail left the half: %v", err)
		}
	})
	t.Run("a cgroup row that failed does not stop the machine half", func(t *testing.T) {
		c, k := splitCache(t)
		cg := cgroupHooks()[0].Name
		st := doctorState(c, func(ch *checks) {
			inner := ch.programs
			ch.programs = func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult) {
				_, rows := inner(root, uid, kernel, tier, capture)
				for i := range rows {
					if rows[i].Hook == cg {
						rows[i].Attached = false
					}
				}
				return programsVerdict(rows), rows
			}
		})
		st.publishMachine(c, 1000)
		if _, _, ok := c.loadMachine(k.machine()); !ok {
			t.Error("the half says nothing of the cgroup rows, and a failed one is the asker's place")
		}
	})
	t.Run("not root, a run's scope, a plane that did not run, or a process that shares nothing", func(t *testing.T) {
		for name, mutate := range map[string]func(*probeState, *runCache){
			"not root":      func(st *probeState, _ *runCache) { st.root = false },
			"a run's scope": func(st *probeState, _ *runCache) { st.reach = backend.TierCgroup },
			"no plane":      func(st *probeState, _ *runCache) { st.plane = nil },
			"namespace":     func(st *probeState, _ *runCache) { st.rootTierWhy = "not the initial pid namespace" },
			"no full caps":  func(_ *probeState, c *runCache) { c.gate = func(runCacheKey) bool { return false } },
			"unreadable key": func(_ *probeState, c *runCache) {
				c.key = func(string, int) (runCacheKey, bool) { return runCacheKey{}, false }
			},
			"skipped plane":   func(st *probeState, _ *runCache) { p := *st.plane; p.Skipped = true; st.plane = &p },
			"unrelated state": func(*probeState, *runCache) {},
		} {
			c, k := splitCache(t)
			st := doctorState(c, nil)
			mutate(&st, c)
			st.publishMachine(c, 1000)
			_, err := os.Stat(machineFile(c, *k))
			if kept := err == nil; kept != (name == "unrelated state") {
				t.Errorf("%s: kept=%v", name, kept)
			}
		}
	})
}

// TestMachineAnswerLine: doctor's one line says whether the machine answer is there, how old it is and who kept it.
func TestMachineAnswerLine(t *testing.T) {
	for name, tc := range map[string]struct {
		a    MachineAnswer
		want []string
	}{
		"not root":   {MachineAnswer{Why: "only root reads /run/tego"}, []string{"only root reads"}},
		"not shared": {MachineAnswer{Readable: true, Why: "this process does not hold every capability"}, []string{"not shared", "every capability"}},
		"none":       {MachineAnswer{Readable: true, Shared: true, Why: "none kept for this boot"}, []string{"none kept", "tego machine check as root"}},
		"run":        {MachineAnswer{Readable: true, Shared: true, Present: true, AgeSeconds: 134, Writer: "run", WriterUID: 1000, WriterPID: 4242}, []string{"2m14s ago", "tego run", "uid 1000", "pid 4242"}},
		"doctor":     {MachineAnswer{Readable: true, Shared: true, Present: true, AgeSeconds: 5, Writer: "doctor"}, []string{"5s ago", "tego machine check"}},
	} {
		line := tc.a.Line()
		if strings.Contains(line, "\n") {
			t.Errorf("%s: %q is not one line", name, line)
		}
		for _, w := range tc.want {
			if !strings.Contains(line, w) {
				t.Errorf("%s: %q lacks %q", name, line, w)
			}
		}
	}
	// A real read through the cache: as root, absent and then present with the writer's name; unprivileged, refused with
	// the reason (only root reads /run/tego).
	c, _ := splitCache(t)
	if os.Geteuid() != 0 || !config.InitNSRoot() {
		if a := readMachineAnswer(c, "6.17.0-test", 1000); a.Readable || a.Why == "" {
			t.Errorf("an unprivileged read: %+v", a)
		}
		return
	}
	if a := readMachineAnswer(c, "6.17.0-test", 1000); !a.Readable || !a.Shared || a.Present || a.Why == "" {
		t.Errorf("no answer kept yet: %+v", a)
	}
	runSplit(c, nil)
	if a := readMachineAnswer(c, "6.17.0-test", 1000); !a.Present || a.Writer != "run" || a.WriterPID != os.Getpid() {
		t.Errorf("the answer a run kept: %+v", a)
	}
}

// TestBinaryDigestIsContentAndMemoIsNotAuthority: the digest names an executable by its bytes (a copy at another inode
// shares it, another content does not), the memo on disk is read back only while the file's size, modification time and
// status-change time still match, and a memo that cannot be trusted is hashed over again.
func TestBinaryDigestIsContentAndMemoIsNotAuthority(t *testing.T) {
	c, _ := testCache(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "tego")
	if err := os.WriteFile(exe, []byte("first build of the binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	d1, err := c.binaryDigest(exe)
	if err != nil || !strings.HasPrefix(d1, binaryDigestPrefix) || !validDigestHex(strings.TrimPrefix(d1, binaryDigestPrefix)) {
		t.Fatalf("digest %q, %v", d1, err)
	}
	memos, _ := filepath.Glob(filepath.Join(c.base, "run", "tego", "bin-*.json"))
	if len(memos) != 1 {
		t.Fatalf("memos: %v", memos)
	}
	if fi, _ := os.Stat(memos[0]); fi.Mode().Perm() != 0o600 {
		t.Errorf("memo mode %v", fi.Mode().Perm())
	}
	// A copy of the same bytes at another inode is the same binary; other bytes are not.
	cp := filepath.Join(dir, "copy")
	if err := os.WriteFile(cp, []byte("first build of the binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if d, err := c.binaryDigest(cp); err != nil || d != d1 {
		t.Errorf("a copy digests as %q, %v; want %q", d, err, d1)
	}
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("second build of the binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if d, err := c.binaryDigest(other); err != nil || d == d1 {
		t.Errorf("other bytes digest as %q, %v", d, err)
	}
	// The memo is used while it matches: a memo naming another digest for the same inode, size and times is believed,
	// which is why only root may write it (readFile's discipline) and why it is no authority beyond correctness.
	var m binaryMemo
	b, _ := os.ReadFile(memos[0])
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m.SHA256 = strings.Repeat("a", 64)
	b, _ = json.Marshal(m)
	if err := os.WriteFile(memos[0], b, 0o600); err != nil {
		t.Fatal(err)
	}
	if d, _ := c.binaryDigest(exe); d != binaryDigestPrefix+strings.Repeat("a", 64) {
		t.Errorf("the memo was not read back: %q", d)
	}
	// A rewrite of the file in place with the same size and the same modification time (the user's attempt to keep the
	// memo) moves the status-change time, which a user cannot set: the memo no longer matches and the bytes are hashed.
	st, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(exe, []byte("hacked build of the binary!"[:len("first build of the binary")]), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(exe, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	d2, err := c.binaryDigest(exe)
	if err != nil || d2 == d1 || d2 == binaryDigestPrefix+strings.Repeat("a", 64) {
		t.Errorf("a rewritten file digests as %q, %v", d2, err)
	}
	// A memo that is not root's, or not alone, or not of this inode, is not read.
	if err := os.WriteFile(memos[0], b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(memos[0], 0o644); err != nil {
		t.Fatal(err)
	}
	if d, _ := c.binaryDigest(exe); d == binaryDigestPrefix+strings.Repeat("a", 64) {
		t.Error("a memo others may read was believed")
	}
	// The process's own digest is computed once and the key carries it.
	if d, err := c.ownBinaryDigest(); err != nil || !strings.HasPrefix(d, binaryDigestPrefix) {
		t.Errorf("own digest %q, %v", d, err)
	}
}

// TestReadLivepatches reads the livepatch directory as the key needs it.
func TestReadLivepatches(t *testing.T) {
	dir := t.TempDir()
	if got, err := readLivepatches(filepath.Join(dir, "none")); err != nil || got != "" {
		t.Errorf("no directory: %q, %v", got, err)
	}
	if got, err := readLivepatches(dir); err != nil || got != "" {
		t.Errorf("empty directory: %q, %v", got, err)
	}
	for name, st := range map[string][2]string{"patch_b": {"1", "0"}, "patch_a": {"0", "1"}} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		for i, f := range []string{"enabled", "transition"} {
			if err := os.WriteFile(filepath.Join(dir, name, f), []byte(st[i]+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, err := readLivepatches(dir); err != nil || got != "patch_a:0:1,patch_b:1:0" {
		t.Errorf("two patches: %q, %v", got, err)
	}
	// A state that changes is another key.
	if err := os.WriteFile(filepath.Join(dir, "patch_b", "enabled"), []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := readLivepatches(dir); got != "patch_a:0:1,patch_b:0:0" {
		t.Errorf("a disabled patch: %q", got)
	}
}

// TestMachineKeyReadsTheSysctlsAndTheBinaryContent: the key a real machine gives holds the content digest and the
// sysctls it names, or the key is not read at all.
func TestMachineKeyReadsTheSysctlsAndTheBinaryContent(t *testing.T) {
	rel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Skip("no /proc")
	}
	k, ok := machineRunCacheKey(defaultRunCache(), strings.TrimSpace(string(rel)), os.Getuid())
	if !ok {
		if !bpfobj.Available() {
			t.Skip("no bpf_hash in a build without the objects, so there is no machine key to read")
		}
		if _, err := os.ReadFile(jitHardenPath); os.IsPermission(err) {
			t.Skip("bpf_jit_harden is readable by root only (mode 0600), so an unprivileged process has no machine key to read")
		}
		t.Skip("this process's key cannot be read here (a seccomp filter?)")
	}
	if !strings.HasPrefix(k.Binary, binaryDigestPrefix) || !validDigestHex(strings.TrimPrefix(k.Binary, binaryDigestPrefix)) {
		t.Errorf("binary %q", k.Binary)
	}
	for path, got := range map[string]string{jitEnablePath: k.JITEnable, jitHardenPath: k.JITHarden, ftraceEnabledPath: k.Ftrace} {
		want := ""
		if b, err := os.ReadFile(path); err == nil {
			want = strings.TrimSpace(string(b))
		}
		if got != want {
			t.Errorf("%s: key holds %q, the file %q", path, got, want)
		}
	}
	if k.Version != runCacheVersion {
		t.Errorf("version %d", k.Version)
	}
	if _, err := os.Stat("/proc/self/exe"); err != nil {
		t.Fatal(err)
	}
}

// TestSplitUnreadableKeyOrFilterMeansNoCache: a key that cannot be read (D1's usual: an unreadable boot id, a seccomp
// filter) is no cache at all: the run probes in full and keeps nothing.
func TestSplitUnreadableKeyOrFilterMeansNoCache(t *testing.T) {
	c, _ := splitCache(t)
	c.key = func(string, int) (runCacheKey, bool) { return runCacheKey{}, false }
	st, n := runSplit(c, nil)
	if !probedInFull(n) || st.cached != nil {
		t.Errorf("D7 %v", n.progCalls)
	}
	if _, err := os.Stat(filepath.Join(c.base, "run", "tego")); !os.IsNotExist(err) {
		t.Errorf("a run with no key wrote the cache: %v", err)
	}
}

// TestSplitNeverUsesTheCacheWhereRootTiersAreRefused: a process that is not root of the host, or whose process-id
// namespace is not the initial one, neither reads the halves nor writes them, whatever its key says: the kept answer is
// untouched, and where the namespace is the cause no program is loaded, because no root tier is offered to it.
func TestSplitNeverUsesTheCacheWhereRootTiersAreRefused(t *testing.T) {
	for name, edit := range map[string]func(*scope, *checks){
		"a private process-id namespace": func(_ *scope, ch *checks) {
			ch.pidNamespace = func() (uint64, error) { return initialPIDNamespace + 1, nil }
		},
		"an unreadable process-id namespace": func(_ *scope, ch *checks) {
			ch.pidNamespace = func() (uint64, error) { return 0, os.ErrPermission }
		},
		"not root":       func(s *scope, _ *checks) { s.root = false },
		"reach landlock": func(s *scope, _ *checks) { s.reach = backend.TierLandlock },
	} {
		t.Run(name, func(t *testing.T) {
			c, k := splitCache(t)
			runSplit(c, nil)
			m0, err := os.ReadFile(machineFile(c, *k))
			if err != nil {
				t.Fatal(err)
			}
			n := &calls{}
			ch := splitChecks(n)
			s := scope{reach: backend.TierCgroup, root: true, checks: ch, cache: c}
			edit(&s, &ch)
			s.checks = ch
			st := s.run(context.Background())
			if st.cached != nil || n.proof != 0 {
				t.Errorf("the run read the cache: cached=%v proofs %d", st.cached != nil, n.proof)
			}
			// Where root tiers are refused no program is loaded at all.
			if strings.Contains(name, "process-id") && (len(n.progCalls) != 0 || n.plane != 0) {
				t.Errorf("the run probed D7 (%v) or the plane (%d) where root tiers are refused", n.progCalls, n.plane)
			}
			if m1, err := os.ReadFile(machineFile(c, *k)); err != nil || !bytes.Equal(m0, m1) {
				t.Errorf("the machine half changed: %v", err)
			}
		})
	}
}
