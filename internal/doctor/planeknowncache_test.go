// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"os"
	"strings"
	"testing"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
)

// matchedKnown is today's table with every cell answered as it must be.
func matchedKnown() []PlaneKnownAnswer {
	cells := planeKnownCells()
	for i := range cells {
		cells[i].Got, cells[i].GotCounts = cells[i].Want, cells[i].WantCounts
	}
	return cells
}

// TestPlaneKnownCacheKeepsOnlyAFullMatch is R21's known answers kept per boot (planeknowncache.go): a mode whose
// every cell matched is read back under its own key, mode and build; a mode with a cell that differs is not kept and
// removes what was; another key, mode or build reads nothing; and a probe with a flipped cell neither reads nor keeps.
func TestPlaneKnownCacheKeepsOnlyAFullMatch(t *testing.T) {
	c, _ := testCache(t)
	k := testKey()
	p := planeKnownCache{cache: c, key: k, ok: true}
	const o = bpfobj.ObjectPlaneRdonly
	if _, _, ok := p.load(bpfobj.PlaneLSM, o); ok {
		t.Fatal("an empty cache answered")
	}
	pin := &PlaneExecPinCell{OK: true}
	p.store(bpfobj.PlaneLSM, o, matchedKnown(), pin)
	got, gotPin, ok := p.load(bpfobj.PlaneLSM, o)
	if !ok || len(got) != len(planeKnownCells()) || gotPin == nil || *gotPin != *pin {
		t.Fatalf("a kept full match read back %v, %+v, %v", got, gotPin, ok)
	}
	if _, _, ok := p.load(bpfobj.PlaneFmodRet, o); ok {
		t.Error("another mode read lsm's answers")
	}
	if _, _, ok := p.load(bpfobj.PlaneLSM, bpfobj.ObjectPlaneProbe); ok {
		t.Error("another build read this build's answers")
	}
	other := k
	other.BootID = "another boot"
	if _, _, ok := (planeKnownCache{cache: c, key: other, ok: true}).load(bpfobj.PlaneLSM, o); ok {
		t.Error("another boot's key read this boot's answers")
	}

	planeKnownFlip = "stale-row"
	if _, _, ok := p.load(bpfobj.PlaneLSM, o); ok {
		t.Error("a probe with a flipped cell read kept answers")
	}
	planeKnownFlip = ""

	// ADR 0048 (7): a failed exec pin cell is kept with its detail (pins off for the boot), and answers kept with no
	// cell's answer (a cell that could not run) are none.
	off := &PlaneExecPinCell{Detail: "answer 3 (covered vector differs): ran, want killed"}
	p.store(bpfobj.PlaneLSM, o, matchedKnown(), off)
	if _, gotPin, ok := p.load(bpfobj.PlaneLSM, o); !ok || gotPin == nil || *gotPin != *off {
		t.Errorf("a failed exec pin cell read back %+v, %v", gotPin, ok)
	}
	p.store(bpfobj.PlaneLSM, o, matchedKnown(), nil)
	if _, _, ok := p.load(bpfobj.PlaneLSM, o); ok {
		t.Error("answers kept without the exec pin cell's answer read back")
	}

	bad := matchedKnown()
	bad[2].GotCounts = PlaneCountDelta{}
	p.store(bpfobj.PlaneLSM, o, matchedKnown(), pin)
	p.store(bpfobj.PlaneLSM, o, bad, pin)
	if _, _, ok := p.load(bpfobj.PlaneLSM, o); ok {
		t.Error("a mode with a cell that differs still reads kept answers")
	}
	if _, err := os.Stat(c.base + "/run/tego/" + p.name(bpfobj.PlaneLSM, o)); !os.IsNotExist(err) {
		t.Errorf("a differing answer left the kept file: %v", err)
	}
	if (planeKnownCache{cache: c, key: k}).name(bpfobj.PlaneLSM, o) == "" {
		t.Error("no name")
	}
}

// TestKnownAnswersKeyedOnMachineHalf: the known answers are the kernel's, so a process that shares the machine half
// keeps and reads them under the machine projection of its key: another terminal's cgroup, another uid and another
// label read the answers the first kept; a machine field that differs, or a process that shares nothing (another
// capability set), does not. A process that shares nothing keeps them under its whole key, as before the split.
func TestKnownAnswersKeyedOnMachineHalf(t *testing.T) {
	c, k := splitCache(t)
	const o = bpfobj.ObjectPlaneRdonly
	pin := &PlaneExecPinCell{OK: true}
	planeKnownCacheOn(c, "6.17.0-test", 1000).store(bpfobj.PlaneLSM, o, matchedKnown(), pin)
	for name, edit := range map[string]func(*runCacheKey){
		"another cgroup": func(k *runCacheKey) { k.Process.Cgroup = "0::/system.slice/other.service" },
		"another uid":    func(k *runCacheKey) { k.Process.UID = 1001 },
		"another label":  func(k *runCacheKey) { k.Process.Labels = []string{"current=other"} },
	} {
		other := *k
		edit(&other)
		c.key = func(string, int) (runCacheKey, bool) { return other, true }
		if _, _, ok := planeKnownCacheOn(c, "6.17.0-test", 1000).load(bpfobj.PlaneLSM, o); !ok {
			t.Errorf("%s did not read the answers the first process kept", name)
		}
	}
	for name, edit := range map[string]func(*runCacheKey){
		"another boot":       func(k *runCacheKey) { k.BootID = "another" },
		"another sysctl":     func(k *runCacheKey) { k.JITHarden = "2" },
		"another binary":     func(k *runCacheKey) { k.Binary = "sha256:" + strings.Repeat("1", 64) },
		"another namespace":  func(k *runCacheKey) { k.Process.MountNS = "4:4026532200" },
		"another capability": func(k *runCacheKey) { k.Process.CapEff = "0000013fffdfefff" },
	} {
		other := *k
		edit(&other)
		c.key = func(string, int) (runCacheKey, bool) { return other, true }
		if _, _, ok := planeKnownCacheOn(c, "6.17.0-test", 1000).load(bpfobj.PlaneLSM, o); ok {
			t.Errorf("%s read the first process's answers", name)
		}
	}
	// A process that shares nothing keeps them under its whole key, and a process with another cgroup does not read them.
	weak := *k
	weak.Process.CapEff = "0000013fffdfefff"
	c.key = func(string, int) (runCacheKey, bool) { return weak, true }
	planeKnownCacheOn(c, "6.17.0-test", 1000).store(bpfobj.PlaneLSM, o, matchedKnown(), pin)
	weak.Process.Cgroup = "0::/system.slice/other.service"
	if _, _, ok := planeKnownCacheOn(c, "6.17.0-test", 1000).load(bpfobj.PlaneLSM, o); ok {
		t.Error("a process that shares nothing read answers kept by one in another cgroup")
	}
}
