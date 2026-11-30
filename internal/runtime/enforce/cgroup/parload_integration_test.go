// SPDX-License-Identifier: Apache-2.0

//go:build integration && tegobpf

package cgroup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	ebpfbindings "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// These tests run the loader of parload.go against the running kernel, as root, with the compiled objects. They
// are what parload.go's header claims, each against the kernel and none against a double: the same kernel state as a
// sequential load, a failure undone, and a seam. The root suites run them on every kernel of the matrix
// (test/vm/root-must-pass.txt holds all but the benchmark to a pass), and a guest row measures the rest. Whether the kernel's verifier runs two loads at once is not asserted
// here, only measured (TestIntegrationParallelLoadBenchmark): that is the one thing a kernel could differ in.

// breakProgram makes name's program one the verifier refuses at once: a body with no exit. The program keeps its
// type and attach target, so the failure is the kernel's, where a real program's would be.
func breakProgram(spec *ebpf.CollectionSpec, name string) {
	spec.Programs[name].Instructions = asm.Instructions{asm.Mov.Imm(asm.R0, 0)}
}

// loaderPins makes a pin directory of the test's own on the bpf filesystem and removes whatever is pinned in it at
// the end.
func loaderPins(t *testing.T, tag string) string {
	t.Helper()
	dir := filepath.Join(DefaultBPFFS, fmt.Sprintf("tego-it-par-%s-%d", tag, os.Getpid()))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("cannot make a pin directory on %s: %v", DefaultBPFFS, err)
	}
	t.Cleanup(func() {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
		_ = os.Remove(dir)
	})
	return dir
}

// traceProcSpec is the spec newBPFKernel loads trace_proc from on this kernel.
func traceProcSpec(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec, _, err := loadKernelSpec(ebpfbindings.ObjectTraceProc, false, nil)
	if err != nil {
		t.Fatalf("trace_proc's spec: %v", err)
	}
	return spec
}

func pinNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// ---- (1) the same kernel state -----------------------------------------------------------------------------------

type mapShape struct {
	Type                                  ebpf.MapType
	KeySize, ValueSize, MaxEntries, Flags uint32
}

type progShape struct {
	Type ebpf.ProgramType
	Tag  string
}

// collInventory is what one collection of a build holds. Each program's used maps are told by what they ARE, never by the
// kernel's 15-byte name (the plane has maps whose names collide there): "maps/<pin name>" for a map pinned under the
// build's maps directory, "plane/<pin name>" for one pinned under the plane's, "own/<name>" for a map the collection
// made for itself (a data section, task storage). A used map that is none of those is a private copy.
type collInventory struct {
	progs map[string]progShape
	// used maps a program to the sorted labels of the maps it reads.
	used map[string][]string
	// rodata is each read-only data section's bytes.
	rodata map[string]string
}

// inventory is the build's kernel state as a test can compare two builds' of it: names, never ids, except where an id
// says which map a program reads.
type inventory struct {
	maps    map[string]mapShape // by pin path relative to the build's directory
	pins    []string            // every pinned name, relative, run directories left out
	colls   map[string]collInventory
	shared  []string // the host-wide links, in the order they were attached
	planeLn []string // the plane's links, in the order they were attached
}

func relPins(t *testing.T, base, hash string) []string {
	t.Helper()
	var out []string
	walk := func(root string) {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(base, path)
			rel = strings.ReplaceAll(rel, hash, "H")
			if strings.Contains(rel, "run-") {
				return filepath.SkipDir
			}
			if !d.IsDir() {
				out = append(out, rel)
			}
			return nil
		})
	}
	walk(filepath.Join(base, hash))
	entries, _ := os.ReadDir(base)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), hash+"-") {
			walk(filepath.Join(base, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// pinnedMaps is the id of every map pinned under dir, labelled prefix/<pin name>, with each map's shape.
func pinnedMaps(t *testing.T, dir, prefix string, into map[ebpf.MapID]string, shapes map[string]mapShape) {
	t.Helper()
	for _, name := range pinNames(t, dir) {
		m, err := ebpf.LoadPinnedMap(filepath.Join(dir, name), nil)
		if err != nil {
			t.Fatalf("pinned map %s/%s: %v", prefix, name, err)
		}
		info, err := m.Info()
		if err != nil {
			t.Fatal(err)
		}
		id, ok := info.ID()
		if !ok {
			t.Fatalf("pinned map %s/%s has no id", prefix, name)
		}
		into[id] = prefix + "/" + name
		shapes[prefix+"/"+name] = mapShape{m.Type(), m.KeySize(), m.ValueSize(), m.MaxEntries(), m.Flags()}
		_ = m.Close()
	}
}

// collectionInventory reads one collection's programs and what they read. Every map id a program reads must be the id
// of a map pinned in this build (pinned) or one of the collection's own unpinned maps: that is the one proof that no
// program was loaded over a private copy of a map, which the same ids under another name could not give.
func collectionInventory(t *testing.T, label string, coll *ebpf.Collection, pinned map[ebpf.MapID]string) collInventory {
	t.Helper()
	ci := collInventory{progs: map[string]progShape{}, used: map[string][]string{}, rodata: map[string]string{}}
	own := map[ebpf.MapID]string{}
	for name, m := range coll.Maps {
		info, err := m.Info()
		if err != nil {
			t.Fatalf("%s: map %s: %v", label, name, err)
		}
		if id, ok := info.ID(); ok {
			if want, isPinned := pinned[id]; isPinned {
				if !strings.HasSuffix(want, "/"+name) {
					t.Errorf("%s: the collection's map %s is the pinned map %s", label, name, want)
				}
				continue
			}
			own[id] = "own/" + name
		}
	}
	for name, p := range coll.Programs {
		info, err := p.Info()
		if err != nil {
			t.Fatalf("%s: program %s: %v", label, name, err)
		}
		ci.progs[name] = progShape{Type: p.Type(), Tag: info.Tag}
		ids, ok := info.MapIDs()
		if !ok {
			t.Fatalf("%s: program %s: the kernel did not say which maps it reads", label, name)
		}
		var labels []string
		for _, id := range ids {
			switch {
			case pinned[id] != "":
				labels = append(labels, pinned[id])
			case own[id] != "":
				labels = append(labels, own[id])
			default:
				t.Errorf("%s: program %s reads map id %d, which no pin of this build holds and the collection did not make: "+
					"it was loaded over a private copy", label, name, id)
				labels = append(labels, fmt.Sprintf("stray/%d", id))
			}
		}
		slices.Sort(labels)
		ci.used[name] = labels
	}
	for name, m := range coll.Maps {
		if !strings.HasPrefix(name, ".rodata") {
			continue
		}
		buf := make([]byte, m.ValueSize())
		if err := m.Lookup(uint32(0), &buf); err != nil {
			t.Fatalf("%s: read %s: %v", label, name, err)
		}
		ci.rodata[name] = string(buf)
	}
	return ci
}

func inventoryOf(t *testing.T, h *Handle) inventory {
	t.Helper()
	k := h.kern.(*bpfKernel)
	inv := inventory{maps: map[string]mapShape{}, colls: map[string]collInventory{}}
	inv.pins = relPins(t, filepath.Dir(h.pins.Root), h.hash)
	pinned := map[ebpf.MapID]string{}
	pinnedMaps(t, h.pins.Maps, "maps", pinned, inv.maps)
	for _, p := range k.planes {
		pinnedMaps(t, p.layout.Maps, "plane", pinned, inv.maps)
	}
	for i, coll := range k.colls {
		label := fmt.Sprintf("tier2-%d", i)
		inv.colls[label] = collectionInventory(t, label, coll, pinned)
	}
	for _, p := range k.planes {
		inv.colls["plane"] = collectionInventory(t, "plane", p.coll, pinned)
		for _, l := range p.links {
			inv.planeLn = append(inv.planeLn, filepath.Base(l.pin))
		}
	}
	for _, l := range k.shared {
		inv.shared = append(inv.shared, filepath.Base(l.pin))
	}
	return inv
}

// planeChoice is the plane a prepared run decides in: none (the fanotify fallback), or a mode and the build for it.
type planeChoice struct {
	mode  ebpfbindings.PlaneMode
	build ebpfbindings.Object
}

func (p planeChoice) String() string {
	if p.mode == "" {
		return "no plane"
	}
	return string(p.mode)
}

// planeChoices are the plane modes this kernel runs: no plane, fmod_ret where there is a plane at all, and lsm where
// bpf is an active LSM.
func planeChoices(t *testing.T) []planeChoice {
	t.Helper()
	out := []planeChoice{{}}
	if !kernelHasFunc("bpf_loop") {
		return out
	}
	build := ebpfbindings.ObjectPlaneProbe
	if kernelHasFunc("bpf_rdonly_cast") {
		build = ebpfbindings.ObjectPlaneRdonly
	}
	out = append(out, planeChoice{ebpfbindings.PlaneFmodRet, build})
	if b, err := os.ReadFile("/sys/kernel/security/lsm"); err == nil && strings.Contains(","+string(b)+",", ",bpf,") {
		out = append(out, planeChoice{ebpfbindings.PlaneLSM, build})
	}
	return out
}

// parRuns numbers the test's runs, so no two of them make a cgroup of one name.
var parRuns atomic.Int64

// preparedRun is a Prepare against the real kernel under a build hash of the test's own.
type preparedRun struct {
	h       *Handle
	hash    string
	elapsed time.Duration
}

// launcher is a Prepare set up and not yet made: its cgroup and held paths are made on the test's goroutine, so that
// Prepare itself may run on another (a test may not call t.Fatal from there).
type launcher struct {
	b   *Backend
	rt  *agent.RuleTable
	run Run
}

// newLauncher sets up one run of build hash over the real kernel with workers loader threads and, when given, the plane
// and the spec edit. The build's pins are removed at the end of the test.
func newLauncher(t *testing.T, hash, run string, workers int, plane planeChoice, edit func(string, *ebpf.CollectionSpec),
	linger time.Duration) *launcher {
	t.Helper()
	opts := Options{Machine: machineLinger(linger), BPFFS: DefaultBPFFS, StateDir: pinState(t), Hash: hash, loadWorkers: workers,
		editSpec: edit, startTimer: func(string) error { return nil }}
	rt := &agent.RuleTable{Tier: backend.TierCgroup, Record: agent.RecordSummary}
	r := Run{ID: "t6-par-" + run}
	if plane.mode != "" {
		opts.Plane = PlaneSetup{Mode: plane.mode, Build: plane.build, RecheckAdmission: testPlaneAdmission}
		rt.Contract = &agent.Contract{}
		rows, err := decide.CompilePlane(rt)
		if err != nil {
			t.Fatal(err)
		}
		r.PlaneRows = rows
		opts.planeHeld = holdPaths(t, rows.Keyed...).held
	}
	t.Cleanup(func() {
		if pins, err := newPinLayout(DefaultBPFFS, hash); err == nil {
			_ = pins.remove()
		}
	})
	rel, id := runCgroup(t, fmt.Sprintf("par%s%d", run, parRuns.Add(1)))
	r.CgroupID, r.CgroupPath, r.CgroupMount, r.Agent = id, rel, "/sys/fs/cgroup", "a"
	return &launcher{b: New(opts), rt: rt, run: r}
}

// prepare makes the Prepare, on whichever goroutine calls it.
func (l *launcher) prepare() (*preparedRun, error) {
	start := time.Now()
	h, err := l.b.Prepare(context.Background(), l.rt, l.run)
	elapsed := time.Since(start)
	if err != nil {
		return nil, err
	}
	return &preparedRun{h: h, hash: h.hash, elapsed: elapsed}, nil
}

// prepareReal Prepares one run of build hash over the real kernel, closed at the end of the test. A linger of an hour
// keeps the build's pins across a Close, as the adoption tests need. A failed Prepare returns its error with no run.
func prepareReal(t *testing.T, hash, run string, workers int, plane planeChoice, edit func(string, *ebpf.CollectionSpec),
	linger time.Duration) (*preparedRun, error) {
	t.Helper()
	r, err := newLauncher(t, hash, run, workers, plane, edit, linger).prepare()
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = r.h.Close() })
	return r, nil
}

func diffInventories(t *testing.T, label string, seq, par inventory) {
	t.Helper()
	if fmt.Sprint(seq.pins) != fmt.Sprint(par.pins) {
		t.Errorf("%s: pinned names differ\n sequential: %v\n parallel:   %v", label, seq.pins, par.pins)
	}
	for name, want := range seq.maps {
		if got, ok := par.maps[name]; !ok || got != want {
			t.Errorf("%s: map %s is %+v in parallel, %+v sequentially", label, name, got, want)
		}
	}
	if len(seq.maps) != len(par.maps) {
		t.Errorf("%s: %d pinned maps in parallel, %d sequentially", label, len(par.maps), len(seq.maps))
	}
	if !slices.Equal(seq.shared, par.shared) {
		t.Errorf("%s: host-wide links attached in another order\n sequential: %v\n parallel:   %v", label, seq.shared, par.shared)
	}
	if !slices.Equal(seq.planeLn, par.planeLn) {
		t.Errorf("%s: the plane's links attached in another order\n sequential: %v\n parallel:   %v", label, seq.planeLn, par.planeLn)
	}
	for cname, want := range seq.colls {
		got, ok := par.colls[cname]
		if !ok {
			t.Errorf("%s: parallel has no collection %s", label, cname)
			continue
		}
		if len(got.progs) != len(want.progs) {
			t.Errorf("%s/%s: %d programs in parallel, %d sequentially", label, cname, len(got.progs), len(want.progs))
		}
		for name, ws := range want.progs {
			if gs, ok := got.progs[name]; !ok || gs != ws {
				t.Errorf("%s/%s: program %s is %+v in parallel, %+v sequentially", label, cname, name, gs, ws)
			}
		}
		for name, labels := range want.used {
			if !slices.Equal(got.used[name], labels) {
				t.Errorf("%s/%s: program %s reads %v in parallel, %v sequentially", label, cname, name, got.used[name], labels)
			}
		}
		for name, bytes := range want.rodata {
			if got.rodata[name] != bytes {
				t.Errorf("%s/%s: %s differs between the loads", label, cname, name)
			}
		}
	}
}

// TestIntegrationParallelLoadEqualsSequential prepares one run under a build loaded sequentially and one under a
// build loaded on four threads, in each plane mode this kernel runs, and compares what the kernel holds: the pinned
// names, each map's type, sizes and flags, each program's type and tag, each program's used maps by name with one id
// each (so no program was loaded over a private copy of a map), the read-only sections' bytes, and the order the
// links were attached in.
func TestIntegrationParallelLoadEqualsSequential(t *testing.T) {
	requireRealPrepare(t)
	logKernelBTFObjects(t)
	for _, plane := range planeChoices(t) {
		t.Run(plane.String(), func(t *testing.T) {
			pid := os.Getpid()
			seq, err := prepareReal(t, fmt.Sprintf("t6ps%d%09d", len(plane.mode), pid), "seq", 1, plane, nil, time.Hour)
			if err != nil {
				t.Fatalf("sequential Prepare: %v", err)
			}
			par, err := prepareReal(t, fmt.Sprintf("t6pp%d%09d", len(plane.mode), pid), "par", 4, plane, nil, time.Hour)
			if err != nil {
				t.Fatalf("parallel Prepare: %v", err)
			}
			t.Logf("%s: Prepare took %v sequentially and %v on 4 threads", plane, seq.elapsed, par.elapsed)
			diffInventories(t, plane.String(), inventoryOf(t, seq.h), inventoryOf(t, par.h))
			if k := par.h.kern.(*bpfKernel); k.loadThreads != 4 {
				t.Errorf("the parallel run's loader used %d threads", k.loadThreads)
			}
			if k := seq.h.kern.(*bpfKernel); k.loadThreads != 1 {
				t.Errorf("the sequential run's loader used %d threads", k.loadThreads)
			}
		})
	}
}

// TestIntegrationParallelBuildIsAdoptedBothWays: a build one mode loaded is adopted whole by a launcher of the other,
// which then runs the first launcher's programs and loads none (the same program ids).
func TestIntegrationParallelBuildIsAdoptedBothWays(t *testing.T) {
	requireRealPrepare(t)
	plane := planeChoice{}
	if cs := planeChoices(t); len(cs) > 1 {
		plane = cs[1]
	}
	for _, c := range []struct {
		name          string
		first, second int
	}{{"parallel then sequential", 4, 1}, {"sequential then parallel", 1, 4}} {
		t.Run(c.name, func(t *testing.T) {
			hash := fmt.Sprintf("t6pa%d%d%08d", c.first, c.second, os.Getpid())
			a, err := prepareReal(t, hash, "a", c.first, plane, nil, time.Hour)
			if err != nil {
				t.Fatalf("first Prepare: %v", err)
			}
			b, err := prepareReal(t, hash, "b", c.second, plane, nil, time.Hour)
			if err != nil {
				t.Fatalf("second Prepare: %v", err)
			}
			ids := func(r *preparedRun) map[string]ebpf.ProgramID {
				out := map[string]ebpf.ProgramID{}
				k := r.h.kern.(*bpfKernel)
				for name, p := range k.progs {
					info, err := p.Info()
					if err != nil {
						t.Fatal(err)
					}
					id, _ := info.ID()
					out[name] = id
				}
				for _, pl := range k.planes {
					for name, p := range pl.coll.Programs {
						info, err := p.Info()
						if err != nil {
							t.Fatal(err)
						}
						id, _ := info.ID()
						out["plane/"+name] = id
					}
				}
				return out
			}
			first, second := ids(a), ids(b)
			if len(first) == 0 || len(first) != len(second) {
				t.Fatalf("%d programs in the first run, %d in the second", len(first), len(second))
			}
			for name, id := range first {
				if second[name] != id {
					t.Errorf("%s: the second run holds program %d, the first %d: it loaded its own copy", name, second[name], id)
				}
			}
		})
	}
}

// TestIntegrationTwoColdLaunchersOfOneBuild starts two launchers of one build at the same moment on an empty kernel, in
// each pair of modes (parallel with parallel: the second waits for the first's loading lock and adopts; serial with
// serial: both load, as before; one of each), in every plane mode the kernel runs. Both Prepares must succeed. There is
// one build: one pin directory whose program pins name each program once. Every program of both launchers reads only maps
// pinned in that build or its own (no private copy). And when both have left, nothing of the build is left.
func TestIntegrationTwoColdLaunchersOfOneBuild(t *testing.T) {
	requireRealPrepare(t)
	for _, plane := range planeChoices(t) {
		for _, pair := range [][2]int{{4, 4}, {1, 1}, {4, 1}} {
			t.Run(fmt.Sprintf("%s/%d+%d", plane, pair[0], pair[1]), func(t *testing.T) {
				hash := fmt.Sprintf("t6p2%d%d%d%07d", len(plane.mode), pair[0], pair[1], os.Getpid())
				ls := [2]*launcher{
					newLauncher(t, hash, "x", pair[0], plane, nil, 0),
					newLauncher(t, hash, "y", pair[1], plane, nil, 0),
				}
				var runs [2]*preparedRun
				var errs [2]error
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i := range ls {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						runs[i], errs[i] = ls[i].prepare()
					}()
				}
				close(start)
				wg.Wait()
				for i, err := range errs {
					if err != nil {
						t.Fatalf("launcher %d (%d threads): %v", i, pair[i], err)
					}
				}
				defer func() {
					for _, r := range runs {
						_ = r.h.Close()
					}
				}()
				invs := [2]inventory{inventoryOf(t, runs[0].h), inventoryOf(t, runs[1].h)}
				// one build: the two see the same pins, and a program pin names one program
				if fmt.Sprint(invs[0].pins) != fmt.Sprint(invs[1].pins) {
					t.Errorf("the launchers see different pins\n x: %v\n y: %v", invs[0].pins, invs[1].pins)
				}
				seen := map[string]bool{}
				for _, pin := range invs[0].pins {
					if strings.Contains(pin, "progs/") && seen[pin] {
						t.Errorf("program pin %s appears twice", pin)
					}
					seen[pin] = true
				}
				adopted := true
				for name, p := range runs[0].h.kern.(*bpfKernel).progs {
					a, _ := p.Info()
					q := runs[1].h.kern.(*bpfKernel).progs[name]
					if q == nil {
						t.Errorf("launcher y holds no program %s", name)
						continue
					}
					b, _ := q.Info()
					ia, _ := a.ID()
					ib, _ := b.ID()
					adopted = adopted && ia == ib
				}
				t.Logf("%s %d+%d: both prepared (x %v, y %v); the second launcher ran the first's programs: %v",
					plane, pair[0], pair[1], runs[0].elapsed, runs[1].elapsed, adopted)
				for _, r := range runs {
					if err := r.h.Close(); err != nil {
						t.Errorf("close: %v", err)
					}
				}
				pins, err := newPinLayout(DefaultBPFFS, hash)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(pins.Root); err == nil {
					t.Errorf("both launchers left, and the build's pin directory %s is still there", pins.Root)
				}
				for _, m := range planeModes {
					if _, err := os.Stat(newPlaneLayout(pins, hash, m).Root); err == nil {
						t.Errorf("both launchers left, and the %s plane's pin directory is still there", m)
					}
				}
			})
		}
	}
}

// ---- (2) a failure is undone -------------------------------------------------------------------------------------

func traceProcNames(t *testing.T) []string {
	t.Helper()
	return loadableNames(traceProcSpec(t))
}

// TestIntegrationParallelLoadUndo breaks one program of trace_proc at a time, and each pair of neighbours, and loads
// on four threads: the load fails with the error a sequential load of that program gives (the lowest of a pair), no
// collection comes back, no descriptor is left, and what the failure leaves pinned is maps of the object and nothing
// else.
func TestIntegrationParallelLoadUndo(t *testing.T) {
	requireRealPrepare(t)
	names := traceProcNames(t)
	if len(names) < 3 {
		t.Fatalf("trace_proc has %d programs on this kernel, the cases need three", len(names))
	}
	declared := map[string]bool{}
	for name, m := range traceProcSpec(t).Maps {
		if m.Pinning == ebpf.PinByName {
			declared[name] = true
		}
	}
	load := func(t *testing.T, tag string, threads int, broken ...string) (*ebpf.Collection, string, error) {
		t.Helper()
		dir := loaderPins(t, tag)
		spec := traceProcSpec(t)
		for _, name := range broken {
			breakProgram(spec, name)
		}
		coll, err := loadCollection(context.Background(), objectLoad{spec: spec, threads: threads,
			opts:      ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: dir}, Programs: ebpfbindings.LoadOptions()},
			mapsPhase: "t.maps", progsPhase: "t.prog"})
		for _, pin := range pinNames(t, dir) {
			if !declared[pin] {
				t.Errorf("a failed load left %s pinned, which is no pinned map of trace_proc", pin)
			}
		}
		return coll, dir, err
	}
	t.Run("one program", func(t *testing.T) {
		for i, name := range names {
			t.Run(name, func(t *testing.T) {
				testutil.NoFDLeak(t)
				coll, _, err := load(t, fmt.Sprintf("one%d", i), 4, name)
				if err == nil || coll != nil {
					t.Fatalf("the load of a broken %s = %v, %v, want an error and no collection", name, coll, err)
				}
				if !strings.Contains(err.Error(), "program "+name+":") {
					t.Errorf("the error does not name the broken program %s: %v", name, err)
				}
				_, _, seqErr := load(t, fmt.Sprintf("seq%d", i), 1, name)
				if seqErr == nil || verifierTail(seqErr).Error() != verifierTail(err).Error() {
					t.Errorf("the sequential load's error differs\n sequential: %v\n parallel:   %v", seqErr, err)
				}
			})
		}
	})
	t.Run("two at once", func(t *testing.T) {
		for i := 0; i+1 < len(names); i++ {
			a, b := names[i], names[i+1]
			t.Run(a+"+"+b, func(t *testing.T) {
				testutil.NoFDLeak(t)
				coll, _, err := load(t, fmt.Sprintf("two%d", i), 4, a, b)
				if err == nil || coll != nil {
					t.Fatalf("the load of broken %s and %s = %v, %v", a, b, coll, err)
				}
				if !strings.Contains(err.Error(), "program "+a+":") {
					t.Errorf("the error is not the lower program %s's: %v", a, err)
				}
			})
		}
		t.Run("the first and the last", func(t *testing.T) {
			testutil.NoFDLeak(t)
			_, _, err := load(t, "ends", 4, names[0], names[len(names)-1])
			if err == nil || !strings.Contains(err.Error(), "program "+names[0]+":") {
				t.Errorf("the error is not the first program's: %v", err)
			}
		})
	})
	t.Run("a map that cannot be reused", func(t *testing.T) {
		testutil.NoFDLeak(t)
		dir := loaderPins(t, "map")
		spec := traceProcSpec(t)
		var victim string
		for name, m := range spec.Maps {
			if m.Pinning == ebpf.PinByName && (victim == "" || name < victim) {
				victim = name
			}
		}
		if victim == "" {
			t.Fatal("trace_proc pins no map by name")
		}
		small, err := ebpf.NewMap(&ebpf.MapSpec{Name: "tego_small", Type: ebpf.Hash, KeySize: 1, ValueSize: 1, MaxEntries: 1})
		if err != nil {
			t.Fatalf("cannot make a map: %v", err)
		}
		defer func() { _ = small.Close() }()
		if err := small.Pin(filepath.Join(dir, victim)); err != nil {
			t.Fatal(err)
		}
		coll, err := loadCollection(context.Background(), objectLoad{spec: spec, threads: 4,
			opts: ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: dir}, Programs: ebpfbindings.LoadOptions()}})
		if err == nil || coll != nil {
			t.Fatalf("a load over a pinned map of the wrong shape = %v, %v", coll, err)
		}
		if !strings.Contains(err.Error(), victim) {
			t.Errorf("the error does not name the map %s: %v", victim, err)
		}
	})
}

// TestIntegrationParallelPrepareUndo is the same through Prepare, for the object of each stage: a program of
// cgroup_net, of cgroup_track, of trace_proc (alone, and two at once) and of the plane is broken, and Prepare fails
// with the sequential Prepare's error, leaves no descriptor, and the last launcher out has removed the build whole:
// no pin directory, no plane directory.
func TestIntegrationParallelPrepareUndo(t *testing.T) {
	requireRealPrepare(t)
	plane := planeChoice{}
	if cs := planeChoices(t); len(cs) > 1 {
		plane = cs[len(cs)-1]
	}
	type target struct {
		name   string
		object string
		count  int // how many of the object's sorted programs to break, from the first
	}
	targets := []target{
		{"cgroup_net", string(ebpfbindings.ObjectCgroupNet), 1},
		{"cgroup_track", string(ebpfbindings.ObjectCgroupTrack), 1},
		{"trace_proc", string(ebpfbindings.ObjectTraceProc), 1},
		{"trace_proc two", string(ebpfbindings.ObjectTraceProc), 2},
	}
	if plane.mode != "" {
		targets = append(targets, target{"plane", string(plane.build), 1}, target{"plane two", string(plane.build), 2})
	}
	for i, tg := range targets {
		t.Run(tg.name, func(t *testing.T) {
			testutil.NoFDLeak(t)
			var broken []string
			edit := func(object string, spec *ebpf.CollectionSpec) {
				if object != tg.object {
					return
				}
				for _, name := range loadableNames(spec)[:tg.count] {
					breakProgram(spec, name)
					broken = append(broken, name)
				}
			}
			// Prepare once per mode, then one subtest per assertion, so that no assertion hides another in the log: the
			// failed run's error names a program, the build's pin directories are gone, and (at the end of the test, as
			// its own line) no descriptor is left.
			type outcome struct {
				err    error
				broken []string
				hash   string
			}
			got := map[int]outcome{}
			modeName := map[int]string{1: "serial", 4: "parallel"}
			for _, workers := range []int{1, 4} {
				broken = nil
				hash := fmt.Sprintf("t6pu%d%d%08d", i, workers, os.Getpid())
				_, err := prepareReal(t, hash, "u", workers, plane, edit, 0)
				if err == nil {
					t.Fatalf("Prepare with %d broken program(s) of %s succeeded on %d threads", tg.count, tg.object, workers)
				}
				if len(broken) == 0 {
					t.Fatalf("the edit broke nothing in %s", tg.object)
				}
				got[workers] = outcome{err: err, broken: slices.Clone(broken), hash: hash}
			}
			for _, workers := range []int{1, 4} {
				o := got[workers]
				t.Run(modeName[workers]+"/the error names the program", func(t *testing.T) {
					// parallel: always the lowest broken program of the object; serial walks a Go map, so it names one of them
					named := o.broken[:1]
					if workers == 1 {
						named = o.broken
					}
					found := false
					for _, name := range named {
						found = found || strings.Contains(o.err.Error(), "program "+name+":")
					}
					if !found {
						t.Errorf("the error names none of %v: %v", named, o.err)
					}
				})
				t.Run(modeName[workers]+"/the build is gone", func(t *testing.T) {
					pins, perr := newPinLayout(DefaultBPFFS, o.hash)
					if perr != nil {
						t.Fatal(perr)
					}
					if _, serr := os.Stat(pins.Root); serr == nil {
						t.Errorf("the failed Prepare left the build's pin directory %s", pins.Root)
					}
					for _, m := range planeModes {
						if _, serr := os.Stat(newPlaneLayout(pins, o.hash, m).Root); serr == nil {
							t.Errorf("the failed Prepare left the %s plane's pin directory", m)
						}
					}
				})
			}
			if tg.count == 1 {
				t.Run("the same error in both modes", func(t *testing.T) {
					if a, b := verifierTail(got[1].err).Error(), verifierTail(got[4].err).Error(); a != b {
						t.Errorf("the sequential and the parallel Prepare fail differently\n serial:   %v\n parallel: %v", a, b)
					}
				})
			}
		})
	}
}

// ---- the benchmark -----------------------------------------------------------------------------------------------

// TestIntegrationParallelLoadBenchmark times what the design rests on, on this kernel: the verifier's work for two
// of trace_proc's largest programs on one thread and on two, and the whole object on one thread and on min(4, CPUs),
// three rounds alternating, medians printed. It asserts nothing about speed (a one-CPU guest has none to give): the
// number is what the guest row reads, and where it shows no gain on two CPUs, the kernel serializes the loads and the
// stage should not ship.
func TestIntegrationParallelLoadBenchmark(t *testing.T) {
	requireRealPrepare(t)
	names := traceProcNames(t)
	spec := traceProcSpec(t)
	sort.SliceStable(names, func(i, j int) bool {
		return len(spec.Programs[names[i]].Instructions) > len(spec.Programs[names[j]].Instructions)
	})
	if len(names) < 2 {
		t.Fatal("trace_proc has fewer than two programs on this kernel")
	}
	time1 := func(tag string, threads int, keep []string) time.Duration {
		dir := loaderPins(t, tag)
		s := traceProcSpec(t)
		if keep != nil {
			for name := range s.Programs {
				if !slices.Contains(keep, name) {
					delete(s.Programs, name)
				}
			}
		}
		start := time.Now()
		coll, err := loadCollection(context.Background(), objectLoad{spec: s, threads: threads,
			opts: ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: dir}, Programs: ebpfbindings.LoadOptions()}})
		d := time.Since(start)
		if err != nil {
			t.Fatalf("%s: %v", tag, err)
		}
		coll.Close()
		return d
	}
	median := func(ds []time.Duration) time.Duration {
		slices.Sort(ds)
		return ds[len(ds)/2]
	}
	var two1, two2, all1, allN []time.Duration
	threads := min(maxLoadThreads, max(2, runtime.GOMAXPROCS(0)))
	for round := range 3 {
		two1 = append(two1, time1(fmt.Sprintf("b2s%d", round), 1, names[:2]))
		two2 = append(two2, time1(fmt.Sprintf("b2p%d", round), 2, names[:2]))
		all1 = append(all1, time1(fmt.Sprintf("bas%d", round), 1, nil))
		allN = append(allN, time1(fmt.Sprintf("bap%d", round), threads, nil))
	}
	t.Logf("parload benchmark on %d CPUs: the two largest programs, %s (%d insns) and %s: sequential %v, on 2 threads %v ratio_two=%.2f",
		runtime.NumCPU(), names[0], len(spec.Programs[names[0]].Instructions), names[1], median(two1), median(two2),
		float64(median(two2))/float64(median(two1)))
	t.Logf("parload benchmark: the whole object, sequential %v, on %d threads %v ratio_all=%.2f", median(all1), threads, median(allN),
		float64(median(allN))/float64(median(all1)))
}

// logKernelBTFObjects says how many BTF objects the kernel exposes: vmlinux and one per loaded module that has BTF. A
// relocation searches all of them, and loader threads that shared one BTF cache wrote the kernel's decoder at once
// only where a module's BTF was there to search (a kernel with no module BTF, or with no module loaded, cannot show
// it), so a row that reads "modules 0" has not tried what the per-thread caches are for. The row's record
// (test/vm/README.md, "Module BTF") names the rows that carry it; one of them must run this test.
func logKernelBTFObjects(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir("/sys/kernel/btf")
	if err != nil {
		t.Logf("kernel BTF objects: unreadable (%v)", err)
		return
	}
	mods := 0
	for _, e := range entries {
		if e.Name() != "vmlinux" {
			mods++
		}
	}
	t.Logf("kernel BTF objects: vmlinux and %d modules", mods)
	if mods == 0 {
		t.Log("this kernel exposes no module BTF: the shared-cache crash cannot show here")
	}
}
