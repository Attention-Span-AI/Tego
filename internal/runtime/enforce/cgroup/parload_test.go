// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

func TestOptionsLoadThreads(t *testing.T) {
	t.Parallel()
	serial := config.Builtin()
	parallel := config.Builtin()
	parallel.BPF.Load.Value = config.LoadParallel
	cases := []struct {
		name string
		opts Options
		want int
	}{
		{"no machine config: serial", Options{}, 1},
		{"the built-in setting is serial", Options{Machine: serial}, 1},
		{"bpf.load: parallel loads on up to four threads", Options{Machine: parallel}, min(maxLoadThreads, runtime.GOMAXPROCS(0))},
		{"a test's thread count wins over the setting", Options{Machine: serial, loadWorkers: 3}, 3},
		{"and over the CPU count", Options{loadWorkers: 2}, 2},
	}
	for _, tc := range cases {
		if got := tc.opts.loadThreads(); got != tc.want {
			t.Errorf("%s: loadThreads = %d, want %d", tc.name, got, tc.want)
		}
	}
	if got := (Options{Machine: parallel}).loadThreads(); got < 1 || got > maxLoadThreads {
		t.Errorf("the parallel count %d is outside 1..%d", got, maxLoadThreads)
	}
	// a CPU quota lowers GOMAXPROCS, and the thread count follows it
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	if got := (Options{Machine: parallel}).loadThreads(); got != 1 {
		t.Errorf("with GOMAXPROCS 1 the parallel count is %d, want 1", got)
	}
}

func TestLoadModePhaseNames(t *testing.T) {
	t.Parallel()
	if got := loadMode(1); got != "load.mode.serial" {
		t.Errorf("loadMode(1) = %q", got)
	}
	if got := loadMode(4); got != "load.mode.parallel4" {
		t.Errorf("loadMode(4) = %q", got)
	}
}

func fakeNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("prog%02d", i)
	}
	return names
}

// TestRunOrderedNeverRunsMoreThanItsThreads holds three loads in flight at once and shows a fourth never starts
// beside them: the barrier releases only when three are in, so a pool of more would show four in flight.
func TestRunOrderedNeverRunsMoreThanItsThreads(t *testing.T) {
	t.Parallel()
	const threads = 3
	var inFlight, peak atomic.Int64
	var arrived sync.WaitGroup
	arrived.Add(threads)
	release := make(chan struct{})
	var once sync.Once
	go func() { arrived.Wait(); once.Do(func() { close(release) }) }()
	load := func(w int, name string) (*ebpf.Program, error) {
		cur := inFlight.Add(1)
		for {
			old := peak.Load()
			if cur <= old || peak.CompareAndSwap(old, cur) {
				break
			}
		}
		if cur <= threads {
			select {
			case <-release:
			default:
				arrived.Done()
				<-release
			}
		}
		inFlight.Add(-1)
		return new(ebpf.Program), nil
	}
	res := runOrdered(context.Background(), fakeNames(12), threads, load)
	if res.err != nil {
		t.Fatal(res.err)
	}
	if peak.Load() != threads {
		t.Errorf("the most loads in flight was %d, want %d", peak.Load(), threads)
	}
	for i, p := range res.progs {
		if p == nil {
			t.Errorf("program %d was not loaded", i)
		}
	}
	if len(res.busy) != threads {
		t.Errorf("%d thread rows, want %d", len(res.busy), threads)
	}
}

// TestRunOrderedReportsTheLowestFailingIndexWhicheverEndsFirst makes the lower index fail after the higher one
// has: the error is still the lower one's, as a sequential load in the same order gives.
func TestRunOrderedReportsTheLowestFailingIndexWhicheverEndsFirst(t *testing.T) {
	t.Parallel()
	names := fakeNames(8)
	highDone := make(chan struct{})
	errLow, errHigh := errors.New("low failed"), errors.New("high failed")
	load := func(w int, name string) (*ebpf.Program, error) {
		switch name {
		case names[2]:
			<-highDone
			return nil, errLow
		case names[3]:
			defer close(highDone)
			return nil, errHigh
		}
		return new(ebpf.Program), nil
	}
	res := runOrdered(context.Background(), names, 4, load)
	if !errors.Is(res.err, errLow) {
		t.Fatalf("the error is %v, want the lower index's %v", res.err, errLow)
	}
	for i := range 2 {
		if res.progs[i] == nil {
			t.Errorf("program %d, below the failure, was not loaded", i)
		}
	}
}

// TestRunOrderedFailureIsDeterministicUnderAnySchedule is the property behind the two cases above: whatever the
// interleaving, the error is the lowest failing index's, every index below it loaded, and no thread is left behind.
func TestRunOrderedFailureIsDeterministicUnderAnySchedule(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(7))
	for round := range 300 {
		n := 2 + rng.Intn(14)
		threads := 1 + rng.Intn(4)
		names := fakeNames(n)
		failing := map[string]error{}
		lowest := n
		for i := range names {
			if rng.Intn(4) == 0 {
				failing[names[i]] = fmt.Errorf("%s failed", names[i])
				lowest = min(lowest, i)
			}
		}
		yields := rng.Intn(5)
		load := func(w int, name string) (*ebpf.Program, error) {
			for range yields {
				runtime.Gosched()
			}
			if err := failing[name]; err != nil {
				return nil, err
			}
			return new(ebpf.Program), nil
		}
		res := runOrdered(context.Background(), names, threads, load)
		if lowest == n {
			if res.err != nil {
				t.Fatalf("round %d: no program fails, yet %v", round, res.err)
			}
			continue
		}
		if res.err == nil || res.err.Error() != names[lowest]+" failed" {
			t.Fatalf("round %d (%d threads): error %v, want the lowest failing program's, %s", round, threads, res.err, names[lowest])
		}
		for i := range lowest {
			if res.progs[i] == nil {
				t.Fatalf("round %d: program %d, below the failure at %d, did not load", round, i, lowest)
			}
		}
		if res.progs[lowest] != nil {
			t.Fatalf("round %d: the failing program %d returned a program", round, lowest)
		}
	}
}

// TestRunOrderedACancelledContextFailsTheNextIndex shows no load starts once the context is cancelled, and that the
// loads that did start are all returned for the caller to close.
func TestRunOrderedACancelledContextFailsTheNextIndex(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	var started atomic.Int64
	load := func(w int, name string) (*ebpf.Program, error) {
		if started.Add(1) == 3 {
			cancel()
		}
		return new(ebpf.Program), nil
	}
	res := runOrdered(ctx, fakeNames(20), 1, load)
	if !errors.Is(res.err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", res.err)
	}
	if started.Load() != 3 {
		t.Errorf("%d loads started, want 3: none after the cancel", started.Load())
	}
	loaded := 0
	for _, p := range res.progs {
		if p != nil {
			loaded++
		}
	}
	if loaded != 3 {
		t.Errorf("%d programs returned, want the 3 that loaded", loaded)
	}
}

// fakeLoader stands in for cilium/ebpf's collection call: the maps call, which has no programs, answers with two
// maps; a program's call answers with a program of its own, or with the error its name is given.
type fakeLoader struct {
	mu      sync.Mutex
	maps    []*ebpf.CollectionSpec
	opts    []ebpf.CollectionOptions
	progs   map[string]*ebpf.Program
	failing map[string]error
	order   []string
}

func (f *fakeLoader) load(spec *ebpf.CollectionSpec, opts ebpf.CollectionOptions) (*ebpf.Collection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(spec.Programs) == 0 {
		f.maps = append(f.maps, spec)
		f.opts = append(f.opts, opts)
		return &ebpf.Collection{Maps: map[string]*ebpf.Map{"tego_a": nil, "tego_b": nil}, Programs: map[string]*ebpf.Program{}}, nil
	}
	if len(spec.Programs) != 1 {
		return nil, fmt.Errorf("a program's call carries %d programs", len(spec.Programs))
	}
	f.opts = append(f.opts, opts)
	for name := range spec.Programs {
		f.order = append(f.order, name)
		if err := f.failing[name]; err != nil {
			return nil, fmt.Errorf("program %s: %w", name, err)
		}
		p := new(ebpf.Program)
		f.progs[name] = p
		return &ebpf.Collection{Programs: map[string]*ebpf.Program{name: p}}, nil
	}
	return nil, errors.New("unreachable")
}

func fakeSpec(names ...string) *ebpf.CollectionSpec {
	spec := &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			"tego_a": {Name: "tego_a", Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1, Pinning: ebpf.PinByName},
			"tego_b": {Name: "tego_b", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1, Pinning: ebpf.PinByName},
		},
		Programs: map[string]*ebpf.ProgramSpec{},
	}
	for i, n := range names {
		// every program reads tego_a; every other one reads tego_b too
		ins := asm.Instructions{asm.LoadMapPtr(asm.R1, 0).WithReference("tego_a")}
		if i%2 == 1 {
			ins = append(ins, asm.LoadMapPtr(asm.R2, 0).WithReference("tego_b"))
		}
		ins = append(ins, asm.Mov.Imm(asm.R0, 0), asm.Return())
		spec.Programs[n] = &ebpf.ProgramSpec{Name: n, Type: ebpf.TracePoint, License: "GPL", Instructions: ins}
	}
	return spec
}

type closeLog struct {
	mu     sync.Mutex
	closed map[*ebpf.Program]int
}

func (c *closeLog) close(p *ebpf.Program) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed == nil {
		c.closed = map[*ebpf.Program]int{}
	}
	c.closed[p]++
}

// TestLoadParallelMapsFirstThenEveryProgramOverThoseMaps is the shape of a parallel load: one call that carries the
// maps and no program, with the pin directory; then one call per program, each carrying that program alone, no pin
// directory, every map of the first call as a replacement and one BTF cache for all; and a result that holds the
// first call's maps and every program once.
func TestLoadParallelMapsFirstThenEveryProgramOverThoseMaps(t *testing.T) {
	t.Parallel()
	names := fakeNames(9)
	f := &fakeLoader{progs: map[string]*ebpf.Program{}}
	spec := fakeSpec(names...)
	ld := objectLoad{spec: spec, threads: 4, newCollection: f.load,
		opts: ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: "/pins"}}}
	coll, err := loadCollection(context.Background(), ld)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.maps) != 1 || f.opts[0].Maps.PinPath != "/pins" {
		t.Fatalf("maps call: %d of them, options %+v", len(f.maps), f.opts[0])
	}
	if f.maps[0].Maps["tego_a"] != spec.Maps["tego_a"] {
		t.Error("the maps call was not handed the object's own map specs")
	}
	for _, o := range f.opts[1:] {
		if o.Maps.PinPath != "" {
			t.Errorf("a program's call carries the pin directory %q: it could create or open a map by name", o.Maps.PinPath)
		}
		if n := len(o.MapReplacements); n < 1 || n > 2 {
			t.Errorf("a program's call replaces %d maps, want the one or two it names", n)
		}
		if o.Cache == nil {
			t.Fatal("a program's call has no BTF cache")
		}
	}
	if len(f.opts) != 1+len(names) {
		t.Errorf("%d calls, want one for the maps and one per program (%d)", len(f.opts), 1+len(names))
	}
	if len(coll.Programs) != len(names) || len(coll.Maps) != 2 {
		t.Fatalf("the collection holds %d programs and %d maps", len(coll.Programs), len(coll.Maps))
	}
	for _, n := range names {
		if coll.Programs[n] != f.progs[n] || coll.Programs[n] == nil {
			t.Errorf("%s is not the program its load returned", n)
		}
	}
}

// TestLoadParallelEachThreadHasItsOwnBTFCache: two loads that run at once never hold one BTF cache. A cache's specs
// are not safe to read from two threads when one is a module's and one the kernel's (a module's decoder reads the
// kernel's types without the kernel decoder's lock), and a relocation searches the kernel's and every module's: a
// hosted runner ended the process with "fatal error: concurrent map writes" on the shared cache this replaced. The fake
// holds each call until every thread has one in flight, so the calls are on distinct threads.
func TestLoadParallelEachThreadHasItsOwnBTFCache(t *testing.T) {
	t.Parallel()
	const threads = 3
	var mu sync.Mutex
	caches := map[*btf.Cache]int{}
	inFlight := make(chan struct{})
	var arrived atomic.Int32
	f := &fakeLoader{progs: map[string]*ebpf.Program{}}
	load := func(spec *ebpf.CollectionSpec, o ebpf.CollectionOptions) (*ebpf.Collection, error) {
		if len(spec.Programs) == 0 {
			return f.load(spec, o)
		}
		mu.Lock()
		caches[o.Cache]++
		mu.Unlock()
		if arrived.Add(1) == threads {
			close(inFlight)
		}
		<-inFlight
		return f.load(spec, o)
	}
	if _, err := loadCollection(context.Background(), objectLoad{spec: fakeSpec(fakeNames(threads)...), threads: threads, newCollection: load}); err != nil {
		t.Fatal(err)
	}
	if len(caches) != threads {
		t.Errorf("%d loads in flight at once used %d BTF caches, want one each", threads, len(caches))
	}
	if caches[nil] != 0 {
		t.Error("a program's call has no BTF cache")
	}
}

// TestWorkerCachesAreSafeBesideEachOther is the real-kernel side of the test above: every thread walks the kernel's
// BTF and the types of the loaded modules (which refer to the kernel's) through its own cache of workerCaches, at
// once. Under -race it fails on one shared cache; on a kernel without BTF for modules it has nothing to search and
// passes without having shown anything, which it logs.
func TestWorkerCachesAreSafeBesideEachOther(t *testing.T) {
	t.Parallel()
	caches := workerCaches(maxLoadThreads)
	mods, err := caches[0].Modules()
	if err != nil || len(mods) < 2 {
		t.Logf("no module BTF to search on this machine (%d modules, %v): nothing was shown", len(mods), err)
	}
	var wg sync.WaitGroup
	for _, c := range caches {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, err := c.Kernel()
			if err != nil {
				return
			}
			targets := []*btf.Spec{k}
			for _, m := range mods[:min(len(mods), 20)] {
				if s, err := c.Module(m); err == nil {
					targets = append(targets, s)
				}
			}
			var typ *btf.Struct
			for i := range 1000 {
				_ = k.TypeByName([]string{"task_struct", "file", "inode", "path", "dentry", "sock"}[i%6], &typ)
			}
			for _, s := range targets[1:] {
				for range s.All() {
				}
			}
		}()
	}
	wg.Wait()
}

// TestLoadParallelEachThreadHasItsOwnSpec: no two loads that can run at once read one program spec.
func TestLoadParallelEachThreadHasItsOwnSpec(t *testing.T) {
	t.Parallel()
	names := fakeNames(6)
	spec := fakeSpec(names...)
	seen := map[*ebpf.ProgramSpec]bool{}
	var mu sync.Mutex
	load := func(s *ebpf.CollectionSpec, opts ebpf.CollectionOptions) (*ebpf.Collection, error) {
		for name, ps := range s.Programs {
			mu.Lock()
			if ps == spec.Programs[name] {
				t.Errorf("%s: a load was handed the caller's own program spec", name)
			}
			seen[ps] = true
			mu.Unlock()
			return &ebpf.Collection{Programs: map[string]*ebpf.Program{name: new(ebpf.Program)}}, nil
		}
		return &ebpf.Collection{Maps: map[string]*ebpf.Map{}}, nil
	}
	if _, err := loadCollection(context.Background(), objectLoad{spec: spec, threads: 3, newCollection: load}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(names) {
		t.Errorf("%d distinct program specs, want %d", len(seen), len(names))
	}
}

// TestLoadParallelFailureClosesEverythingAndNamesTheLowestProgram: two programs fail; the error is the lower name's,
// every program that did load is closed exactly once, and none is returned.
func TestLoadParallelFailureClosesEverythingAndNamesTheLowestProgram(t *testing.T) {
	t.Parallel()
	for failing := range 9 {
		names := fakeNames(9)
		errLow, errHigh := errors.New("verifier: low"), errors.New("verifier: high")
		f := &fakeLoader{progs: map[string]*ebpf.Program{}, failing: map[string]error{names[failing]: errLow}}
		if failing+2 < len(names) {
			f.failing[names[failing+2]] = errHigh
		}
		var log closeLog
		coll, err := loadCollection(context.Background(), objectLoad{spec: fakeSpec(names...), threads: 4,
			newCollection: f.load, closeProgram: log.close})
		if coll != nil {
			t.Fatalf("failing %d: a collection came back with the error", failing)
		}
		want := fmt.Sprintf("program %s: %v", names[failing], errLow)
		if err == nil || err.Error() != want {
			t.Fatalf("failing %d: error %v, want %q", failing, err, want)
		}
		for name, p := range f.progs {
			if log.closed[p] != 1 {
				t.Errorf("failing %d: %s was closed %d times, want once", failing, name, log.closed[p])
			}
		}
		for i := range failing {
			if f.progs[names[i]] == nil {
				t.Errorf("failing %d: %s, below the failure, was never loaded", failing, names[i])
			}
		}
		if got := len(log.closed); got != len(f.progs) {
			t.Errorf("failing %d: %d programs closed, %d loaded", failing, got, len(f.progs))
		}
	}
}

// TestLoadParallelAFailedMapsCallLoadsNoProgram: the maps are created alone; when that fails no program is tried.
func TestLoadParallelAFailedMapsCallLoadsNoProgram(t *testing.T) {
	t.Parallel()
	boom := errors.New("map tego_a: incompatible")
	calls := 0
	load := func(*ebpf.CollectionSpec, ebpf.CollectionOptions) (*ebpf.Collection, error) {
		calls++
		return nil, boom
	}
	coll, err := loadCollection(context.Background(), objectLoad{spec: fakeSpec(fakeNames(5)...), threads: 4, newCollection: load})
	if coll != nil || !errors.Is(err, boom) {
		t.Fatalf("= %v, %v, want the maps' error and no collection", coll, err)
	}
	if calls != 1 {
		t.Errorf("%d calls after the maps failed, want 1", calls)
	}
}

// TestLoadParallelRetriesTheMapsOnEEXIST: a concurrent first launcher pins a name between the open and the pin; the
// maps' call is repeated, as a sequential load repeats its one call, and the programs are loaded after it.
func TestLoadParallelRetriesTheMapsOnEEXIST(t *testing.T) {
	t.Parallel()
	f := &fakeLoader{progs: map[string]*ebpf.Program{}}
	var mapCalls int
	load := func(s *ebpf.CollectionSpec, o ebpf.CollectionOptions) (*ebpf.Collection, error) {
		if len(s.Programs) == 0 {
			mapCalls++
			if mapCalls == 1 {
				return nil, fmt.Errorf("pin map: %w", os.ErrExist)
			}
		}
		return f.load(s, o)
	}
	if _, err := loadCollection(context.Background(), objectLoad{spec: fakeSpec(fakeNames(3)...), threads: 2, newCollection: load}); err != nil {
		t.Fatal(err)
	}
	if mapCalls != 2 {
		t.Errorf("the maps' call ran %d times, want the failed one and its retry", mapCalls)
	}
}

// TestLoadSequentialIsOneCallOverTheWholeSpec: one thread, or one program, is today's load: one call with the
// caller's spec and options untouched.
func TestLoadSequentialIsOneCallOverTheWholeSpec(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		threads int
		progs   int
	}{{"one thread", 1, 9}, {"no thread count", 0, 9}, {"one program", 4, 1}} {
		spec := fakeSpec(fakeNames(tc.progs)...)
		var got []*ebpf.CollectionSpec
		load := func(s *ebpf.CollectionSpec, o ebpf.CollectionOptions) (*ebpf.Collection, error) {
			got = append(got, s)
			if o.Cache != nil || len(o.MapReplacements) != 0 {
				t.Errorf("%s: sequential options carry parallel state: %+v", tc.name, o)
			}
			return &ebpf.Collection{}, nil
		}
		if _, err := loadCollection(context.Background(), objectLoad{spec: spec, threads: tc.threads, newCollection: load}); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0] != spec {
			t.Errorf("%s: %d calls, the spec passed on: %v", tc.name, len(got), len(got) == 1 && got[0] == spec)
		}
	}
}

// TestLoadableNamesAreSortedAndSkipUntypedPrograms: the order a parallel load numbers its programs in, and the
// programs a collection load leaves out.
func TestLoadableNamesAreSortedAndSkipUntypedPrograms(t *testing.T) {
	t.Parallel()
	spec := fakeSpec("zeta", "alpha", "mid")
	spec.Programs["untyped"] = &ebpf.ProgramSpec{Name: "untyped"}
	if got, want := loadableNames(spec), []string{"alpha", "mid", "zeta"}; !slices.Equal(got, want) {
		t.Errorf("loadableNames = %v, want %v", got, want)
	}
}

// TestLoadParallelEachProgramIsHandedOnlyTheMapsItNames: a per-program call clones one descriptor per map it is given, so
// it is given the maps its instructions load from and no others, in its spec and in its replacements alike.
func TestLoadParallelEachProgramIsHandedOnlyTheMapsItNames(t *testing.T) {
	t.Parallel()
	names := fakeNames(6)
	spec := fakeSpec(names...)
	var mu sync.Mutex
	got := map[string][]string{}
	load := func(s *ebpf.CollectionSpec, o ebpf.CollectionOptions) (*ebpf.Collection, error) {
		for name := range s.Programs {
			mu.Lock()
			for m := range s.Maps {
				got[name] = append(got[name], m)
			}
			for m := range o.MapReplacements {
				if _, ok := s.Maps[m]; !ok {
					t.Errorf("%s: a replacement %s names no map of the call's spec", name, m)
				}
			}
			if len(o.MapReplacements) != len(s.Maps) {
				t.Errorf("%s: %d replacements for %d maps", name, len(o.MapReplacements), len(s.Maps))
			}
			mu.Unlock()
			return &ebpf.Collection{Programs: map[string]*ebpf.Program{name: new(ebpf.Program)}}, nil
		}
		return &ebpf.Collection{Maps: map[string]*ebpf.Map{"tego_a": nil, "tego_b": nil}}, nil
	}
	if _, err := loadCollection(context.Background(), objectLoad{spec: spec, threads: 3, newCollection: load}); err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		g := slices.Clone(got[name])
		slices.Sort(g)
		want := []string{"tego_a"}
		if i%2 == 1 {
			want = []string{"tego_a", "tego_b"}
		}
		if !slices.Equal(g, want) {
			t.Errorf("%s was handed maps %v, want %v", name, g, want)
		}
	}
}

// TestParallelSafeRefusesAMapThatHoldsProgramsOrMapsByName: a program array or a map of maps with static values is
// filled from the collection's other programs, which a per-program call does not hold, so such an object loads as
// before.
func TestParallelSafeRefusesAMapThatHoldsProgramsOrMapsByName(t *testing.T) {
	t.Parallel()
	spec := fakeSpec(fakeNames(3)...)
	if !parallelSafe(spec) {
		t.Fatal("a spec of plain maps is not parallel-safe")
	}
	spec.Maps[".bss"] = &ebpf.MapSpec{Name: ".bss", Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1,
		Contents: []ebpf.MapKV{{Key: uint32(0), Value: []byte{1}}}}
	if !parallelSafe(spec) {
		t.Error("a data section with contents made the spec unsafe")
	}
	spec.Maps["tego_progs"] = &ebpf.MapSpec{Name: "tego_progs", Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1,
		Contents: []ebpf.MapKV{{Key: uint32(0), Value: "prog00"}}}
	if parallelSafe(spec) {
		t.Error("a program array with static contents is parallel-safe")
	}
	calls := 0
	load := func(s *ebpf.CollectionSpec, o ebpf.CollectionOptions) (*ebpf.Collection, error) {
		calls++
		if s != spec {
			t.Error("the unsafe object was not loaded as one collection")
		}
		return &ebpf.Collection{}, nil
	}
	if _, err := loadCollection(context.Background(), objectLoad{spec: spec, threads: 4, newCollection: load}); err != nil || calls != 1 {
		t.Fatalf("calls %d, err %v, want the one sequential call", calls, err)
	}
}

// TestVerifierTailNamesTheProgramTheLibraryNamed: the message of a failed load says which program the kernel refused, the
// way the library's own "program <name>: " does, and keeps the rejection reachable for errors.As. Serial and parallel loads
// carry the same words because both come from the library's per-program wrapper.
func TestVerifierTailNamesTheProgramTheLibraryNamed(t *testing.T) {
	t.Parallel()
	ve := &ebpf.VerifierError{Cause: errors.New("invalid argument"), Log: []string{"last insn is not an exit or jmp"}}
	wrapped := fmt.Errorf("program tego_cg_bind4: %w", ve)
	got := verifierTail(wrapped)
	if got.Error() != wrapped.Error() {
		t.Errorf("verifierTail = %q, want the whole message %q", got.Error(), wrapped.Error())
	}
	if !strings.Contains(got.Error(), "program tego_cg_bind4:") {
		t.Errorf("the message names no program: %q", got)
	}
	var back *ebpf.VerifierError
	if !errors.As(got, &back) || back != ve {
		t.Error("the rejection is no longer reachable with errors.As")
	}
	if got := verifierTail(ve); got != error(ve) {
		t.Errorf("a bare rejection is returned as it is, got %v", got)
	}
	plain := errors.New("map x: incompatible")
	if got := verifierTail(plain); got != plain {
		t.Errorf("a non-verifier error is returned as it is, got %v", got)
	}
}
