// SPDX-License-Identifier: Apache-2.0

package cgroup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	ebpfbindings "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/platform/startphase"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// Parallel Prepare (public issue 64, ADR 0022 note 2026-11-27).
//
// A launcher that finds nothing of its build in the kernel loads trace_proc's nine path hooks (about 335 thousand
// verified instructions each) and the plane's programs one after another, about six seconds of the verifier's CPU
// in a two-CPU guest. The kernel verifies a privileged BPF_PROG_LOAD without a global lock (bpf_check takes
// bpf_verifier_lock only for an unprivileged load), so loadCollection loads one object's programs on several threads
// of this process, and nothing else about the load changes. What a reader may rely on, and where each is tested:
//
//  1. The same kernel state as a sequential load. The object's maps are created, pinned and opened first, on one
//     thread, by the one NewCollectionWithOptions call a sequential load makes with the programs left out (so the
//     same PinByName reuse, the same EEXIST retry and the same data sections, frozen the same way). Every program
//     is then loaded by a call that is handed those very map objects as MapReplacements, and creates none: a
//     program verified on thread 2 reads the maps thread 1 reads, never a private copy, and its used-map ids are
//     the sequential load's (TestIntegrationParallelLoadEqualsSequential). The programs are pinned, the links
//     attached and the plane's links made afterwards, on the calling thread and in the order newBPFKernel always
//     had: nothing here pins or attaches.
//  2. A failure is undone completely and deterministically. The programs are handed to the threads in sorted
//     order. A failure at index i stops every later index from starting; the loads already in flight cannot be
//     cancelled in the kernel and are awaited. Then every program that did load is closed, the maps' descriptors
//     are closed, and the error is the lowest failing index's, which is the error a sequential load in sorted
//     order gives for that program (a sequential load has no order of its own: NewCollectionWithOptions walks a Go
//     map). Nothing was pinned yet, so the pins a failure leaves are exactly those a sequential failure leaves: the
//     object's maps, which the build's removal takes, and never a program (TestParallelLoadFault*, and the fault
//     rows of TestIntegrationParallelLoadUndo). No close runs while a load is in flight: a link close waits an RCU
//     tasks grace period a verifying thread would hold up (docs/CHANGELOG.md, the cold-start measurement).
//  3. Bounded. At most loadThreads loader goroutines per object, min(4, GOMAXPROCS) (Options.loadThreads, so a CPU
//     quota counts), each locked to its thread, one object at a time. The build lock is held SHARED through Prepare
//     (acquireBuildLockIn), so on its own it would bound only one launcher: N cold launchers would verify on N times
//     the threads. A launcher that loads on several threads therefore takes the build's LOADING lock first (loadlock.go,
//     an exclusive flock on bpf-<hash>.loading, held from its first miss to the end of newBPFKernel) and adopts what a
//     launcher ahead of it has pinned: one cold launcher per build verifies at a time, on up to four threads, and the
//     others wait, bounded, and adopt. A serial launcher takes no such lock and behaves as it always did. The
//     launcher's own heap adds one copy of the object's spec per thread (internal/bpf.CopySpec), TestParallelLoadMemory.
//     The kernel's working memory per load in flight is not measured here (the guest row records it).
//  4. A seam to turn it on and off: bpf.load in /etc/tego/config.yaml (docs/OPERATIONS.md), SERIAL by default until
//     the guest rows have shown the gain, the equality and the memory; TEGO_TEST_PARALLEL_LOAD=1 and
//     TEGO_TEST_SERIAL_LOAD=1 in a test build. Serial is the code this file replaced: one NewCollectionWithOptions call.
//  5. Nothing else changes: the same programs, pins, links, record lines and claims; the one new line is
//     `tego doctor`'s statement of the mode.

// maxLoadThreads is the most loader threads one launcher uses for one object.
const maxLoadThreads = 4

// loadThreads is how many threads this Prepare loads an object's programs on: 1 loads them as one collection, the
// way every Prepare did before parallel loads. A test's loadWorkers wins, then the machine's bpf.load, which is
// serial unless a machine config says parallel (no machine config is the built-in setting, serial). The count follows
// GOMAXPROCS, which a CPU quota lowers, and not the CPUs the machine has.
func (o Options) loadThreads() int {
	if o.loadWorkers > 0 {
		return o.loadWorkers
	}
	if o.Machine == nil || o.Machine.BPF.Load.Value != config.LoadParallel {
		return 1
	}
	return min(maxLoadThreads, runtime.GOMAXPROCS(0))
}

// loadMode is the phase name of the mode a Prepare loads in, "load.mode.serial" or "load.mode.parallel<N>", for
// the timing rows of a test build.
func loadMode(threads int) string {
	if threads <= 1 {
		return "load.mode.serial"
	}
	return "load.mode.parallel" + strconv.Itoa(threads)
}

// collectionFunc is ebpf.NewCollectionWithOptions; a test replaces it.
type collectionFunc func(*ebpf.CollectionSpec, ebpf.CollectionOptions) (*ebpf.Collection, error)

// objectLoad is one object's load: its spec as it is to be loaded, the options of the collection, and where its
// timing goes.
type objectLoad struct {
	spec *ebpf.CollectionSpec
	opts ebpf.CollectionOptions
	// threads is Options.loadThreads.
	threads int
	// phase receives the timing rows; mapsPhase is the row of the maps' creation and progsPhase the prefix of each
	// program's and thread's.
	phase                 startphase.Sink
	mapsPhase, progsPhase string
	// newCollection and closeProgram replace ebpf.NewCollectionWithOptions and Program.Close in a test.
	newCollection collectionFunc
	closeProgram  func(*ebpf.Program)
}

// loadCollection loads ld's object into the kernel: the collection NewCollectionWithOptions returns, its maps
// created and pinned as opts says and its programs loaded, on one thread or on ld.threads of them.
func loadCollection(ctx context.Context, ld objectLoad) (*ebpf.Collection, error) {
	newColl := ld.newCollection
	if newColl == nil {
		newColl = ebpf.NewCollectionWithOptions
	}
	names := loadableNames(ld.spec)
	if ld.threads <= 1 || len(names) < 2 || !parallelSafe(ld.spec) {
		return loadSequential(ld, newColl)
	}
	return loadParallel(ctx, ld, newColl, names)
}

// parallelSafe is false for a spec a per-program load cannot stand in for the whole collection's: a map that holds
// programs or maps by name (a static program array, a map of maps with values) is filled from the other programs of the
// collection, and a call that holds one program would find none of them. None of the objects has one; the guard makes
// an object that gains one load as before instead of failing.
func parallelSafe(spec *ebpf.CollectionSpec) bool {
	for _, m := range spec.Maps {
		if len(m.Contents) == 0 {
			continue
		}
		if m.Type == ebpf.ProgramArray || m.Type == ebpf.ArrayOfMaps || m.Type == ebpf.HashOfMaps {
			return false
		}
	}
	return true
}

// mapsOf is the maps program ps loads from by name, the only maps its own load needs to see.
func mapsOf(ps *ebpf.ProgramSpec, all map[string]*ebpf.MapSpec) map[string]*ebpf.MapSpec {
	out := map[string]*ebpf.MapSpec{}
	for _, ins := range ps.Instructions {
		if !ins.IsLoadFromMap() {
			continue
		}
		if name := ins.Reference(); name != "" && all[name] != nil {
			out[name] = all[name]
		}
	}
	return out
}

// loadableNames are the programs a collection load loads, sorted: those with a type (NewCollectionWithOptions leaves
// the others out).
func loadableNames(spec *ebpf.CollectionSpec) []string {
	var names []string
	for name, p := range spec.Programs {
		if p.Type != ebpf.UnspecifiedProgram {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// loadSequential is the load as it was made before parallel loads: one collection, its programs one after another
// in the order of a Go map. A timed test build attributes it to the object's maps and to each program
// (BeginLoad); a product build's LoadOptions are the zero options and its trace is nil.
func loadSequential(ld objectLoad, newColl collectionFunc) (*ebpf.Collection, error) {
	trace := ebpfbindings.BeginLoad(ld.phase, ld.mapsPhase, ld.progsPhase)
	coll, err := withPinAttempts(ld.spec, func() (*ebpf.Collection, error) { return newColl(ld.spec, ld.opts) })
	trace.End(collectionPrograms(coll))
	return coll, err
}

// withPinAttempts runs load, and again while it fails with EEXIST up to ebpfbindings.PinAttempts(spec) times:
// cilium/ebpf opens a map that is pinned and creates and pins one that is not, and a concurrent first launcher of
// the build can pin the same name between the two, so this pin then fails with EEXIST. The name is pinned by
// then, so the next attempt opens it.
func withPinAttempts(spec *ebpf.CollectionSpec, load func() (*ebpf.Collection, error)) (coll *ebpf.Collection, err error) {
	for attempt, attempts := 1, ebpfbindings.PinAttempts(spec); ; attempt++ {
		coll, err = load()
		if err == nil || !errors.Is(err, os.ErrExist) || attempt >= attempts {
			return coll, err
		}
	}
}

// loadParallel is loadCollection on several threads: the maps first, alone, then the programs.
func loadParallel(ctx context.Context, ld objectLoad, newColl collectionFunc, names []string) (*ebpf.Collection, error) {
	start := time.Now()
	// The maps: the spec without its programs, through the same call and the same retry a sequential load makes.
	mapsOnly := &ebpf.CollectionSpec{Maps: ld.spec.Maps, Programs: map[string]*ebpf.ProgramSpec{}, Variables: ld.spec.Variables,
		Types: ld.spec.Types, ByteOrder: ld.spec.ByteOrder}
	mcoll, err := withPinAttempts(ld.spec, func() (*ebpf.Collection, error) { return newColl(mapsOnly, ld.opts) })
	startphase.Report(ld.phase, ld.mapsPhase, time.Since(start))
	if err != nil {
		return nil, err
	}

	threads := min(ld.threads, len(names))
	specs := make([]*ebpf.CollectionSpec, threads)
	for w := range specs {
		specs[w] = ebpfbindings.CopySpec(ld.spec)
	}
	// Every program reads the maps just made: each load is handed the ones it names as replacements, which it clones (a
	// descriptor each) and closes with its collection, and which no load creates, pins or opens by name. Each thread
	// has its own BTF cache, and so its own decode of the kernel's BTF and of its modules': a btf.Cache is safe to
	// call from several threads, but the specs it hands out are not safe to read from several threads when they
	// belong to different modules. A module's decoder reads the kernel's types through the kernel decoder without
	// taking that decoder's lock, so two threads relocating against two specs of one cache (the kernel's and a
	// module's, which every relocation searches on a kernel with BTF for modules) write the kernel decoder's maps at
	// once and the runtime ends the process ("fatal error: concurrent map writes", seen on a hosted runner whose kernel has BTF
	// for its modules, and in no guest). TestLoadParallelEachThreadHasItsOwnBTFCache and
	// TestWorkerCachesAreSafeBesideEachOther.
	caches := workerCaches(threads)
	load := func(worker int, name string) (*ebpf.Program, error) {
		ws := specs[worker]
		// Only the maps this program's instructions name: a call clones one descriptor per map it is handed, and the
		// object's other maps are none of its business (the launcher's descriptor table stays under the 256 slots
		// reserveBPFDescriptors made, whatever the thread count).
		own := mapsOf(ws.Programs[name], ws.Maps)
		replace := make(map[string]*ebpf.Map, len(own))
		for mname := range own {
			replace[mname] = mcoll.Maps[mname]
		}
		one := &ebpf.CollectionSpec{Maps: own, Programs: map[string]*ebpf.ProgramSpec{name: ws.Programs[name]},
			Types: ws.Types, ByteOrder: ws.ByteOrder}
		coll, err := newColl(one, ebpf.CollectionOptions{MapReplacements: replace, Programs: ld.opts.Programs, Cache: caches[worker]})
		if err != nil {
			return nil, err
		}
		p := coll.DetachProgram(name)
		coll.Close()
		if p == nil {
			return nil, fmt.Errorf("program %s: the load returned no program", name)
		}
		return p, nil
	}
	closeProg := ld.closeProgram
	if closeProg == nil {
		closeProg = func(p *ebpf.Program) { _ = p.Close() }
	}

	poolStart := time.Now()
	res := runOrdered(ctx, names, threads, load)
	pool := time.Since(poolStart)
	startphase.Report(ld.phase, ld.progsPhase+".pool", pool)
	for w, busy := range res.busy {
		startphase.Report(ld.phase, ld.progsPhase+".thread"+strconv.Itoa(w), busy)
	}
	if startphase.Attributing() {
		for i, name := range names {
			if res.progs[i] == nil {
				continue
			}
			startphase.Report(ld.phase, ld.progsPhase+"."+name+".wall", res.walls[i])
			ebpfbindings.ReportProgram(ld.progsPhase+"."+name, res.progs[i])
		}
	}
	if res.err != nil {
		// Every load has ended: nothing is in flight to hold up a close. Nothing was pinned, so closing the programs
		// and the maps' descriptors leaves only the pins the maps' creation made.
		for _, p := range res.progs {
			if p != nil {
				closeProg(p)
			}
		}
		mcoll.Close()
		return nil, res.err
	}
	progs := make(map[string]*ebpf.Program, len(names))
	for i, name := range names {
		progs[name] = res.progs[i]
	}
	return &ebpf.Collection{Programs: progs, Maps: mcoll.Maps, Variables: mcoll.Variables}, nil
}

// workerCaches are the BTF caches of a load's threads: one each, shared by no two.
func workerCaches(threads int) []*btf.Cache {
	caches := make([]*btf.Cache, threads)
	for i := range caches {
		caches[i] = btf.NewCache()
	}
	return caches
}

// poolResult is what runOrdered leaves: progs[i] is the program names[i] loaded, nil when it did not; err is the
// lowest failing index's error; busy[w] is how long thread w spent in loads, and walls[i] how long names[i]'s took.
type poolResult struct {
	progs []*ebpf.Program
	walls []time.Duration
	busy  []time.Duration
	err   error
}

// runOrdered loads names[i] with load(worker, name) on threads goroutines and returns when every one of them has
// ended. Indices are handed out in ascending order, and an index at or past the lowest failure so far is not
// started, so the error is that of the lowest failing index whichever thread meets it first: every index below it
// was handed out before it was, and a started load always finishes. Loads past the failure that were already running
// finish too, and their programs stay in progs for the caller to close. A cancelled context fails the next index
// that would have started. Each goroutine is locked to its OS thread, so the thread a program was loaded on is the
// one the row says.
func runOrdered(ctx context.Context, names []string, threads int,
	load func(worker int, name string) (*ebpf.Program, error)) poolResult {
	n := len(names)
	res := poolResult{progs: make([]*ebpf.Program, n), walls: make([]time.Duration, n), busy: make([]time.Duration, threads)}
	errs := make([]error, n)
	var next atomic.Int64
	var limit atomic.Int64
	limit.Store(int64(n))
	fail := func(i int, err error) {
		errs[i] = err
		for {
			cur := limit.Load()
			if int64(i) >= cur || limit.CompareAndSwap(cur, int64(i)) {
				return
			}
		}
	}
	var wg sync.WaitGroup
	for w := range threads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			for {
				i := int(next.Add(1) - 1)
				if i >= int(limit.Load()) {
					return
				}
				if err := ctx.Err(); err != nil {
					fail(i, fmt.Errorf("cgroup: load cancelled: %w", err))
					return
				}
				t := time.Now()
				p, err := load(w, names[i])
				res.walls[i] = time.Since(t)
				res.busy[w] += res.walls[i]
				if err != nil {
					fail(i, err)
					return
				}
				res.progs[i] = p
			}
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			res.err = err
			break
		}
	}
	return res
}
