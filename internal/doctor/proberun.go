// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"errors"
	"reflect"

	"github.com/attention-span-ai/tego/internal/platform/startphase"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// probeRun is one pass of scope.run over R27's nine checks. It holds the probe state the checks fill in and what the
// run-probe cache (runcache.go) gave: the key read at D1 and the answer filed under it, either whole in one entry or
// as a machine half and a process half (machinecache.go).
type probeRun struct {
	ctx   context.Context
	s     scope
	st    probeState
	cache *runCache // nil when this run neither reads nor writes the cache

	// key is the cache key read at D1; keyOK is false when it could not be read.
	key   runCacheKey
	keyOK bool

	// entry is the whole answer read at D1, and again under a concurrent miss's lease. hit is the entry (or the
	// halves put together) whose plane answers this run's bpf.plane, which D7 and D8 are then read from.
	entry   *runCacheEntry
	entryID entryID
	hit     *runCacheEntry
	// d7 is D7's Result before the plane's clause, the form the cache keeps: the clause names the mode the
	// machine's bpf.plane selects, which is read afresh on every run.
	d7 Result

	flight           *probeFlight
	coordinationNote string

	// The split form, for a process that shares the machine half: split says it does, mkey is the machine half's key,
	// mach and proc the halves read (nil where none was valid), partial that the machine half was read and this run
	// probed the process half itself, proofRows what its proof found.
	split      bool
	mkey       runCacheKey
	mach       *machineEntry
	machID     halfID
	proc       *processEntry
	procID     halfID
	partial    bool
	proofRows  []HookResult
	preemptNow PlaneEnv // the preemption reading planePreemptCurrent last took, for the plane taken from a cached answer

	// unstable is a key read after D1 that differed from the one the answer is filed under: a field changed while the
	// rows loaded or the plane fired, so the answer was proven under no one key and nothing is kept.
	unstable bool
	// proofFailed is a proof that did not hold in this run: the machine half is then neither rewritten nor removed by
	// the full probe that follows, since the asker's own place explains the failure.
	proofFailed bool
	// proofNote is why a machine answer read was not used because the asker's load proof did not hold.
	proofNote string
}

// newProbeRun prepares a run of s's checks. The cache is read and written only by root, in a root-owned directory,
// and only at reach cgroup and bpflsm: reach landlock runs neither D7 nor D8, and doctor's scope probes afresh.
func newProbeRun(ctx context.Context, s scope) *probeRun {
	pr := &probeRun{ctx: ctx, s: s, st: probeState{byID: map[CheckID]Result{}, root: s.root, reach: s.reach}}
	if s.checks.wslHeld != nil {
		pr.st.wslHeld = s.checks.wslHeld()
	}
	if s.checks.pidNamespace == nil {
		pr.st.rootTierWhy = pidNamespaceWhy(0, errors.New("the namespace probe is unavailable"))
	} else {
		pr.st.rootTierWhy = pidNamespaceWhy(s.checks.pidNamespace())
	}
	if s.root && pr.st.rootTierWhy == "" && s.needs(backend.TierCgroup) && s.checks.bpffs != nil {
		pr.st.bpffs = s.checks.bpffs()
	}
	pr.cache = s.cache
	if !s.root || pr.st.rootTierWhy != "" || (s.reach != backend.TierCgroup && s.reach != backend.TierBPFLSM) {
		pr.cache = nil
	}
	return pr
}

// steps lists R27's nine checks in order, each timed as "probe.<name>" in a test build for the start-latency budget.
func (pr *probeRun) steps() []func() {
	return []func(){
		pr.kernelCheck, pr.btfCheck, pr.cgroupCheck, pr.landlockCheck, pr.seccompCheck, pr.lsmCheck,
		pr.programsCheck, pr.fanotifyCheck, pr.swapCheck,
	}
}

// finish records what the whole run learned beside the checks' own results.
func (pr *probeRun) finish() {
	st := &pr.st
	st.kernelFromD7()
	if pr.cache != nil {
		st.cacheNote = pr.cache.refused
	}
	if st.cacheNote == "" {
		st.cacheNote = pr.proofNote
	}
	if pr.s.reach == "" && pr.s.checks.unixDiag != nil {
		ok := pr.s.checks.unixDiag()
		st.unixDiag = &ok
	}
	// A run that could not coordinate still read and wrote the cache: its reason is a note of its own, never the
	// cache's "unusable" one.
	st.coordinationNote = pr.coordinationNote
}

func (pr *probeRun) add(r Result) {
	pr.st.results = append(pr.st.results, r)
	pr.st.byID[r.ID] = r
}

func (pr *probeRun) skip(id CheckID) { pr.add(notProbed(id, pr.s.reach)) }

// stable reads the key again and says whether it is the one read at D1; a key that cannot be read is not.
func (pr *probeRun) stable() bool {
	if pr.cache == nil {
		return false
	}
	cur, ok := pr.cache.key(pr.st.release, pr.s.uid)
	return ok && reflect.DeepEqual(cur, pr.key)
}

// seedKernelFuncs hands the kernel's functions a cache entry kept to the process's loaders.
func (pr *probeRun) seedKernelFuncs(funcs map[string]bool) {
	if funcs != nil && pr.s.seed != nil {
		pr.s.seed(funcs)
	}
}

// acquireFlight coordinates the expensive population of the answer filed under key with other runs that missed
// together, and reports whether ctx ended meanwhile. A refused cache directory is the cache's own note
// (cache.refused), not a second one here.
func (pr *probeRun) acquireFlight(key runCacheKey) (ended bool) {
	var err error
	pr.flight, err = pr.cache.acquireFlight(pr.ctx, key, runProbeFlightWait)
	if err != nil {
		if !errors.Is(err, errCacheDir) {
			pr.coordinationNote = err.Error()
		}
		return pr.ctx.Err() != nil
	}
	return false
}

// releaseFlight ends this run's hold on its key's flight, if any: once its answer is kept or dropped (D8), or once it
// knows waiting gained it nothing.
func (pr *probeRun) releaseFlight() {
	if pr.flight != nil {
		pr.flight.close()
		pr.flight = nil
	}
}

// readHalves reads both halves for the key, the process half only when it completes the machine half read.
func (pr *probeRun) readHalves() {
	pr.mach, pr.proc = nil, nil
	m, id, ok := pr.cache.loadMachine(pr.mkey)
	if !ok {
		return
	}
	pr.mach, pr.machID = &m, id
	pr.seedKernelFuncs(m.KernelFuncs)
	if p, pid, ok := pr.cache.loadProcess(pr.key, m.Nonce); ok {
		pr.proc, pr.procID = &p, pid
	}
}

// kernelCheck is D1. It also reads the cache's key, and the answer filed under it.
func (pr *probeRun) kernelCheck() {
	s, st := pr.s, &pr.st
	r, release, v, p := s.checks.kernel()
	st.release, st.kernel, st.kernelProbe = release, v, p
	pr.add(r)
	if s.publish != nil && s.reach == "" {
		st.keyBefore, st.keyBeforeOK = s.publish.key(st.release, s.uid)
	}
	if pr.cache == nil {
		return
	}
	if pr.key, pr.keyOK = pr.cache.key(st.release, s.uid); !pr.keyOK {
		return
	}
	if pr.split = pr.cache.qualifies(pr.key); pr.split {
		pr.mkey = pr.key.machine()
		pr.readHalves()
	} else if e, id, ok := pr.cache.loadIdentified(pr.key); ok {
		pr.entry, pr.entryID = &e, id
		pr.seedKernelFuncs(e.KernelFuncs)
	}
}

// btfCheck is D2. It reads the kernel's BTF and this binary's objects alone, both of which the key pins.
func (pr *probeRun) btfCheck() {
	switch {
	case !pr.s.needs(backend.TierCgroup):
		pr.skip(CheckBTF)
	case pr.entry != nil && pr.entry.BTF != nil:
		pr.add(*pr.entry.BTF)
	case pr.mach != nil && pr.mach.BTF != nil:
		pr.add(*pr.mach.BTF)
	default:
		pr.add(pr.s.checks.btf())
	}
}

func (pr *probeRun) cgroupCheck() {
	pr.add(pr.s.checks.cgroup(pr.s.uid, pr.s.ceilings, userScopePlacement(pr.ctx)))
}

func (pr *probeRun) landlockCheck() {
	r, abi := pr.s.checks.landlock()
	pr.st.landlockABI = abi
	pr.add(r)
}

func (pr *probeRun) seccompCheck() {
	r, pt, err := pr.s.checks.seccomp()
	pr.st.ptrace, pr.st.seccompErr = pt, err
	pr.add(r)
}

// lsmCheck is D6. A run's scope reads the list and leaves the counting program to LSM mode's answer (ForRun).
func (pr *probeRun) lsmCheck() {
	s, st := pr.s, &pr.st
	if !s.needs(backend.TierBPFLSM) {
		pr.skip(CheckLSM)
		return
	}
	r, state := s.checks.lsm(st.root && s.reach == "" && st.rootTierWhy == "")
	st.lsm = state
	pr.add(r)
}

// swapCheck is D9. It reads a file or two and gates no tier, so every scope runs it.
func (pr *probeRun) swapCheck() { pr.add(pr.s.checks.swap()) }

// programsCheck is D7 and the plane: doctor's scope probes them afresh; a run's scope takes them from the cache
// where it holds a valid answer, else probes the tiers it needs.
func (pr *probeRun) programsCheck() {
	s, st := pr.s, &pr.st
	if st.rootTierWhy != "" && (s.reach == "" || s.needs(backend.TierCgroup)) {
		pr.add(Result{ID: CheckPrograms, Skipped: true, Detail: st.rootTierWhy, Fix: rootTierNamespaceFix})
		return
	}
	switch {
	case s.reach == "":
		pr.doctorPrograms()
	case !s.needs(backend.TierCgroup):
		pr.skip(CheckPrograms)
	case pr.split:
		pr.programsSplit()
	default:
		pr.programsWhole()
	}
}

// doctorPrograms is doctor's own D7: every program, then the plane, with no cache.
func (pr *probeRun) doctorPrograms() {
	s, st := pr.s, &pr.st
	r, rows := s.checks.programs(st.root, s.uid, st.kernel, hooks, captureHooks)
	s.noteDoctorKey(st)
	plane, planeRows := s.checks.plane(st.root, s.uid, st.release, s.planePin, pr.cache != nil)
	s.noteDoctorKey(st)
	pr.withPlane(r, rows, plane, planeRows)
}

// probeTierTwoPrograms loads D7's tier-2 rows, timed apart from the plane inside "probe.programs".
func (pr *probeRun) probeTierTwoPrograms() (Result, []HookResult) {
	defer startphase.Begin(nil, "probe.d7")()
	return pr.s.checks.programs(pr.st.root, pr.s.uid, pr.st.kernel, tierHooks(backend.TierCgroup), nil)
}

// withPlane adds the plane's rows ahead of capture's and its clause to D7's line.
func (pr *probeRun) withPlane(r Result, rows []HookResult, plane *PlaneState, planeRows []HookResult) {
	pr.d7 = r
	pr.st.plane = plane
	var tier, capture []HookResult
	for _, h := range rows {
		if h.Capture {
			capture = append(capture, h)
		} else {
			tier = append(tier, h)
		}
	}
	pr.st.hooks = append(append(tier, planeRows...), capture...)
	r.Detail += planeSummary(plane, pr.st.lsm.BPFActive)
	pr.add(r)
}

// answerPlane is the plane's answer where the cache holds none: a pinned build's, else a probe. A test build times it
// as "probe.plane" inside "probe.programs", beside D7's "probe.d7".
func (pr *probeRun) answerPlane() (*PlaneState, []HookResult) {
	defer startphase.Begin(nil, "probe.plane")()
	s, st := pr.s, &pr.st
	if s.adopt != nil && st.root {
		if plane, ok := s.adopt(s.planePin); ok {
			return plane, nil
		}
	}
	return s.checks.plane(st.root, s.uid, st.release, s.planePin, pr.cache != nil)
}

// cachedPlane is a cached plane answer taken for this run: the preemption precondition is read again (ADR 0024 (16)),
// and the mode this run's bpf.plane selects is applied over it.
func (pr *probeRun) cachedPlane(cached *PlaneState) *PlaneState {
	plane := *cached
	plane.Env.Preempt, plane.Env.PreemptSource = pr.preemptNow.Preempt, pr.preemptNow.PreemptSource
	plane.Env.PreemptWaived = pr.preemptNow.PreemptWaived
	plane.Pin, plane.Source = pr.s.planePin, planeSourceRunCache
	selectPlane(&plane)
	return &plane
}

// programsWhole is D7 and the plane for a process whose answer is kept whole in one entry.
func (pr *probeRun) programsWhole() {
	s := pr.s
	// A concurrent cold run may publish after our D1 miss. Coordinate only the expensive D7/D8 population, then
	// re-read both authority and answer: holding a lock is never evidence of a capability.
	if pr.cache != nil && pr.keyOK && !pr.entryAnswersPin() {
		if pr.coordinateWhole() {
			return
		}
	}
	if pr.entry != nil && pr.entry.Plane == nil {
		pr.completeFaultedEntry()
		return
	}
	// A cached answer adopted from a pinned build knows the one mode that build was loaded in: a pin naming the other
	// mode is not answered by it, and probes (else a bpf.plane change would run every later run on the listener until
	// the cache's boot ended). An entry kept under another preemption reading is no answer for this run either.
	if e := pr.entry; e != nil && e.Plane.answers(s.planePin) && planePreemptCurrent(e.Plane, pr.st.release, &pr.preemptNow) {
		pr.hit = e
		pr.st.cached = &cachedAnswer{cache: pr.cache, key: pr.key, id: pr.entryID}
		pr.withPlane(e.Programs, e.Hooks, pr.cachedPlane(e.Plane), e.PlaneRows)
		return
	}
	r, rows := pr.probeTierTwoPrograms()
	plane, planeRows := pr.answerPlane()
	pr.withPlane(r, rows, plane, planeRows)
}

// entryAnswersPin reports that the entry read holds a plane answer for this run's bpf.plane.
func (pr *probeRun) entryAnswersPin() bool {
	return pr.entry != nil && pr.entry.Plane != nil && pr.entry.Plane.answers(pr.s.planePin)
}

// coordinateWhole waits for a concurrent run that is filling the same answer, then reads the entry again. It reports
// that ctx ended and the check must stop.
func (pr *probeRun) coordinateWhole() (ended bool) {
	if pr.acquireFlight(pr.key) {
		return true
	}
	// Even an unsuccessful wait may span a privilege or machine change. Its fresh probe must not publish under the D1
	// key.
	if !pr.stable() {
		pr.releaseFlight()
		pr.entry, pr.cache, pr.keyOK = nil, nil, false
		return false
	}
	if pr.flight == nil {
		return false
	}
	pr.entry = nil
	if e, id, ok := pr.cache.loadIdentified(pr.key); ok {
		pr.entry, pr.entryID = &e, id
		pr.seedKernelFuncs(e.KernelFuncs)
	}
	// The run this one waited for has ended and kept nothing this run can read: its answer did not vouch, or its plane
	// faulted again. Waiting is only worth an answer the cache keeps, so this run probes without the flight, alongside
	// every other run that waited, rather than making the next one wait out its probe too.
	if pr.flight.waited && !pr.entryAnswersPin() {
		pr.releaseFlight()
	}
	return false
}

// completeFaultedEntry answers the plane afresh for an entry whose plane probe faulted: it kept D7's tier-2 rows and
// D8's answer alone. An answer that no longer faults completes the entry, which DiscardCache then follows.
func (pr *probeRun) completeFaultedEntry() {
	e := pr.entry
	pr.hit = e
	pr.st.cached = &cachedAnswer{cache: pr.cache, key: pr.key, id: pr.entryID}
	plane, planeRows := pr.answerPlane()
	if plane != nil && !plane.Skipped && !plane.faulted() {
		if kept := pr.cache.recordWith(pr.key, e.Programs, e.Hooks, plane, planeRows, e.Fanotify,
			e.FanotifyState, kernelAnswers{btf: e.BTF, funcs: e.KernelFuncs}); kept != nil {
			pr.st.cached.id = *kept
		}
	}
	pr.withPlane(e.Programs, e.Hooks, plane, planeRows)
}

// machUsable reports a machine half that answers this run's pin under the preemption reading now (the same reads as an
// entry's, ADR 0024 (16)); a half whose plane probe faulted is usable and its plane answered afresh.
func (pr *probeRun) machUsable() bool {
	m := pr.mach
	return m != nil && (m.Plane == nil || (m.Plane.answers(pr.s.planePin) && planePreemptCurrent(m.Plane, pr.st.release, &pr.preemptNow)))
}

// complete reports that the halves read are the whole answer.
func (pr *probeRun) complete() bool { return pr.machUsable() && pr.mach.Plane != nil && pr.proc != nil }

// programsSplit is D7 and the plane for a process that shares the machine half (machinecache.go). It reads both
// halves; a machine half that answers this run's bpf.plane and a process half that completes it are the whole answer.
// A machine half alone leaves this asker's own place to probe (the cgroup rows in this uid's subtree and the load
// proof, beside D8). No machine half, or a proof that did not hold, is the full probe of a process that shares
// nothing: D7's every tier-2 row and the plane.
func (pr *probeRun) programsSplit() {
	if !pr.complete() && pr.coordinateSplit() {
		return
	}
	if pr.cache != nil && pr.machUsable() && pr.proc != nil && pr.answerFromHalves() {
		return
	}
	if pr.cache != nil && pr.machUsable() && pr.answerFromProcessProbe() {
		return
	}
	r, rows := pr.probeTierTwoPrograms()
	pr.unstable = pr.unstable || !pr.stable()
	plane, planeRows := pr.answerPlane()
	pr.unstable = pr.unstable || !pr.stable()
	pr.withPlane(r, rows, plane, planeRows)
}

// coordinateSplit waits for a concurrent run that is filling the half this run lacks, then reads both halves again. It
// coordinates only the expensive population: the machine half's full probe by the machine key, the process half's by
// the asker's. Holding a lock is never evidence of a capability. It reports that ctx ended and the check must stop.
func (pr *probeRun) coordinateSplit() (ended bool) {
	flightKey := pr.key
	if !pr.machUsable() {
		flightKey = pr.mkey
	}
	if pr.acquireFlight(flightKey) {
		return true
	}
	if !pr.stable() {
		pr.releaseFlight()
		pr.mach, pr.proc, pr.cache, pr.keyOK, pr.split = nil, nil, nil, false, false
		return false
	}
	if pr.flight != nil {
		pr.readHalves()
		if pr.flight.waited && !pr.complete() {
			pr.releaseFlight()
		}
	}
	return false
}

// answerFromHalves answers D7 and the plane from a machine half and a process half that together vouch, and reports
// whether they did.
func (pr *probeRun) answerFromHalves() bool {
	mach, proc := pr.mach, pr.proc
	merged, ok := mergeRows(mach.Hooks, proc.Hooks)
	if !ok {
		return false
	}
	programs := programsVerdict(merged)
	if !vouches(programs, merged, proc.Fanotify, proc.FanotifyState) {
		return false
	}
	pr.hit = &runCacheEntry{Key: pr.key, Programs: programs, Hooks: merged, Plane: mach.Plane,
		PlaneRows: mach.PlaneRows, Fanotify: proc.Fanotify, FanotifyState: proc.FanotifyState,
		BTF: mach.BTF, KernelFuncs: mach.KernelFuncs}
	m, p := pr.machID, pr.procID
	pr.st.cached = &cachedAnswer{cache: pr.cache, key: pr.key, machine: &m, process: &p}
	pr.usePlane(programs, merged)
	return true
}

// answerFromProcessProbe probes this asker's own place (its cgroup rows and its load proof) and joins it to the machine
// half. It reports whether that answered. A proof that does not hold leaves the machine half unused and the run to
// probe in full: what cannot be established is no answer.
func (pr *probeRun) answerFromProcessProbe() bool {
	s, st := pr.s, &pr.st
	endProcess := startphase.Begin(nil, "probe.process")
	_, rows := s.checks.programs(st.root, s.uid, st.kernel, cgroupHooks(), nil)
	var proof []HookResult
	if s.checks.loadProof != nil {
		proof = s.checks.loadProof(pr.mach.Plane)
	}
	endProcess()
	proved, why := proofHolds(proof)
	merged, ok := mergeRows(pr.mach.Hooks, rows)
	if !proved {
		pr.proofNote = "the machine's answer was not used: " + why
		pr.proofFailed = true
		return false
	}
	if !ok {
		return false
	}
	pr.unstable = pr.unstable || !pr.stable()
	pr.partial, pr.proofRows = true, proof
	m := pr.machID
	st.cached = &cachedAnswer{cache: pr.cache, key: pr.key, machine: &m}
	pr.usePlane(programsVerdict(merged), merged)
	return true
}

// usePlane answers the plane from the machine half read, or afresh where its probe faulted, and completes the half
// then (the same nonce, so the process halves built on it stay in use).
func (pr *probeRun) usePlane(programs Result, merged []HookResult) {
	mach := pr.mach
	if mach.Plane != nil {
		pr.withPlane(programs, merged, pr.cachedPlane(mach.Plane), mach.PlaneRows)
		return
	}
	plane, planeRows := pr.answerPlane()
	if plane != nil && !plane.Skipped && !plane.faulted() && pr.cache != nil && pr.stable() {
		if h, _ := pr.cache.writeMachine(pr.key, newMachineWriter("run", pr.s.uid), merged, plane, planeRows,
			kernelAnswers{btf: mach.BTF, funcs: mach.KernelFuncs}, mach.Nonce); h != nil && pr.st.cached != nil {
			pr.st.cached.machine = h
		}
	}
	pr.withPlane(programs, merged, plane, planeRows)
}

// fanotifyCheck is D8, and the point where the answer D7 probed is kept or dropped.
func (pr *probeRun) fanotifyCheck() {
	s, st := pr.s, &pr.st
	defer pr.releaseFlight() // the answer is kept or dropped by now: D8 needs no coordination
	switch {
	case !s.needs(backend.TierCgroup):
		pr.skip(CheckFanotify)
		return
	case st.rootTierWhy != "":
		pr.add(Result{ID: CheckFanotify, Skipped: true, Detail: st.rootTierWhy, Fix: rootTierNamespaceFix})
		return
	case pr.hit != nil:
		st.fanotify = pr.hit.FanotifyState
		pr.add(pr.hit.Fanotify)
		return
	}
	r, state := s.checks.fanotify(st.root, st.kernel)
	st.fanotify = state
	pr.add(r)
	if pr.cache == nil || !pr.keyOK {
		return
	}
	if pr.split {
		pr.recordSplit(r, state)
		return
	}
	tier, planeRows := splitPlaneRows(st.hooks)
	pr.cache.recordWith(pr.key, pr.d7, tier, st.plane, planeRows, r, state, s.kernelAnswers(*st, pr.entry))
}

// splitPlaneRows separates the plane's rows from the tier's, the two forms the cache keeps.
func splitPlaneRows(rows []HookResult) (tier, plane []HookResult) {
	for _, h := range rows {
		if h.Plane != "" {
			plane = append(plane, h)
		} else {
			tier = append(tier, h)
		}
	}
	return tier, plane
}

// recordSplit keeps what this run probed after D8: the machine half when this run probed it in full, and always the
// process half, which completes the machine half this run read or wrote. An answer that does not vouch removes the
// half it would have replaced.
func (pr *probeRun) recordSplit(fan Result, fanState FanotifyState) {
	tier, planeRows := splitPlaneRows(pr.st.hooks)
	if pr.unstable || !pr.stable() {
		// The key changed while this run probed: what it found was proven under no one key, so nothing is kept and the
		// next run probes.
		return
	}
	nonce := pr.machineNonce(tier, planeRows)
	if nonce == "" {
		// No machine half was kept (it did not vouch, or could not be written): a process half would complete
		// nothing, and one kept earlier is out of use with the half it completed.
		return
	}
	if h := pr.cache.writeProcess(pr.key, nonce, tier, fan, fanState, pr.proofRows); h != nil && pr.partial && pr.st.cached != nil {
		pr.st.cached.process = h
	}
}

// machineNonce keeps the machine half this run owns and returns the nonce the process half is filed under, or "" when
// no machine half stands.
func (pr *probeRun) machineNonce(tier, planeRows []HookResult) string {
	switch {
	case pr.partial:
		return pr.mach.Nonce
	case pr.proofFailed && pr.mach != nil:
		// The asker's proof failed and its full probe loaded the real programs: the machine half other askers read is
		// neither rewritten (a new nonce would put every process half out of use) nor removed. Only this asker's own
		// half is kept. A machine row that failed for a reason that is not the place's is the machine's failure all
		// the same, and removes the half.
		if mr, _, ok := splitRows(tier); ok && !machineVouches(mr) && !placeExplains(mr) {
			pr.cache.dropMachine(pr.mkey)
			return ""
		}
		return pr.mach.Nonce
	}
	var prev *runCacheEntry
	if pr.mach != nil {
		prev = &runCacheEntry{KernelFuncs: pr.mach.KernelFuncs}
	}
	_, nonce := pr.cache.writeMachine(pr.key, newMachineWriter("run", pr.s.uid), tier, pr.st.plane, planeRows,
		pr.s.kernelAnswers(pr.st, prev), "")
	return nonce
}
