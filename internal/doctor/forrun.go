// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"fmt"
	"reflect"
	"slices"

	bpfobj "github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/internal/platform/peer"
	"github.com/attention-span-ai/tego/internal/platform/startphase"
	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	enforcecg "github.com/attention-span-ai/tego/internal/runtime/enforce/cgroup"
	"github.com/attention-span-ai/tego/internal/runtime/supervisor"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// This file is the report `tego run` selects from (R27 "What a run probes"). doctor runs every check of R27 and loads
// every program D6 and D7 name; a run needs only the checks of the tiers its selection can pick or has to explain. A
// root run that took the whole of doctor.Run first would make hundreds of bpf(2) calls and spend seconds, against a
// few milliseconds for a run at tier landlock.

// Reach is the highest tier a run's selection can pick or has to explain, so the tiers whose checks the run
// must probe (ForRun): the tier `--tier` names (only), the contract's own tier:, and the machine config's
// concrete tier, each of which a refusal explains by name in doctor's words (enforce.Explain); under tier
// auto, the highest tier at or below the machine's ceiling that this process and this binary could get at
// all. Tier landlock is always among them, since every refusal that names no tier is explained by tier
// landlock's line.
func Reach(m *config.Machine, rt *agent.RuleTable, only backend.Tier) backend.Tier {
	return reach(m, rt, only, config.InitNSRoot() && currentPIDNamespaceWhy() == "", enforce.Buildable)
}

// reach is Reach with root and the build supplied, so every case can be described without the machine.
//
// Under auto the preconditions read are the two that no probe can change: root (tier cgroup and above need
// CAP_BPF, CAP_NET_ADMIN and CAP_SYS_ADMIN, missingFor) and the build (enforce.Buildable, which Select
// applies to the probe as well). A tier either rules out is one Select would not pick whatever the checks
// said, and it is not explained either, since auto names no tier.
func reach(m *config.Machine, rt *agent.RuleTable, only backend.Tier, root bool, built func(backend.Tier) error) backend.Tier {
	out := backend.TierLandlock
	raise := func(t backend.Tier) {
		if t.AtOrBelow(backend.TierBPFLSM) && t.Rank() > out.Rank() {
			out = t
		}
	}
	var pin backend.Tier
	if rt != nil && rt.Contract != nil {
		if t := backend.Tier(rt.Contract.Tier); t != backend.TierAuto {
			pin = t
		}
	}
	ceil := ceiling(m)
	if only != "" || pin != "" || ceil != "" {
		// A named tier is selected or refused as itself, and a --tier that meets another pin is refused as the
		// conflict, which also explains that pin when it is missing (enforce.TierConflictError): every tier
		// named here is one the refusal may have to explain, whichever the selection settles on.
		raise(only)
		raise(pin)
		raise(ceil)
		return out
	}
	for _, t := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
		if root && built(t) == nil {
			raise(t)
		}
	}
	return out
}

// AutoTiers is the enforcement tiers tier: auto resolves among for this process on this machine, lowest first:
// those this binary constructs (enforce.Buildable), tier cgroup and above only as root in the initial user namespace
// (they need CAP_BPF, CAP_NET_ADMIN and CAP_SYS_ADMIN there, as Reach reads it), and tier bpflsm only with bpf in the
// active LSM list (D6, read unprivileged; an unreadable list is no bpf). Root tiers also require a proven initial
// process-id namespace. No program is loaded: these are the preconditions no probe can change, so a normal user on a
// kernel booted without bpf in lsm= is never offered tier bpflsm for an auto contract it could never run. The tiers
// this binary constructs that the set leaves out come with it, by the precondition they lack (AutoSet). An auto run
// that has the run's probe narrows the set further with WithProbe.
func AutoTiers() AutoSet {
	return autoTiers(config.InitNSRoot(), currentPIDNamespaceWhy(), bpfLSMActive, enforce.Buildable)
}

// WithProbe is the set with each root tier the probe does not offer taken out and listed in ProbeFailed, so the tiers
// an auto run is compiled for are those its own selection can pick. offered is the Probe of a report taken at Reach's
// reach for an auto run (ForRun), which is at or above every tier of the set, so a tier it lacks failed its checks. A
// nil probe changes nothing, and tier landlock is never taken out.
func (s AutoSet) WithProbe(offered backend.Probe) AutoSet {
	if offered == nil {
		return s
	}
	out := s
	out.Tiers, out.ProbeFailed = nil, slices.Clone(s.ProbeFailed)
	for _, t := range s.Tiers {
		if t == backend.TierLandlock || offered[t] {
			out.Tiers = append(out.Tiers, t)
		} else {
			out.ProbeFailed = append(out.ProbeFailed, t)
		}
	}
	return out
}

// AutoSet is AutoTiers' answer: the tiers an auto run by this process can get here, and the tiers this binary
// constructs that are left out, by the precondition each lacks, so a reader can name the facts the set came from
// (compile --test's header, ADR 0019 (3)). Each list is lowest first.
type AutoSet struct {
	// Tiers is every tier tier: auto resolves among.
	Tiers []backend.Tier
	// NeedRoot is the tiers left out because this process is not root in the initial user namespace: tier cgroup and
	// above. The LSM list is not read for them.
	NeedRoot []backend.Tier
	// NeedBPFLSM is the tiers a root process is left without because bpf is not in the active LSM list, or the list
	// cannot be read: tier bpflsm.
	NeedBPFLSM []backend.Tier
	// NeedPIDNamespace lists root tiers unavailable outside a proven initial PID namespace.
	NeedPIDNamespace []backend.Tier
	// ProbeFailed is the root tiers whose preconditions hold and whose probe does not (WithProbe): an auto run is not
	// compiled for them and says which, with doctor's reason, before it starts.
	ProbeFailed []backend.Tier
}

// bpfLSMActive reports bpf in the active LSM list, false when the list cannot be read.
func bpfLSMActive() bool {
	st, err := ReadLSMState()
	return err == nil && st.BPFActive
}

// autoTiers is AutoTiers with privilege, namespace, LSM and build facts supplied; bpfLSM is read only when it decides.
func autoTiers(root bool, namespaceWhy string, bpfLSM func() bool, built func(backend.Tier) error) AutoSet {
	var s AutoSet
	for _, t := range backend.Tiers() {
		if !t.AtOrBelow(backend.TierBPFLSM) || built(t) != nil {
			continue
		}
		switch {
		case t != backend.TierLandlock && namespaceWhy != "":
			s.NeedPIDNamespace = append(s.NeedPIDNamespace, t)
		case t != backend.TierLandlock && !root:
			s.NeedRoot = append(s.NeedRoot, t)
		case t == backend.TierBPFLSM && !bpfLSM():
			s.NeedBPFLSM = append(s.NeedBPFLSM, t)
		default:
			s.Tiers = append(s.Tiers, t)
		}
	}
	return s
}

// ForRun is the report `tego run` selects from: doctor.Run's derivation over the checks of tier reach and
// every tier below it (Reach), with the checks no such tier reads left unprobed. Probe and WhyNot agree with
// those of doctor.Run called by the same process for every tier at or below reach, so a run is selected and
// refused exactly as doctor reports it; a tier above reach is reported unavailable, and neither selected nor
// explained.
//
//   - reach landlock: D1, D3, D4 and D5, the whole of tier landlock's list. D2, D6, D7 and D8 are not run, so
//     no BPF program is loaded and no fanotify group made.
//   - reach cgroup: those, and D2, D7's tier-2 rows and D8. D6, tier 3's rows and capture's rows are not run.
//     As root, D7's tier-2 rows and D8 come from the run-probe cache when it holds a valid answer for this
//     boot, kernel, LSM list, lockdown, build and binary, and for this process's own privilege: its effective
//     capabilities, LSM labels, user and mount namespaces, cgroup, cgroup namespace and invoking uid
//     (runcache.go). Concurrent misses coordinate D7/D8 population for at most 30 seconds and revalidate
//     the caller and published answer; a run that waited for an answer that was not kept, and unavailable
//     coordination, use the ordinary probe path (R27 "Concurrent misses"). A fresh
//     answer refreshes it. A process under a seccomp filter never uses it. What the key
//     cannot see is a restriction it does not hold, such as a Landlock domain, and a run under one can be
//     offered tier cgroup and stop at Prepare.
//   - reach bpflsm: those of reach cgroup, cached and adopted alike, and D6's LSM list. Tier bpflsm is the plane in
//     LSM mode over tier cgroup: it reads tier cgroup's checks, bpf in the LSM list and LSM mode's
//     answer, never tier 3's own D7 rows or capture's. D6's counting program is not loaded: LSM mode's probe counts
//     the plane's LSM programs running, which is the same proof, and a cached or pinned answer is one this boot's
//     probe gave. An auto run as root reaches bpflsm, so this is every such run's scope.
//   - anything else: doctor.Run's own probe, every check.
//
// A check a run skips is safe to skip because it reads only into tiers the run can neither select nor
// explain; and what a skipped or cached check would have found wrong still stops the run: the backend loads
// every program and creates its fanotify group at Prepare, whose failure is exit 125 before run_start,
// never a run at a lower tier.
func ForRun(ctx context.Context, m *config.Machine, reach backend.Tier) (*Report, error) {
	uid, _ := config.InvokingUID()
	s := scope{uid: uid, root: config.InitNSRoot(), checks: machineChecks, planePin: planePin(m), ceilings: m.LimitCeilings()}
	switch reach {
	case backend.TierLandlock:
		s.reach = reach
	case backend.TierCgroup, backend.TierBPFLSM:
		s.reach, s.cache, s.adopt, s.seed = reach, defaultRunCache(), adoptPinnedPlane, bpfobj.SeedKernelFuncs
	// No other reach narrows the probes.
	case backend.TierObserve, backend.TierAuto:
	}
	st := s.run(ctx)
	if ctx.Err() != nil {
		return nil, fmt.Errorf("doctor: %w", ctx.Err())
	}
	r := st.report(m, "")
	r.noteScope(ctx)
	return r, nil
}

// checks are the nine probes of R27, as fields so a test can describe a machine and count which of them a
// scope runs.
type checks struct {
	// pidNamespace reads this process's active PID namespace before root-tier cache or probes.
	pidNamespace func() (uint64, error)
	kernel       func() (Result, string, Version, kernelProbe)
	btf          func() Result
	cgroup       func(uid int, ceilings []config.Value, throughScope bool) Result
	landlock     func() (Result, int)
	seccomp      func() (Result, PtraceState, error)
	lsm          func(root bool) (Result, LSMState)
	programs     func(root bool, uid int, kernel Version, tier, capture []hook) (Result, []HookResult)
	// plane is the decision plane's mode probe (planeprobe.go), run inside D7.
	plane    func(root bool, uid int, release, pin string, keep bool) (*PlaneState, []HookResult)
	fanotify func(root bool, kernel Version) (Result, FanotifyState)
	swap     func() Result
	// bpffs says why the root tiers' pins have no bpf filesystem to lie in, nil when they have one; a nil func asks nothing.
	bpffs func() error
	// kernelFuncs answers bpf.KernelFuncNames from the kernel's BTF, nil when it cannot be read: what the run-probe
	// cache keeps beside D2 so a run that reads it parses no BTF (runCacheEntry.KernelFuncs). nil keeps none.
	kernelFuncs func() map[string]bool
	// unixDiag reports whether the kernel answers sock_diag for AF_UNIX, which every tier's implicit admit of a
	// socket under a write entry needs. It gates no tier and is no check of R27's nine: doctor's
	// scope asks it for the unix sockets row's note (machineMatrix); a run's supervisor warns on its own. nil asks
	// nothing.
	unixDiag func() bool
	// wslHeld reports whether WSL readiness is withheld here (peer.WSLGateHolds: WSL, with the rule's gate holding);
	// nil withholds nothing.
	wslHeld func() bool
	// loadProof is the process half's attach-free load of each program type the build uses, given the machine
	// half's plane answer (loadproof.go). nil is a scope that cannot prove a load, and then no answer is read from
	// the machine half.
	loadProof func(plane *PlaneState) []HookResult
}

// machineChecks are the real probes.
var machineChecks = checks{
	pidNamespace: ownPIDNamespace,
	kernel:       probeKernel,
	btf:          probeBTF,
	cgroup:       probeCgroupPlacement,
	landlock:     probeLandlockABI,
	seccomp:      probeSeccomp,
	lsm:          probeLSM,
	programs:     probeHooks,
	plane:        probePlane,
	fanotify:     probeFanotify,
	swap:         probeSwap,
	bpffs:        enforcecg.CheckBPFFS,
	kernelFuncs:  machineKernelFuncs,
	unixDiag:     supervisor.UnixDiagAvailable,
	wslHeld:      peer.WSLGateHolds,
	loadProof:    probeLoadProof,
}

// machineKernelFuncs is bpf.KernelFuncFacts on the kernel's own BTF, through the process's kept parse (D2 has
// parsed it by the time a run records its answer), nil when the BTF cannot be read.
func machineKernelFuncs() map[string]bool {
	spec, err := loadKernelSpec()
	if err != nil {
		return nil
	}
	return bpfobj.KernelFuncFacts(spec)
}

// scope is one run of the probes: every check when reach is "", else the checks of reach and the tiers below it
// (ForRun).
type scope struct {
	reach  backend.Tier
	uid    int
	root   bool
	checks checks
	// cache is where D7's tier-2 rows, the plane's answer and D8 are kept between runs at reach cgroup, nil for
	// none. doctor.Run never has one: doctor always probes afresh.
	cache *runCache
	// planePin is the machine's bpf.plane setting, which selects tier cgroup's plane mode from the probe's answer.
	planePin string
	// ceilings are the machine's limits.* ceilings (config.Machine.LimitCeilings), which D3 names when their
	// controller is missing: every run gets them.
	ceilings []config.Value
	// adopt reads a pinned plane build's recorded answer (planepin.go), nil for none: a run at reach cgroup
	// that finds its build pinned in the mode it would select probes no plane (R21).
	adopt func(pin string) (*PlaneState, bool)
	// seed hands the kernel's functions a cache entry kept to the process's loaders (bpf.SeedKernelFuncs), nil for
	// none: ForRun's scope only, since what it seeds is process-wide.
	seed func(map[string]bool)
	// publish is the cache doctor's scope keeps the machine half in after its probe (Run), nil for none. The scope reads
	// the cache's key at D1 and again after D7 and the plane, for publishMachine to compare; it reads no answer.
	publish *runCache
}

// needs reports whether this scope runs checks that tier t reads.
func (s scope) needs(t backend.Tier) bool { return s.reach == "" || t.AtOrBelow(s.reach) }

// run runs the scope's checks in R27's exact order, stopping early when ctx ends. A check the scope does not
// need still has its place in Results, marked not probed, so Results keeps R27's nine entries in order.
func (s scope) run(ctx context.Context) probeState {
	if !s.reach.AtOrBelow(backend.TierBPFLSM) {
		s.reach = "" // not a tier a run selects: doctor's scope
	}
	pr := newProbeRun(ctx, s)
	defer pr.releaseFlight()
	for i, step := range pr.steps() {
		if ctx.Err() != nil {
			return pr.st
		}
		end := startphase.Begin(nil, "probe."+stepNames[i])
		step()
		end()
	}
	pr.finish()
	return pr.st
}

// noteDoctorKey reads the publishing scope's key again, between doctor's probes, and marks the state unstable when it
// differs from the one read at D1 or cannot be read: the rows loaded and the plane fired under one key, or under none
// (publishMachine). It reads nothing from the cache.
func (s scope) noteDoctorKey(st *probeState) {
	if s.publish == nil {
		return
	}
	k, ok := s.publish.key(st.release, s.uid)
	if !ok || !st.keyBeforeOK || !reflect.DeepEqual(k, st.keyBefore) {
		st.keyUnstable = true
	}
}

// stepNames name run's steps for startphase: kernel, btf, cgroup, landlock, seccomp, lsm, programs (with the plane
// and the run cache), fanotify and swap.
var stepNames = [...]string{"kernel", "btf", "cgroup", "landlock", "seccomp", "lsm", "programs", "fanotify", "swap"}

// kernelAnswers is what a fresh answer keeps of the kernel's BTF: D2 as this run has it, and the kernel's functions,
// from the entry it replaces when that holds them, else from the BTF (checks.kernelFuncs).
func (s scope) kernelAnswers(st probeState, prev *runCacheEntry) kernelAnswers {
	var k kernelAnswers
	if r, ok := st.byID[CheckBTF]; ok && passedBTF(r) {
		k.btf = &r
	}
	switch {
	case prev != nil && prev.KernelFuncs != nil:
		k.funcs = prev.KernelFuncs
	case s.checks.kernelFuncs != nil:
		k.funcs = s.checks.kernelFuncs()
	}
	return k
}

// notProbed is the Result of a check a run's scope does not need. It is Skipped, not failed: the check did
// not run, and OK stays false because it established nothing (Result.Skipped).
func notProbed(id CheckID, reach backend.Tier) Result {
	return Result{ID: id, Skipped: true,
		Detail: fmt.Sprintf("not probed by tego run: no tier up to %s, the highest its selection can reach, reads it "+
			"(tego machine check runs it)", reach)}
}

// kernelFromD7 renders D1 again with D7's answer for cgroup/connect_unix, where D1 was asked on this kernel and D7
// answered (unixConnectAnswer): D7 loads that hook as root, and a kernel that backports it, or a release that
// promises it to a kernel built without it, would otherwise have D1 list it against D7's own row. D1's OK and Fix
// do not read the answer (kernelResult), so the tier does not move. Where D7 did not run or did not answer (a run's
// scope below tier cgroup, or a user D7 cannot load for), D1 keeps the release's row.
func (st *probeState) kernelFromD7() {
	if !st.kernelProbe.asked {
		return
	}
	ok, answered := unixConnectAnswer(st.hooks)
	if !answered {
		return
	}
	p := st.kernelProbe
	p.unixConnect = &ok
	r, _ := kernelResult(st.release, p)
	st.kernelProbe = p
	st.byID[CheckKernel] = r
	for i := range st.results {
		if st.results[i].ID == CheckKernel {
			st.results[i] = r
		}
	}
}

// unixConnectAnswer is what D7 learned of BPF_CGROUP_UNIX_CONNECT on this kernel: the row is Absent when the
// backend's own probe (cgroupenforce.UnixConnectSupported) found the kernel refuses the attach type, and Loaded when
// a program of it loaded. Any other row (the probe's own error, a load that failed) answers nothing, and so does a D7
// that made no row: not root, or a scope that did not run it.
func unixConnectAnswer(hooks []HookResult) (supported, answered bool) {
	for _, h := range hooks {
		if h.Hook != "cgroup/connect_unix" || h.Plane != "" || h.Capture {
			continue
		}
		switch {
		case h.Absent:
			return false, true
		case h.Loaded:
			return true, true
		}
		return false, false
	}
	return false, false
}
