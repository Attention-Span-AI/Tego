// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// The run-probe cache's two halves (runcache.go gives the whole picture; ADR 0041's note on the cache gives the
// dependency table and the threat argument). A root process that holds every capability in the initial user
// namespace shares ONE machine answer per boot with every other such process of the same binary content, and keeps
// its own small process answer for its place.
//
// The four properties the code below holds, each proved by a test of its own:
//
//  1. Never a wrong "hooks work". A process uses the machine half only when everything that half depends on is
//     equal for it: the half is named and keyed by every field of machineKeyOf, which the reader recomputes for
//     itself, and the file's contents must hold that same key; the asker's capabilities must be the kernel's full
//     set; its namespaces are in the key; a seccomp filter, an unreadable field or a failed proof means no answer
//     (the full probe runs as before the split).
//  2. Only root can plant or change an answer. Every file is read through readFile and written through writeFile:
//     the directory is walked one component at a time with O_NOFOLLOW, each component root's and writable by
//     nobody else; the file is opened O_NOFOLLOW below the directory descriptor and then checked by fstat of that
//     descriptor (regular, root's, mode 0600, one link, on the directory's file system, at most 1 MiB).
//  3. A launch that fails after reading an answer drops both halves (Report.DiscardCache).
//  4. The process half is about the asker's place, and is never read from another place: its key is the whole
//     runCacheKey, process block included, and it names the machine answer it completes (Machine, the nonce), so
//     dropping or replacing the machine half takes every process half built on it out of use.

// machineFileFormat names the machine half's file: one per build and per key.
const (
	machineFilePrefix = "machine-probe-"
	processFilePrefix = "process-probe-"
)

// machineQualifies reports whether the process whose key k is may share the machine half: it holds every
// capability the kernel has (a bounding set that lost CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN or CAP_SYS_ADMIN, which
// the verifier itself reads, is another asker) and it is in the initial user namespace (bpf(2)'s capabilities count
// only there). Its namespaces are in k.Process and so in the key. A seccomp filter never gets a key at all
// (errUnderSeccomp).
func machineQualifies(k runCacheKey) bool {
	full, err := fullCapMask()
	return err == nil && machineQualifiesWith(k, config.InitialUserNamespace(), full)
}

// machineQualifiesWith is machineQualifies over the facts it reads: whether this is the initial user namespace and the
// kernel's full capability mask.
func machineQualifiesWith(k runCacheKey, initialUserNS bool, full uint64) bool {
	if !initialUserNS {
		return false
	}
	have, err := strconv.ParseUint(k.Process.CapEff, 16, 64)
	return err == nil && have == full
}

// capLastCapPath is the kernel's highest capability number.
const capLastCapPath = "/proc/sys/kernel/cap_last_cap"

// fullCapMask is the effective set of a process that holds every capability this kernel has: bits 0 to cap_last_cap.
func fullCapMask() (uint64, error) {
	b, err := os.ReadFile(capLastCapPath)
	if err != nil {
		return 0, err
	}
	last, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || last < 0 || last > 63 {
		return 0, fmt.Errorf("%s: %q is not a capability number", capLastCapPath, strings.TrimSpace(string(b)))
	}
	if last == 63 {
		return ^uint64(0), nil
	}
	return (uint64(1) << (last + 1)) - 1, nil
}

// qualifies reports whether the key's process shares the machine half under this cache.
func (c *runCache) qualifies(k runCacheKey) bool { return c.gate != nil && c.gate(k) }

// machine is the key's machine projection: every machine field, and of the process only the four that decide
// which namespaces the answer was probed in and with which capabilities. Its labels, its own cgroup and its uid
// are the process half's.
func (k runCacheKey) machine() runCacheKey {
	p := k.Process
	k.Process = processPrivilege{CapEff: p.CapEff, UserNS: p.UserNS, MountNS: p.MountNS, CgroupNS: p.CgroupNS}
	return k
}

// machineWriter is who kept a machine answer, for doctor's line; never authority.
type machineWriter struct {
	// Cmd is "run" (a root run's probe) or "doctor" (tego doctor, tego machine check and tego machine warm).
	Cmd string `json:"cmd"`
	UID int    `json:"uid"`
	PID int    `json:"pid"`
	// AtUnix is the wall clock at the write and BootNs CLOCK_BOOTTIME; the age doctor shows is from BootNs, which a
	// clock change does not move.
	AtUnix int64 `json:"at_unix"`
	BootNs int64 `json:"boot_ns"`
}

// machineEntry is the machine half: what the kernel's hooks do whoever asks. Its tracing rows are D7's real
// programs loaded and attached by the writer; its plane answer is the decision plane's probe with its known answers.
type machineEntry struct {
	// Key is the machine projection of the writer's key (runCacheKey.machine).
	Key runCacheKey `json:"key"`
	// Nonce is made at each write of a new answer and named by every process half built on it.
	Nonce  string        `json:"nonce"`
	Writer machineWriter `json:"writer"`
	// Hooks are D7's tier-2 rows that are not cgroup programs, in tierHooks order.
	Hooks []HookResult `json:"hooks"`
	// Plane and PlaneRows are the decision plane's probe, as runCacheEntry keeps them: nil where the plane faulted,
	// and the run that reads such an entry answers the plane afresh.
	Plane     *PlaneState  `json:"plane"`
	PlaneRows []HookResult `json:"plane_rows"`
	// BTF and KernelFuncs are the kernel's BTF answers, as runCacheEntry keeps them.
	BTF         *Result         `json:"btf,omitempty"`
	KernelFuncs map[string]bool `json:"kernel_funcs,omitempty"`
}

// processEntry is the process half: what is about the asker's place.
type processEntry struct {
	// Key is the asker's whole key.
	Key runCacheKey `json:"key"`
	// Machine is the nonce of the machine answer this one completes.
	Machine string `json:"machine"`
	// Hooks are D7's cgroup rows, loaded and attached in this uid's subtree by this process (or by one of the same
	// key).
	Hooks []HookResult `json:"hooks"`
	// Fanotify and FanotifyState are D8's answer.
	Fanotify      Result        `json:"fanotify"`
	FanotifyState FanotifyState `json:"fanotify_state"`
	// Proof is the load proof (loadproof.go) that was taken with the rows, nil when a full probe kept this entry: a
	// full probe made every load itself.
	Proof []HookResult `json:"proof,omitempty"`
}

// isCgroupKind reports whether a hook of kind k is a cgroup program: attached in the scratch cgroup under the
// invoking uid's subtree, so a fact about the asker's place.
func isCgroupKind(k hookKind) bool {
	switch k {
	case hookCgroupAddr, hookCgroupSKB, hookSockOps, hookCgroupSock, hookCgroupSockopt:
		return true
	}
	return false
}

// machineHooks and cgroupHooks are tier cgroup's rows split by who they are about, each in tierHooks order.
func machineHooks() []hook { return filterHooks(func(h hook) bool { return !isCgroupKind(h.kind) }) }
func cgroupHooks() []hook  { return filterHooks(func(h hook) bool { return isCgroupKind(h.kind) }) }

func filterHooks(keep func(hook) bool) []hook {
	var out []hook
	for _, h := range tierHooks(backend.TierCgroup) {
		if keep(h) {
			out = append(out, h)
		}
	}
	return out
}

// splitRows divides tier cgroup's rows (in tierHooks order, as D7 returns them) into the machine half's and the
// process half's. ok is false when the rows are not exactly tier cgroup's, in order: nothing is then kept.
func splitRows(rows []HookResult) (machine, process []HookResult, ok bool) {
	want := tierHooks(backend.TierCgroup)
	if len(rows) != len(want) {
		return nil, nil, false
	}
	for i, h := range want {
		if rows[i].Hook != h.Name {
			return nil, nil, false
		}
		if isCgroupKind(h.kind) {
			process = append(process, rows[i])
		} else {
			machine = append(machine, rows[i])
		}
	}
	return machine, process, true
}

// mergeRows is splitRows' inverse: the machine half's rows and the process half's in tierHooks order. ok is false
// when either list is not its half's rows in order.
func mergeRows(machine, process []HookResult) ([]HookResult, bool) {
	var out []HookResult
	mi, pi := 0, 0
	for _, h := range tierHooks(backend.TierCgroup) {
		list, i := &machine, &mi
		if isCgroupKind(h.kind) {
			list, i = &process, &pi
		}
		if *i >= len(*list) || (*list)[*i].Hook != h.Name {
			return nil, false
		}
		out = append(out, (*list)[*i])
		*i++
	}
	return out, mi == len(machine) && pi == len(process)
}

// rowsVouch reports whether rows are exactly want's hooks, in order, each loaded and attached, or an optional hook
// this kernel predates, or a capability-only row kept as probed: vouches' rule per row.
func rowsVouch(rows []HookResult, want []hook) bool {
	if len(rows) != len(want) {
		return false
	}
	for i, h := range want {
		r := rows[i]
		if r.Hook != h.Name || r.Tier != h.Tier || r.Capture {
			return false
		}
		if !r.OK() && !(h.optional && r.Absent) && !h.capabilityOnly {
			return false
		}
	}
	return true
}

// machineVouches reports whether a machine half's rows are tier cgroup's tracing rows and pass.
func machineVouches(rows []HookResult) bool { return rowsVouch(rows, machineHooks()) }

// processVouches reports whether a process half's rows are tier cgroup's cgroup rows and pass, and D8 passed and
// refused the probe's open.
func processVouches(rows []HookResult, fan Result, fanState FanotifyState) bool {
	return rowsVouch(rows, cgroupHooks()) && fan.ID == CheckFanotify && fan.OK && fanState.Refuses
}

// machineName is the machine half's file: one per build and per key, so two builds, two binaries of different
// content and two namespace sets keep an answer each.
func (c *runCache) machineName(mk runCacheKey) string {
	b, _ := json.Marshal(mk)
	sum := sha256.Sum256(b)
	return machineFilePrefix + mk.BPFHash + "-" + hex.EncodeToString(sum[:8]) + ".json"
}

// processName is the process half's file: one per build, per set of process privileges and per binary content.
func (c *runCache) processName(k runCacheKey) string {
	return processFilePrefix + strings.TrimPrefix(c.name(k), "doctor-probe-")
}

// newNonce is 128 random bits in hex.
func newNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// validNonce reports whether s is what newNonce makes.
func validNonce(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// planeKept reports whether a plane answer is one an entry keeps: none (a faulted probe's), or a probe that ran
// and did not fault.
func planeKept(p *PlaneState, rows []HookResult) bool {
	if p == nil {
		return rows == nil
	}
	return !p.Skipped && !p.faulted()
}

// loadMachine returns the machine half for mk when there is a valid one, and the identity of the file it came from.
// Valid is readFile's discipline, the key equal to mk and every vouch of the content.
func (c *runCache) loadMachine(mk runCacheKey) (machineEntry, halfID, bool) {
	name := c.machineName(mk)
	b, id, ok := c.readFile(name)
	if !ok {
		return machineEntry{}, halfID{}, false
	}
	var e machineEntry
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || !reflect.DeepEqual(e.Key, mk) || !validNonce(e.Nonce) ||
		!planeKept(e.Plane, e.PlaneRows) || (e.BTF != nil && !passedBTF(*e.BTF)) || !machineVouches(e.Hooks) {
		return machineEntry{}, halfID{}, false
	}
	return e, halfID{name: name, id: id}, true
}

// storeMachine writes the machine half as root's 0600 file through a temporary file and a rename, and returns the
// file's identity.
func (c *runCache) storeMachine(e machineEntry) (halfID, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return halfID{}, err
	}
	name := c.machineName(e.Key)
	id, err := c.writeFile(name, b)
	return halfID{name: name, id: id}, err
}

// loadProcess returns the process half for k when there is a valid one that completes the machine answer nonce: the
// same discipline, the key equal to k, and every vouch of the content.
func (c *runCache) loadProcess(k runCacheKey, nonce string) (processEntry, halfID, bool) {
	name := c.processName(k)
	b, id, ok := c.readFile(name)
	if !ok {
		return processEntry{}, halfID{}, false
	}
	var e processEntry
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || !reflect.DeepEqual(e.Key, k) || e.Machine != nonce || !validNonce(nonce) ||
		!processVouches(e.Hooks, e.Fanotify, e.FanotifyState) {
		return processEntry{}, halfID{}, false
	}
	return e, halfID{name: name, id: id}, true
}

// storeProcess writes the process half, like storeMachine.
func (c *runCache) storeProcess(e processEntry) (halfID, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return halfID{}, err
	}
	name := c.processName(e.Key)
	id, err := c.writeFile(name, b)
	return halfID{name: name, id: id}, err
}

// dropHalf removes the half h names, and only while the file under that name is still the one h identifies: a
// fresh answer another run renamed over it is not the answer the caller doubts (dropIf's rule).
func (c *runCache) dropHalf(h *halfID) {
	if h == nil {
		return
	}
	id := h.id
	c.dropNameIf(h.name, &id)
}

// discardProcess removes only the asker's own half: a launch that failed for a reason the asker's place explains
// (placeExplainedErr) says nothing against the machine half, which other askers read. A whole entry (a process
// that shares no machine half) is the asker's own, and goes.
func (a *cachedAnswer) discardProcess() {
	if a.machine != nil || a.process != nil {
		a.cache.dropHalf(a.process)
		return
	}
	a.cache.dropIf(a.key, &a.id)
}

// discard removes what a report was built from: the entry of a process that shares no machine half, or both
// halves of one that does. A launch that failed after reading an answer cannot say which half was wrong, so
// neither stays (and every process half built on the machine half is out of use with it, by its nonce).
func (a *cachedAnswer) discard() {
	if a.machine != nil || a.process != nil {
		a.cache.dropHalf(a.machine)
		a.cache.dropHalf(a.process)
		return
	}
	a.cache.dropIf(a.key, &a.id)
}

// newMachineWriter is who is writing now.
func newMachineWriter(cmd string, uid int) machineWriter {
	w := machineWriter{Cmd: cmd, UID: uid, PID: os.Getpid(), AtUnix: time.Now().Unix()}
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) == nil {
		w.BootNs = ts.Nano()
	}
	return w
}

// writeMachine keeps the machine half for what a fresh probe found, when the writer qualifies and what the probe
// found vouches for the machine half's rows and its plane, and removes the half it would have replaced otherwise.
// rows are tier cgroup's rows in order, whatever their half; plane is nil where its probe faulted. keepNonce, when
// non-empty, is the nonce of the answer this write completes (a plane answered afresh), kept so the process halves
// built on it stay in use. A writer that does not qualify keeps nothing and removes nothing: the half is not its
// to change. It returns the half it kept and the answer's nonce, nil and "" when it kept none; it never fails the run.
func (c *runCache) writeMachine(k runCacheKey, w machineWriter, rows []HookResult, plane *PlaneState,
	planeRows []HookResult, kern kernelAnswers, keepNonce string) (*halfID, string) {
	if !c.qualifies(k) {
		return nil, ""
	}
	mk := k.machine()
	mrows, _, ok := splitRows(rows)
	if ok && !machineVouches(mrows) && placeExplains(mrows) {
		// Every row that failed failed for a reason the asker's own place explains (a memory cgroup with no room, a
		// label or a capability that refuses the load): that says nothing against the machine half other askers read.
		// Nothing is kept and nothing is removed (F3, ADR 0024's note).
		return nil, ""
	}
	if !ok || !machineVouches(mrows) || (plane != nil && plane.Skipped) || (plane == nil && planeRows != nil) {
		c.dropMachine(mk)
		return nil, ""
	}
	if plane != nil && plane.faulted() {
		plane, planeRows = nil, nil
	}
	if plane != nil && plane.Source == planeSourcePin {
		// A plane answer adopted from a pinned build was not proven by a firing test under this key (the pin may
		// outlive the state it was proven in): it is never filed machine-wide. A reader answers the plane itself.
		plane, planeRows = nil, nil
	}
	if kern.btf != nil && !passedBTF(*kern.btf) {
		kern.btf = nil
	}
	nonce := keepNonce
	if nonce == "" {
		var err error
		if nonce, err = newNonce(); err != nil {
			return nil, ""
		}
	}
	h, err := c.storeMachine(machineEntry{Key: mk, Nonce: nonce, Writer: w, Hooks: mrows, Plane: plane,
		PlaneRows: planeRows, BTF: kern.btf, KernelFuncs: kern.funcs})
	if err != nil {
		c.refused = "write: " + err.Error()
		return nil, ""
	}
	return &h, nonce
}

// placeExplainedText reports whether a failure's words are one the asker's own place explains: ENOMEM (the memory
// cgroup's room, which the invoking user may lower in a scope it owns), EPERM and EACCES (a label, a capability
// bound or a cgroup program above that refuses this asker). Such a failure of one asker's load or attach is no
// evidence against a machine half that other askers read.
func placeExplainedText(s string) bool {
	s = strings.ToLower(s)
	for _, w := range []string{"cannot allocate memory", "operation not permitted", "permission denied"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// placeExplains reports whether every machine row that failed to pass failed for a reason placeExplainedText names,
// and at least one failed. A row that failed for any other reason (the verifier, a missing function, an attach that
// the kernel refuses with EINVAL) is the machine's.
func placeExplains(rows []HookResult) bool {
	want := machineHooks()
	failed := 0
	for i, h := range want {
		if i >= len(rows) {
			return false
		}
		r := rows[i]
		if r.OK() || (h.optional && r.Absent) || h.capabilityOnly {
			continue
		}
		failed++
		if !placeExplainedText(r.Detail) {
			return false
		}
	}
	return failed > 0
}

// placeExplainedErr is placeExplainedText for a launch's error.
func placeExplainedErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, unix.ENOMEM) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) ||
		placeExplainedText(err.Error())
}

// dropMachine removes the machine half for mk, if any.
func (c *runCache) dropMachine(mk runCacheKey) { c.dropNameIf(c.machineName(mk), nil) }

// writeProcess keeps the process half for what a probe found, completing the machine answer nonce, and removes the
// half it would have replaced when the answer does not vouch. It never fails the run.
func (c *runCache) writeProcess(k runCacheKey, nonce string, rows []HookResult, fan Result, fanState FanotifyState,
	proof []HookResult) *halfID {
	_, prows, ok := splitRows(rows)
	if !ok || !processVouches(prows, fan, fanState) || !validNonce(nonce) {
		c.dropNameIf(c.processName(k), nil)
		return nil
	}
	h, err := c.storeProcess(processEntry{Key: k, Machine: nonce, Hooks: prows, Fanotify: fan, FanotifyState: fanState, Proof: proof})
	if err != nil {
		c.refused = "write: " + err.Error()
		return nil
	}
	return &h
}

// MachineAnswer is what tego doctor says of the machine half.
type MachineAnswer struct {
	// Readable is false for a process that cannot read the cache (not root).
	Readable bool `json:"readable"`
	// Present is whether a valid machine answer for this process's key is kept.
	Present bool `json:"present"`
	// Shared is false when this process shares no machine answer (it does not hold every capability, or runs
	// under a seccomp filter or in another user namespace).
	Shared bool `json:"shared"`
	// AgeSeconds, Writer, WriterUID and WriterPID say when and by whom it was kept.
	AgeSeconds int64  `json:"age_seconds,omitempty"`
	Writer     string `json:"writer,omitempty"`
	WriterUID  int    `json:"writer_uid,omitempty"`
	WriterPID  int    `json:"writer_pid,omitempty"`
	// Why is the reason when the answer is absent or cannot be read.
	Why string `json:"why,omitempty"`
}

// ReadMachineAnswer reads the machine half's presence for the process asking: write-only for the probe, which
// never reads it; this is doctor's one line. It reads through the same validation a run does and trusts nothing it
// reads further than the line.
func ReadMachineAnswer(release string, uid int) MachineAnswer {
	return readMachineAnswer(defaultRunCache(), release, uid)
}

func readMachineAnswer(c *runCache, release string, uid int) MachineAnswer {
	if os.Geteuid() != 0 || !config.InitNSRoot() {
		return MachineAnswer{Why: "only root reads /run/tego"}
	}
	a := MachineAnswer{Readable: true}
	k, ok := c.key(release, uid)
	if !ok {
		a.Why = "this process's key cannot be read, or it runs under a seccomp filter"
		return a
	}
	if !c.qualifies(k) {
		a.Why = "this process does not hold every capability in the initial user namespace"
		return a
	}
	a.Shared = true
	e, _, ok := c.loadMachine(k.machine())
	if !ok {
		a.Why = "none kept for this boot, binary and namespaces"
		return a
	}
	a.Present = true
	a.Writer, a.WriterUID, a.WriterPID = e.Writer.Cmd, e.Writer.UID, e.Writer.PID
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) == nil && e.Writer.BootNs > 0 && ts.Nano() >= e.Writer.BootNs {
		a.AgeSeconds = (ts.Nano() - e.Writer.BootNs) / int64(time.Second)
	}
	return a
}

// Line is the machine answer in one line, as tego doctor prints it.
func (a MachineAnswer) Line() string {
	switch {
	case !a.Readable:
		return "machine answer: " + a.Why
	case !a.Shared:
		return "machine answer: not shared (" + a.Why + ")"
	case !a.Present:
		return "machine answer: " + a.Why + "; a root tego run keeps it, and so does tego machine check as root; tego machine warm as root does only that"
	}
	who := a.Writer
	switch a.Writer {
	case "run":
		who = "tego run"
	case "doctor":
		who = "tego doctor, tego machine check or tego machine warm"
	}
	return fmt.Sprintf("machine answer: kept %s ago by %s (uid %d, pid %d); a root run of this binary with every "+
		"capability in these namespaces skips the machine part of the kernel check on this boot", (time.Duration(a.AgeSeconds) * time.Second).String(), who, a.WriterUID, a.WriterPID)
}

// LineBefore is the machine answer as it stood before this check, in one line: whether the machine was warm when tego
// doctor began, so a person who set up the boot unit sees that it worked.
func (a MachineAnswer) LineBefore() string {
	switch {
	case !a.Readable || !a.Shared:
		return a.Line()
	case a.Present:
		return "machine answer before this check: " + strings.TrimPrefix(a.Line(), "machine answer: ")
	}
	return "machine answer before this check: none kept, so a root tego run would have checked the kernel first (10 seconds or " +
		"more at tiers cgroup and bpflsm); tego machine warm, or the unit tego-warm.service at boot, does that ahead"
}

// publishMachine keeps the machine half for what a root doctor probe found: write only, never read. Doctor probes
// every row afresh, so what it keeps is exactly what it probed: D7's tracing rows (never the cgroup rows, the capture
// rows or the plane rows' absence), the plane's rows and mode answers for both modes, and D2. A probe that did not
// run all of them, or whose process may not share the half, keeps nothing.
func (st probeState) publishMachine(c *runCache, uid int) {
	if !st.root || st.rootTierWhy != "" || st.reach != "" || st.plane == nil {
		return
	}
	// The key is read before the probe, at D1, and again after it, here: an answer is kept only when the two are
	// equal and nothing read between them differed (st.keyUnstable). A sysctl that changed while the rows loaded and
	// the plane fired is an answer proven under no one key, and is kept under neither.
	k, ok := c.key(st.release, uid)
	if !ok || !c.qualifies(k) || !st.keyBeforeOK || st.keyUnstable || !reflect.DeepEqual(k, st.keyBefore) {
		return
	}
	var tier, planeRows []HookResult
	for _, h := range st.hooks {
		switch {
		case h.Capture:
		case h.Plane != "":
			planeRows = append(planeRows, h)
		default:
			tier = append(tier, h)
		}
	}
	var kern kernelAnswers
	if r, ok := st.byID[CheckBTF]; ok && passedBTF(r) {
		kern.btf = &r
	}
	if machineChecks.kernelFuncs != nil {
		kern.funcs = machineChecks.kernelFuncs()
	}
	_, _ = c.writeMachine(k, newMachineWriter("doctor", uid), tier, st.plane, planeRows, kern, "")
}
