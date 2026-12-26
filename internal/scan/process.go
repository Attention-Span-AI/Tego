// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/grouptrust"
	"github.com/attention-span-ai/tego/internal/scan/catalog"
	"github.com/attention-span-ai/tego/internal/scan/result"
	"github.com/attention-span-ai/tego/internal/watch/sig"
)

// processObservation has only closed identifiers, numeric identity and typed paths.
// Match input (including comm) never escapes readProcess.
type processObservation struct {
	PID, PPID                     int
	UID                           uint32
	Start                         uint64
	Exe, Cwd, SourcePath          string
	RuleID, Name                  string
	Fact                          sig.Fact
	Membership, RunID             string
	Other                         bool
	ContainerRuntime, ContainerID string
}

type processSource struct {
	Path, State, Reason string
	WritableGroup       *string
	GroupEvidence       string
	AccountRepair       string
	Read, NotRead       int
	Critical            bool
}

type processSnapshot struct {
	Processes             []processObservation
	Sources               []processSource
	Read, OtherUID        int
	Exited, KernelThreads int
	UnreadablePIDs        []int
	Usable, Unknown       bool
	Limited               bool
	ByteLimited           bool
}

type processRead struct {
	observation                      processObservation
	sources                          []processSource
	own                              bool
	otherUID                         bool
	critical                         bool
	exited, kernelThread, unreadable bool
}

func procSource(path string, err error, critical bool) processSource {
	if err != nil {
		var parent *parentError
		if errors.As(err, &parent) {
			path = filepath.Join(filepath.Dir(path), parent.relative)
		}
		s := processSource{Path: path, State: "not-read", Reason: fixedReason(err), NotRead: 1, Critical: critical}
		var mode *grouptrust.ModeError
		if errors.As(err, &mode) && mode.Group != "" {
			s.WritableGroup = result.Path(mode.Group)
			s.GroupEvidence = mode.Evidence
			s.AccountRepair = mode.AccountRepair
		}
		return s
	}
	return processSource{Path: path, State: "read", Reason: "none", Read: 1}
}

func readProcesses(ctx context.Context, fs procAccess, root string, uid uint32, rows []catalog.Row) processSnapshot {
	return readProcessesMode(ctx, fs, root, uid, rows, false)
}

func readProcessesMode(ctx context.Context, fs procAccess, root string, uid uint32, rows []catalog.Row, advanced bool) processSnapshot {
	duration := 2 * time.Second
	if advanced {
		duration = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	budget := &budgetProc{procAccess: fs, remaining: processInputBudget}
	s := &processScan{
		ctx: ctx, fs: budget, budget: budget, root: root, uid: uid, rows: rows, advanced: advanced,
		out:     processSnapshot{Processes: []processObservation{}, Sources: []processSource{}, UnreadablePIDs: []int{}},
		all:     map[int]processObservation{},
		matched: map[int]bool{},
	}
	ids := s.enumerate()
	s.readEach(ids)
	s.listTopLevel(ids)
	s.out.ByteLimited = budget.limited || budget.remaining <= 0
	return s.out
}

// processScan holds the state of one pass over the process table.
type processScan struct {
	ctx      context.Context
	fs       procAccess
	budget   *budgetProc
	root     string
	uid      uint32
	rows     []catalog.Row
	advanced bool

	out         processSnapshot
	sourceBytes int
	all         map[int]processObservation // every own process that was read, by pid
	matched     map[int]bool               // pids whose program matched a rule
}

func (s *processScan) limitSource(err error) {
	s.out.Sources = append(s.out.Sources, procSource(s.root, err, true))
	s.out.Unknown = true
	s.out.Limited = true
}

// enumerate lists the pids and records whether that worked: the scan is usable if any pid was listed.
func (s *processScan) enumerate() []int {
	ids, err := s.fs.pids(s.ctx)
	s.out.Usable = err == nil || len(ids) > 0
	s.out.Unknown = err != nil
	s.out.Sources = append(s.out.Sources, procSource(s.root, err, true))
	if err == nil {
		s.out.Sources[0].Read = 0 // enumeration is not a second count of process reads
	}
	return ids
}

// readEach reads each process in turn until a budget or the deadline stops it.
func (s *processScan) readEach(ids []int) {
	for _, pid := range ids {
		// Keep a row reserved for the unknown remainder; do not silently trim failures.
		if len(s.out.Sources) >= 2000 || len(s.matched) >= 512 || s.ctx.Err() != nil || s.budget.remaining <= 0 {
			reason := errLimit
			if s.ctx.Err() != nil {
				reason = s.ctx.Err()
			}
			s.limitSource(reason)
			return
		}
		if !s.readOne(pid) {
			return
		}
	}
}

// readOne reads the process and keeps what it found. It returns false when the source budget is spent.
func (s *processScan) readOne(pid int) bool {
	p, e := s.fs.open(pid)
	if e != nil {
		if processGone(e) {
			s.out.Exited++
			return true
		}
		s.out.Sources = append(s.out.Sources, procSource(filepath.Join(s.root, strconv.Itoa(pid)), e, true))
		s.out.Unknown = true
		return true
	}
	got := readProcessMode(s.ctx, p, pid, s.uid, s.rows, filepath.Join(s.root, strconv.Itoa(pid)), s.advanced)
	p.close()
	if got.exited {
		s.out.Exited++
		return true
	}
	if got.kernelThread {
		s.out.KernelThreads++
		return true
	}
	if got.unreadable && !s.advanced && s.isNamedProgram(pid) {
		got.unreadable, got.sources = false, nil
	}
	cost := 0
	for _, source := range got.sources {
		if source.Reason == "limit" {
			s.out.Limited = true
		}
		b, _ := json.Marshal(source)
		cost += len(b)
	}
	if len(s.out.Sources)+len(got.sources) > 2000 || s.sourceBytes+cost > 400<<10 {
		s.limitSource(errLimit)
		return false
	}
	s.sourceBytes += cost
	s.out.Sources = append(s.out.Sources, got.sources...)
	if got.unreadable {
		s.out.UnreadablePIDs = append(s.out.UnreadablePIDs, pid)
	}
	s.out.Unknown = s.out.Unknown || got.critical
	s.keep(pid, got)
	return true
}

// isNamedProgram says the caller's proof names pid as Tego's own dashboard. Such a process is not an unreadable
// program: nothing was read of it that could be an agent's, and a proof that names it is one a program that is no
// dashboard cannot make (runlock.DashboardPID). It still counts as an own process that was read.
func (s *processScan) isNamedProgram(pid int) bool {
	named, ok := s.ctx.Value(namedProgramKey{}).(func(int) bool)
	return ok && named(pid)
}

// keep counts a read process and remembers it for the grouping pass.
func (s *processScan) keep(pid int, got processRead) {
	if got.otherUID {
		s.out.OtherUID++
		return
	}
	if !got.own {
		return
	}
	if !got.critical {
		s.out.Read++
	}
	v := got.observation
	if s.advanced && v.UID != s.uid {
		v.Other = false
	}
	s.all[pid] = v
	if v.RuleID != "" {
		s.matched[pid] = true
	}
}

// listTopLevel lists each matched agent or interpreter that has no matched ancestor of the same session: a child
// of an agent is part of that agent, not a second one.
func (s *processScan) listTopLevel(ids []int) {
	itemBytes := 0
	ancestryIssue := false
	for _, pid := range ids {
		v, ok := s.all[pid]
		if !ok || v.RuleID == "" && !v.Other {
			continue
		}
		grouped, err := s.inMatchedGroup(pid, v)
		if err != nil {
			s.out.Unknown = true
			s.out.Limited = s.out.Limited || err == errLimit
			if !ancestryIssue {
				s.out.Sources = append(s.out.Sources, procSource(s.root, err, true))
				ancestryIssue = true
			}
		}
		if grouped {
			continue
		}
		b, _ := json.Marshal(v)
		if len(s.out.Processes) >= 512 || itemBytes+len(b) > 500<<10 {
			s.limitSource(errLimit)
			return
		}
		itemBytes += len(b)
		s.out.Processes = append(s.out.Processes, v)
	}
}

// inMatchedGroup walks up from v's parent, while each ancestor started no later than its child, and says whether one
// of them matched a rule in the same session. A walk that is too long or loops returns an error and no group.
func (s *processScan) inMatchedGroup(pid int, v processObservation) (bool, error) {
	ancestor, childStart := v.PPID, v.Start
	seen := map[int]bool{pid: true}
	grouped := false
	for depth := 0; ancestor > 0; depth++ {
		parent, ok := s.all[ancestor]
		if !ok || parent.Start > childStart {
			break
		}
		if depth >= maxThreads {
			return false, errLimit
		}
		if seen[ancestor] {
			return false, errChanged
		}
		seen[ancestor] = true
		if s.matched[ancestor] && sameSession(v, parent) {
			grouped = true
		}
		childStart = parent.Start
		ancestor = parent.PPID
	}
	return grouped, nil
}

// Scheduling state and flags can change between reads without changing identity.
func sameProcessIdentity(a, b statInfo) bool {
	return a.pid == b.pid && a.ppid == b.ppid && a.start == b.start && a.tty == b.tty && a.comm == b.comm
}

func processGone(err error) bool { return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) }

// pfKernelThread is Linux PF_KTHREAD in the flags of /proc/PID/stat.
const pfKernelThread = 0x00200000

// threadGroupGone says a stat state letter means the task has exited: zombie, dead.
func threadGroupGone(state byte) bool { return state == 'Z' || state == 'X' || state == 'x' }

func readProcessMode(ctx context.Context, p processFiles, pid int, uid uint32, rows []catalog.Row, locator string, advanced bool) processRead {
	r := &processReader{ctx: ctx, p: p, pid: pid, uid: uid, ownerUID: uid, recipientUID: uid, rows: rows, locator: locator, advanced: advanced, input: p, readLocator: locator}
	r.read()
	if r.ownsInput {
		r.input.close()
	}
	return r.settle()
}

// processReader reads one process's proc files and decides whether it is an agent, an interpreter, another user's,
// or one the scan cannot judge. Every read of the process is checked again before the answer is kept, so a pid that
// was reused or a process that changed during the reads is reported, not mixed. Failures go to out.sources.
type processReader struct {
	ctx          context.Context
	p            processFiles
	pid          int
	uid          uint32 // the process's real uid; in advanced scope the one its status reports
	ownerUID     uint32 // uid that the proc files must belong to
	recipientUID uint32
	rows         []catalog.Row
	locator      string
	advanced     bool

	out processRead

	owner        uint32     // owner of the proc directory
	before       statusInfo // first status read
	stat         statInfo   // first stat read
	leaderExited bool
	exe          string
	exeErr       error

	// The files the program is read from: the process itself, or a surviving thread when the thread group leader exited.
	input          processFiles
	ownsInput      bool
	readLocator    string
	selectedThread int
	threadStat     statInfo
	threadOwner    uint32

	facts            sig.Facts
	fileIdentityRead bool
	observation      processObservation
}

// read runs the steps in order. A step that fails or decides leaves the answer in r.out and ends the read.
func (r *processReader) read() {
	if !r.admit() {
		return
	}
	if r.stat.flags&pfKernelThread != 0 {
		r.out.kernelThread = true
		return
	}
	r.leaderExited = threadGroupGone(r.stat.state)
	r.exe, r.exeErr = r.p.link("exe")
	if errors.Is(r.exeErr, os.ErrPermission) && !r.leaderExited {
		r.hiddenProgram()
		return
	}
	// An exited leader can have root-owned proc metadata while its surviving
	// tasks still belong to the caller. A privileged read can see a nondumpable
	// process through root-owned proc metadata. Other stable proc owners must
	// match the effective uid.
	validOwner := r.owner == r.ownerUID || r.advanced && r.owner == 0
	if !validOwner && !r.leaderExited && !processGone(r.exeErr) {
		r.fail("status", errOwner, true)
		return
	}
	if r.exeErr != nil && !r.adoptSurvivingTask() {
		return
	}
	r.matchRules()
	r.readMembership()
	if !r.recheck() {
		return
	}
	r.keep()
}

// settle turns an exit into the final answer: an exited process whose thread group still has a live task is a gap,
// not an exit.
func (r *processReader) settle() processRead {
	out := r.out
	if out.exited && r.selectedThread != 0 {
		live, err := anotherLiveTask(r.ctx, r.p, r.pid, r.selectedThread, r.ownerUID)
		if live || err != nil {
			if err == nil {
				err = errChanged
			}
			out = processRead{critical: true, sources: []processSource{procSource(filepath.Join(r.locator, "task"), err, true)}}
		}
	}
	if out.exited {
		out = processRead{exited: true}
	}
	return out
}

// fail records a source that could not be read. A critical read of a process that is gone means it exited.
func (r *processReader) fail(name string, err error, critical bool) {
	if critical && processGone(err) {
		r.out.exited = true
		return
	}
	// One failed entity counts; further reasons are diagnostics, not additional missing processes.
	s := procSource(filepath.Join(r.locator, name), err, critical)
	for _, prev := range r.out.sources {
		if prev.NotRead > 0 {
			s.NotRead = 0
			break
		}
	}
	r.out.sources = append(r.out.sources, s)
	r.out.critical = r.out.critical || critical
}

// inputFail is fail for a file of the input; a thread's files are named under task/TID.
func (r *processReader) inputFail(name string, err error, critical bool) {
	if r.input != r.p {
		name = filepath.Join("task", strconv.Itoa(r.threadStat.pid), name)
	}
	r.fail(name, err, critical)
}

// admit reads the owner, the uids and the stat of the process, and decides whether it is one the scan may judge.
func (r *processReader) admit() bool {
	owner, e := r.p.owner()
	if e != nil {
		r.fail("status", e, true)
		return false
	}
	r.owner = owner
	// A directory owned by another user is still read once, for its uid line only (never stat, cmdline, exe, cgroup
	// or cwd): proc's owner is the effective uid, so a setuid program run by the caller (real uid the caller's)
	// shows another owner, and nothing else says whose process it is. Such a process is mixed, not foreign.
	foreign := !r.advanced && owner != r.uid && owner != 0
	r.before, e = readStatus(r.p)
	if e != nil {
		r.fail("status", e, true)
		return false
	}
	if r.advanced {
		r.uid = r.before.uids[0]
		r.ownerUID = r.before.uids[1]
	} else if !r.attributeToCaller(foreign) {
		return false
	}
	r.stat, e = readStat(r.p)
	if e != nil {
		r.fail("stat", e, true)
		return false
	}
	if r.stat.pid != r.pid {
		r.fail("stat", errChanged, true)
		return false
	}
	return true
}

// attributeToCaller decides, in basic scope, whether the process is the caller's.
func (r *processReader) attributeToCaller(foreign bool) bool {
	// Basic scope attributes a process to one uid only when all four are one. If none is the caller's it is
	// another user's and is skipped; if some are, it cannot be attributed and the scan cannot call it absent.
	mine, all := false, true
	for _, id := range r.before.uids {
		mine = mine || id == r.uid
		all = all && id == r.uid
	}
	if !mine {
		r.out.otherUID = true
		return false
	}
	// For a caller that is not root, a mixed process whose proc owner and effective uid are both root is root's:
	// sudo and su run a setuid-root program's code, not the login's, and basic scope already counts root's
	// processes as another user's. A mixed process with another non-root effective uid (a setuid copy) is not.
	if r.uid != 0 && r.owner == 0 && r.before.uids[1] == 0 {
		r.out.otherUID = true
		return false
	}
	// Root reads every process, so one root owns (proc owner root: sudo and su are real uid the login's, effective
	// root) is judged by its program like any other. Without this the parent of every `sudo tego scan` made the
	// answer uncertain. For any other caller, and for a process owned by another user, it stays uncertain.
	if foreign || !all && !(r.uid == 0 && r.owner == 0) {
		r.fail("status", errOwner, true)
		return false
	}
	return true
}

// hiddenProgram handles a program file the caller may not read. Identity is not inferred from argv or comm then:
// the process is counted as an unreadable program once its identity is shown to be stable.
func (r *processReader) hiddenProgram() {
	if r.advanced {
		r.fail("exe", r.exeErr, true)
		return
	}
	after, se := readStatus(r.p)
	afterStat, ste := readStat(r.p)
	afterOwner, oe := r.p.owner()
	_, ee := r.p.link("exe")
	if se != nil {
		r.fail("status", se, true)
		return
	}
	if ste != nil {
		r.fail("stat", ste, true)
		return
	}
	if oe != nil {
		r.fail("status", oe, true)
		return
	}
	if !errors.Is(ee, os.ErrPermission) || after.uids != r.before.uids || !sameProcessIdentity(afterStat, r.stat) || afterOwner != r.owner {
		if processGone(ee) {
			r.out.exited = true
		} else {
			r.fail("stat", errChanged, true)
		}
		return
	}
	r.out.unreadable = true
	r.out.sources = []processSource{{State: "unreadable-program", Reason: "permission", NotRead: 1}}
}

// adoptSurvivingTask handles a leader whose program cannot be read because it exited. An exited thread-group leader
// can keep live threads: read through one pinned task directory, then recheck both the thread and leader identities.
// It reports whether a thread was adopted as the input.
func (r *processReader) adoptSurvivingTask() bool {
	r.fail("exe", r.exeErr, false)
	tids, te := r.p.tasks(r.ctx)
	if te != nil {
		r.fail("task", te, true)
		return false
	}
	for _, tid := range tids {
		if len(r.out.sources) >= 8 {
			r.fail("task", errLimit, true)
			break
		}
		if r.ctx.Err() != nil {
			r.fail("task", r.ctx.Err(), true)
			break
		}
		if tid == r.pid {
			continue
		}
		if r.tryTask(tid) {
			break
		}
	}
	if r.exeErr != nil {
		// A missing leader program file cannot erase a live task's read failure.
		if r.out.critical {
			return false
		}
		if threadGroupGone(r.stat.state) {
			r.out.exited = true
		} else {
			r.fail("exe", r.exeErr, true)
		}
		return false
	}
	r.ownsInput = true
	return true
}

// tryTask checks thread tid of the leader and, when it is a live task of the same process, makes it the input.
func (r *processReader) tryTask(tid int) bool {
	name := "task/" + strconv.Itoa(tid)
	candidate, ce := r.p.thread(tid)
	if ce != nil {
		if !processGone(ce) {
			r.fail(name, ce, true)
		}
		return false
	}
	to, oe := candidate.owner()
	if oe != nil || to != r.ownerUID && to != 0 {
		candidate.close()
		if !processGone(oe) {
			r.fail(name, errOwner, true)
		}
		return false
	}
	ts, se := readStatus(candidate)
	st, ste := readStat(candidate)
	candidateExe, ee := candidate.link("exe")
	if se == nil && oe == nil && ste == nil && threadGroupGone(st.state) {
		candidate.close()
		return false
	}
	if processGone(se) || processGone(ste) || processGone(ee) {
		candidate.close()
		return false
	}
	for _, e := range []error{se, ste, ee} {
		if e != nil {
			candidate.close()
			r.fail(name, e, true)
			return false
		}
	}
	sameGroup := ts.uids == r.before.uids && st.pid == tid && st.start >= r.stat.start
	sameOwner := to == r.owner || r.owner == 0 && (r.leaderExited || processGone(r.exeErr)) && to == r.ownerUID
	if sameGroup && sameOwner {
		r.input = candidate
		r.readLocator = filepath.Join(r.locator, "task", strconv.Itoa(tid))
		r.threadStat = st
		r.threadOwner = to
		r.selectedThread = tid
		r.exe = candidateExe
		r.exeErr = nil
		return true
	}
	candidate.close()
	r.fail(name, errChanged, true)
	return false
}

// matchRules reads the input's argv and file identity, and finds the first catalog row that matches.
func (r *processReader) matchRules() {
	if strings.HasSuffix(r.exe, " (deleted)") {
		// The kernel marker and a literal name have the same spelling. Keep the
		// observed path; do not invent a basename or a negative identity answer.
		r.inputFail("exe", errUnsupported, true)
	}
	comm := r.stat.comm
	if r.input != r.p {
		comm = r.threadStat.comm
	}
	r.facts = sig.Facts{Exe: r.exe, Comm: comm}
	argv, e := r.input.read("cmdline", maxArgvBytes)
	if e == nil {
		r.facts.Argv, e = parseArgv(argv)
	}
	if e != nil {
		r.inputFail("cmdline", e, true)
	}
	for _, row := range r.rows {
		if row.Rule.File != (sig.FileID{}) {
			r.fileIdentityRead = true
			r.facts.File, e = r.input.fileID()
			if e != nil {
				r.inputFail("exe", e, true)
			}
			break
		}
	}
	r.observation = processObservation{PID: r.pid, PPID: r.stat.ppid, UID: r.uid, Start: r.stat.start, SourcePath: r.readLocator, Membership: "unknown"}
	for _, row := range r.rows {
		fact, ok := row.Rule.Evidence(r.facts)
		if !ok {
			continue
		}
		name, valid := catalog.ObservedName(row.ID)
		if !valid {
			r.inputFail("cmdline", errSyntax, true)
			continue
		}
		r.observation.RuleID = row.ID
		r.observation.Name = name
		r.observation.Fact = fact
		break
	}
}

// readMembership reads the cgroup of an agent or an interpreter: which run it belongs to and, in advanced scope,
// its container. It also reads the working folder of one that will be listed.
func (r *processReader) readMembership() {
	v := &r.observation
	interpreter := isInterpreter(r.exe) && (!r.advanced || r.uid == r.recipientUID)
	if v.RuleID == "" && !interpreter {
		return
	}
	b, ce := r.input.read("cgroup", maxProcText)
	var cg cgroupInfo
	if ce == nil {
		cg, ce = parseCgroup(b, r.uid)
	}
	switch {
	case ce != nil:
		r.inputFail("cgroup", ce, v.RuleID != "")
	case cg.run != "":
		v.Membership = "in-run"
		v.RunID = cg.run
	default:
		v.Membership = "outside-run"
	}
	if r.advanced && ce == nil {
		v.ContainerRuntime, v.ContainerID = parseContainer(b)
	}
	v.Other = v.RuleID == "" && interpreter && (r.stat.tty != 0 || cg.userUnit)
	if v.RuleID == "" && !v.Other {
		return
	}
	v.Exe = r.exe
	// A foreign working folder can name private work and supplies no
	// matching or grouping fact (ADR 0145).
	if !r.advanced || r.uid == r.recipientUID {
		v.Cwd, ce = r.input.link("cwd")
		if ce != nil {
			r.inputFail("cwd", ce, false)
		}
	}
}

// recheck reads the process's owner, status, stat and program again. Any difference from the first reads means
// the process changed while it was observed, and nothing is kept.
func (r *processReader) recheck() bool {
	after, e := readStatus(r.p)
	if e != nil {
		r.fail("status", e, true)
		return false
	}
	afterStat, e := readStat(r.p)
	if e != nil {
		r.fail("stat", e, true)
		return false
	}
	afterOwner, e := r.p.owner()
	if e != nil {
		r.fail("status", e, true)
		return false
	}
	afterExe, e := r.input.link("exe")
	if e != nil {
		r.fail("exe", e, true)
		return false
	}
	if r.before.uids != after.uids || afterOwner != r.owner || !sameProcessIdentity(r.stat, afterStat) || afterExe != r.exe {
		r.fail("stat", errChanged, true)
		return false
	}
	if r.fileIdentityRead {
		afterFile, fe := r.input.fileID()
		if fe != nil {
			r.inputFail("exe", fe, true)
			return false
		}
		if afterFile != r.facts.File {
			r.inputFail("exe", errChanged, true)
			return false
		}
	}
	if r.input != r.p && !r.recheckThread() {
		return false
	}
	if r.ctx.Err() != nil {
		r.fail("stat", r.ctx.Err(), true)
		return false
	}
	return true
}

// recheckThread confirms that the adopted thread is still the same one, under the same uids and owner.
func (r *processReader) recheckThread() bool {
	ts, te := readStatus(r.input)
	st, se := readStat(r.input)
	to, oe := r.input.owner()
	for _, e := range []error{te, se, oe} {
		if e != nil {
			r.fail("task", e, true)
			return false
		}
	}
	if ts.uids != r.before.uids || !sameProcessIdentity(st, r.threadStat) || to != r.threadOwner {
		r.fail("task", errChanged, true)
		return false
	}
	return true
}

// keep stores the observation and the source that was read. A source whose required reads failed does not count as
// a read process.
func (r *processReader) keep() {
	r.out.own = true
	r.out.observation = r.observation
	r.out.sources = append(r.out.sources, processSource{Path: r.readLocator, State: "read", Reason: "none", Read: 1})
	if len(r.out.sources) > 1 {
		for _, s := range r.out.sources {
			if s.Critical {
				r.out.sources[len(r.out.sources)-1].Read = 0
				break
			}
		}
	}
}

// A selected task can exit while its thread group still runs. Count an exit
// only after checking the other pinned tasks; an unreadable live group is a gap.
func anotherLiveTask(ctx context.Context, p processFiles, leader, selected int, uid uint32) (bool, error) {
	tids, err := p.tasks(ctx)
	if processGone(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, tid := range tids {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if tid == leader || tid == selected {
			continue
		}
		candidate, err := p.thread(tid)
		if processGone(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		owner, oe := candidate.owner()
		if oe != nil || owner != uid && owner != 0 {
			candidate.close()
			if processGone(oe) {
				continue
			}
			if oe != nil {
				return false, oe
			}
			return false, errOwner
		}
		st, se := readStat(candidate)
		candidate.close()
		if processGone(se) {
			continue
		}
		if se != nil {
			return false, se
		}
		if st.pid != tid {
			return false, errChanged
		}
		if !threadGroupGone(st.state) {
			return true, nil
		}
	}
	return false, nil
}

func isInterpreter(exe string) bool {
	base := filepath.Base(exe)
	switch base {
	case "node", "bun", "deno", "java", "ruby":
		return true
	}
	if !strings.HasPrefix(base, "python") {
		return false
	}
	rest := strings.TrimPrefix(base, "python")
	return rest == "" || strings.Trim(rest, "0123456789.") == ""
}

// A shared ancestor alone cannot establish a session. Keep a child with a
// different purpose or membership so grouping cannot erase an outside finding.
func sameSession(child, parent processObservation) bool {
	return child.UID == parent.UID && child.ContainerRuntime == parent.ContainerRuntime && child.ContainerID == parent.ContainerID && child.Membership != "unknown" && child.Membership == parent.Membership && child.RunID == parent.RunID && (child.Other || child.Name == parent.Name)
}
