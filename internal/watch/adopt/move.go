// SPDX-License-Identifier: AGPL-3.0-only

package adopt

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"golang.org/x/sys/unix"
)

// CgroupFS is the cgroup filesystem an adoption writes. Every path is absolute (under the cgroup2 mount).
type CgroupFS interface {
	// Add moves pid's whole process (every thread) into dir: one write of the pid to dir/cgroup.procs.
	Add(dir string, pid int) error
	// Procs lists dir's cgroup.procs.
	Procs(dir string) ([]int, error)
	// Threads lists dir's cgroup.threads: the live tasks in dir, of every process. A process whose leader exited
	// while its other threads run is listed in cgroup.procs where its leader stayed, not where its threads were moved
	// (proc.Stat.LeaderExited), so only this listing finds it there.
	Threads(dir string) ([]int, error)
	// Freeze writes dir's cgroup.freeze: frozen, no process in dir runs (and none forks) until it is thawed.
	Freeze(dir string, frozen bool) error
	// Exists reports whether dir is a cgroup.
	Exists(dir string) bool
	// Make creates dir as an empty cgroup (its parent exists): the leaf a release uses where no existing cgroup takes
	// a process. A dir that is already there is an error that wraps fs.ErrExist.
	Make(dir string) error
}

// Liveness tells, without being a process's parent, whether it has exited: a pidfd.
type Liveness interface {
	Watch(pid int) (Watch, error)
}

// Watch is a hold on one process instance, taken by pid.
type Watch interface {
	// Exited reports whether the process the watch was taken on has exited.
	Exited() bool
	Close() error
}

// Env is what Move and Release read and write.
type Env struct {
	Proc Proc
	FS   CgroupFS
	Live Liveness
	// Mount is the cgroup2 mount the relative cgroup paths of /proc are under; "" is /sys/fs/cgroup.
	Mount string
}

func (e Env) mount() string {
	if e.Mount == "" {
		return "/sys/fs/cgroup"
	}
	return e.Mount
}

// abs is a /proc cgroup path under the mount.
func (e Env) abs(rel string) string { return filepath.Join(e.mount(), rel) }

// rel is an absolute cgroup directory as /proc names it.
func (e Env) rel(abs string) string {
	r := strings.TrimPrefix(filepath.Clean(abs), filepath.Clean(e.mount()))
	if r == "" {
		return "/"
	}
	return r
}

// MaxRounds bounds Move's passes. Each pass moves what the last left in the source cgroup (children forked by a
// member before that member moved); an agent whose tree keeps growing faster than it is moved is left with the rest
// counted, not chased for ever.
const MaxRounds = 16

// MoveResult is what Move did.
type MoveResult struct {
	// Moved are the processes moved, in order: root first, then each one after its parent.
	Moved []Process
	// Skipped are the processes of the tree not moved, and why.
	Skipped []Skip
	// Rounds is how many passes over /proc it took.
	Rounds int
	// Left counts members still in the source cgroup when the passes ran out.
	Left int
	// ExecCrossed are the moved processes whose program was not the one the move found: an exec that began before the
	// write and ended after it, read by the check Move makes of every moved process once its passes are over (settle).
	// Each one's entry in Moved already names the program it runs now.
	ExecCrossed []ExecCrossed
	// Misplaced are pids written to the run's cgroup.procs that, by the time the write was checked, named a process
	// other than the member identified (the member exited and its pid was reused within the write): each was moved
	// back to its parent's cgroup at once.
	Misplaced []int
}

// ExecCrossed is one moved process whose program differed between the read just before its write and the one made
// once the passes were over: the exec was in flight when it was moved. The kernel checks a program before it loads it,
// so a rule of the run did not judge that exec (its check ran before the move); the record names the program it runs.
type ExecCrossed struct {
	Identity
	// Before and After are the program's path before the write and after the passes.
	Before, After string
}

// Move moves root's tree into dest, an existing cgroup directory (absolute): root first, then every descendant
// still in root's cgroup (root.Cgroup), each after its parent, and again over a fresh /proc snapshot until no member
// is left there or MaxRounds pass. extra are identities of descendants the caller followed by fork events.
//
// Each move re-checks the member's identity right before the write: a pidfd is taken, the start time is read, and
// only a process whose start time is still the one it was identified with, and still in root's cgroup, is written.
// A root that fails it moves nothing, and Move returns ErrIdentityChanged; a member that fails it is skipped. After
// the write the pidfd says whether that process is still alive, which proves the pid the kernel moved was its own;
// one that exited is checked again, and a pid found reused is moved back to its parent's cgroup (Misplaced).
func Move(env Env, dest string, root Process, extra []Identity) (res MoveResult, err error) {
	defer func() { res.settle(env) }()
	from, to := root.Cgroup, env.rel(dest)
	if from == to {
		return res, fmt.Errorf("adopt: pid %d is already in %s", root.PID, dest)
	}
	skipped := map[int]bool{}
	for round := 1; round <= MaxRounds; round++ {
		res.Rounds = round
		todo, skips, err := walk(env.Proc, root.Identity, from, to, extra)
		if err != nil {
			if round == 1 {
				return res, err
			}
			break // the root exited: what moved stays moved, its tree has nothing left to grow
		}
		for _, s := range skips {
			if !skipped[s.PID] {
				skipped[s.PID] = true
				res.Skipped = append(res.Skipped, s)
			}
		}
		var fresh []Process
		for _, t := range todo {
			if !skipped[t.PID] {
				fresh = append(fresh, t)
			}
		}
		if len(fresh) == 0 {
			return res, nil
		}
		if round == MaxRounds {
			res.Left = len(fresh)
			break
		}
		for _, t := range fresh {
			t = programNow(env, t)
			why, misplaced, err := moveOne(env, dest, from, t)
			if misplaced {
				res.Misplaced = append(res.Misplaced, t.PID)
			}
			if why != "" && t.PID == root.PID && len(res.Moved) == 0 {
				// The root goes first: one that does not move leaves the whole tree where it is.
				if err == nil {
					err = fmt.Errorf("adopt: pid %d: %s", t.PID, why)
				}
				return res, err
			}
			if why != "" {
				skipped[t.PID] = true
				res.Skipped = append(res.Skipped, Skip{PID: t.PID, Why: why})
				continue
			}
			res.Moved = append(res.Moved, t)
		}
	}
	return res, nil
}

// programNow is t with the program it runs read again, right before its write: the walk's snapshot may be older than
// the member's last exec. No start time is read here: a pid that names another process by now is caught by moveOne,
// which moves nothing for it.
func programNow(env Env, t Process) Process {
	exe, err := env.Proc.Exe(t.PID)
	if err != nil || exe == "" {
		return t
	}
	t.Exe = exe
	if f, err := env.Proc.ExeFile(t.PID); err == nil {
		t.ExeFile = f
	}
	if argv, err := env.Proc.Argv(t.PID); err == nil && len(argv) > 0 {
		t.Argv = argv
	}
	return t
}

// settle reads the program of every moved process again, once the passes are over, and records those that differ
// from the one read before their write: an exec that was in flight when the process was moved (ExecCrossed). Its
// Moved entry then names the program it runs now. A member that has exited, whose pid names another process now (its
// start time differs), or whose program cannot be read, is left as it was: none of these is an error.
func (res *MoveResult) settle(env Env) {
	for i, t := range res.Moved {
		st, err := env.Proc.Stat(t.PID)
		if err != nil || st.Gone() || st.StartTicks != t.Start {
			continue
		}
		exe, err := env.Proc.Exe(t.PID)
		if err != nil || exe == "" {
			continue
		}
		file, ferr := env.Proc.ExeFile(t.PID)
		changed := exe != t.Exe
		if ferr == nil && file != (FileID{}) && t.ExeFile != (FileID{}) {
			changed = file != t.ExeFile
		}
		if !changed {
			continue
		}
		res.ExecCrossed = append(res.ExecCrossed, ExecCrossed{Identity: t.Identity, Before: t.Exe, After: exe})
		res.Moved[i].Exe, res.Moved[i].Comm = exe, st.Comm
		if ferr == nil {
			res.Moved[i].ExeFile = file
		}
		if argv, err := env.Proc.Argv(t.PID); err == nil && len(argv) > 0 {
			res.Moved[i].Argv = argv
		} else {
			res.Moved[i].Argv = nil
		}
	}
}

// moveOne moves one identified process into dest, from from (relative), with the identity checks Move describes. It
// returns why it did not move it ("" when it did), whether the write landed on another process, and, for the root's
// identity failing, ErrIdentityChanged.
func moveOne(env Env, dest, from string, t Process) (why string, misplaced bool, err error) {
	w, err := env.Live.Watch(t.PID)
	if err != nil {
		return SkipGone, false, fmt.Errorf("adopt: pid %d: %w", t.PID, ErrGone)
	}
	defer func() { _ = w.Close() }()
	st, err := env.Proc.Stat(t.PID)
	switch {
	case err != nil:
		return SkipGone, false, fmt.Errorf("adopt: pid %d: %w", t.PID, ErrGone)
	case st.StartTicks != t.Start || st.Gone():
		return SkipReused, false, fmt.Errorf("%w: pid %d started at %d, identified at %d", ErrIdentityChanged, t.PID,
			st.StartTicks, t.Start)
	}
	if cg, err := cgroupOf(env.Proc, t.PID, st); err != nil || cg != from {
		return SkipOtherCgroup + " (" + cg + ")", false, nil
	}
	if err := env.FS.Add(dest, t.PID); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return SkipGone, false, nil
		}
		return SkipMoveFailed + ": " + err.Error(), false, nil
	}
	if !w.Exited() {
		return "", false, nil // alive throughout: its pid could not have been reused, so the write moved it
	}
	// It exited around the write. The pid may name a process born since, which the write moved instead.
	st2, err := env.Proc.Stat(t.PID)
	if err != nil || st2.StartTicks == t.Start {
		return SkipGone, false, nil
	}
	if cg, err := CgroupOf(env.Proc, t.PID); err == nil && cg == env.rel(dest) {
		if pst, err := CgroupOf(env.Proc, st2.PPID); err == nil {
			_ = env.FS.Add(env.abs(pst), t.PID)
		}
		return SkipReused, true, nil
	}
	return SkipGone, false, nil
}

// ReleaseResult is what Release did.
type ReleaseResult struct {
	// To maps each cgroup (absolute) processes went to, to their pids.
	To map[string][]int
	// Left are the processes still in the run's cgroup: none of the targets took them.
	Left []int
	// Frozen says the run's cgroup was frozen while its processes left (cgroup.freeze, Linux 5.2+).
	Frozen bool
	// Misplaced are pids whose write, by the time it was checked, had moved a process other than the member read from
	// the scope (the member exited and its pid was reused within the write): each was put back in its parent's cgroup.
	Misplaced []int
}

// releaseRounds bounds Release's passes over a frozen cgroup: a process can still be forking as the freeze lands.
const releaseRounds = 8

// Release moves every process with a live thread in dest (absolute; scopeProcs, so one whose leader exited and stayed
// elsewhere too) to the first of targets (absolute) that takes it. dest is
// frozen first, so no process in it forks or execs while they leave, and thawed after; a process thaws as it
// arrives in an unfrozen cgroup. Release never signals a process.
//
// A process no target takes is moved to a new empty cgroup beside the targets, "tego-released-<run>" under the
// first of them that exists and lets one be made (releaseLeaf): the kernel refuses a process in a cgroup that has
// controllers on for its children, which every ancestor of a scope the service manager already removed has, and
// a lone transient scope is removed the moment its only process leaves it. Only when no target takes the process and
// none lets a leaf be made does it stay where it is, counted in Left.
//
// The pid of each process scopeProcs finds (the thread group of a task dest's cgroup.threads lists) is written as root,
// and a member can still die meanwhile (SIGKILL reaches a frozen process, and with no cgroup.freeze nothing holds the
// tree): each is held by a pidfd first, and written only while that process is still in dest by the cgroup of a live
// thread of it (cgroupOf: a leader that exited elsewhere keeps naming that cgroup); after the write the pidfd says
// whether it was alive throughout, and a write that landed on a pid reused within it is put back in its parent's
// cgroup (Misplaced), as Move does. So no unrelated process, of any user, is moved by a release.
func Release(env Env, dest string, targets []string) ReleaseResult {
	res := ReleaseResult{To: map[string][]int{}}
	if err := env.FS.Freeze(dest, true); err == nil {
		res.Frozen = true
		defer func() { _ = env.FS.Freeze(dest, false) }()
	}
	from := env.rel(dest)
	leaf := releaseLeaf(dest)
	for range releaseRounds {
		pids, err := scopeProcs(env, dest)
		if err != nil || len(pids) == 0 {
			break
		}
		moved := 0
		for _, pid := range pids {
			to, done, misplaced := releaseOne(env, from, pid, targets, leaf)
			if to != "" {
				res.To[to] = append(res.To[to], pid)
			}
			if misplaced {
				res.Misplaced = append(res.Misplaced, pid)
			}
			if done {
				moved++
			}
		}
		if moved == 0 {
			break
		}
	}
	res.Left, _ = scopeProcs(env, dest)
	return res
}

// releaseLeaf is the name of the cgroup a release makes for processes no target takes: the adoption's scope name
// (adopt-<run>.scope) with the unit parts replaced by tego-released-, so one run's leaves are one name and a second
// release finds the first's. It has no unit suffix: the service manager owns every name that has one.
func releaseLeaf(dest string) string {
	name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(dest), "adopt-"), ".scope")
	return "tego-released-" + name
}

// releaseOne moves one pid read from the scope (from, relative) to the first target that takes it, or else to the
// leaf under the first target that lets one be made, with the checks Release describes. to is where it went ("" when
// it did not move); done says the pid needs nothing more (moved, gone, or no longer in the scope); misplaced that
// the write moved another process, which was put back.
func releaseOne(env Env, from string, pid int, targets []string, leaf string) (to string, done, misplaced bool) {
	w, err := env.Live.Watch(pid)
	if err != nil {
		return "", true, false // gone: nothing to move
	}
	defer func() { _ = w.Close() }()
	st, err := env.Proc.Stat(pid)
	if err != nil || st.Gone() {
		return "", true, false
	}
	if cg, err := cgroupOf(env.Proc, pid, st); err != nil || cg != from {
		return "", true, false // it left the scope by itself, or the pid already names another process
	}
	for _, t := range targets {
		if !env.FS.Exists(t) {
			continue
		}
		if to, done, misplaced, ok := releaseInto(env, w, st, pid, t); ok {
			return to, done, misplaced
		}
	}
	for _, t := range targets {
		if !env.FS.Exists(t) {
			continue
		}
		l := filepath.Join(t, leaf)
		if err := env.FS.Make(l); err != nil && !errors.Is(err, fs.ErrExist) {
			continue
		}
		if to, done, misplaced, ok := releaseInto(env, w, st, pid, l); ok {
			return to, done, misplaced
		}
	}
	return "", false, false
}

// releaseInto writes pid into dir and says what became of it; ok false is a write the kernel refused (nothing moved,
// try another place).
func releaseInto(env Env, w Watch, st proc.Stat, pid int, dir string) (to string, done, misplaced, ok bool) {
	err := env.FS.Add(dir, pid)
	if errors.Is(err, syscall.ESRCH) {
		return "", true, false, true
	}
	if err != nil {
		return "", false, false, false
	}
	if !w.Exited() {
		return dir, true, false, true // alive throughout: the write moved the process held
	}
	// It exited around the write. The pid may name a process born since, which the write moved instead.
	st2, err := env.Proc.Stat(pid)
	if err != nil || st2.StartTicks == st.StartTicks {
		return "", true, false, true
	}
	if cg, err := CgroupOf(env.Proc, pid); err == nil && cg == env.rel(dir) {
		if pcg, err := CgroupOf(env.Proc, st2.PPID); err == nil {
			_ = env.FS.Add(env.abs(pcg), pid)
		}
		return "", true, true, true
	}
	return "", true, false, true
}

// ReleaseTargets are where Release sends an adopted tree back: the cgroup it came from (relative from), then its
// ancestors up to, but not including, the cgroup2 root, for a source that is gone (its scope ended with the session
// that made it); the kernel refuses a parent that has controllers enabled for its children, and the next is tried.
// The root cgroup is never one: a process left where no target takes it stays in the adoption's cgroup, released.
func ReleaseTargets(mount, from string) []string {
	var out []string
	for p := path.Clean("/" + from); p != "/"; p = path.Dir(p) {
		out = append(out, filepath.Join(mount, p))
	}
	return out
}

// Cgroups is the system's cgroup filesystem as a CgroupFS.
type Cgroups struct{}

// Add writes pid to dir/cgroup.procs.
func (Cgroups) Add(dir string, pid int) error {
	f, err := os.OpenFile(filepath.Join(dir, "cgroup.procs"), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(strconv.Itoa(pid))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// Procs reads dir/cgroup.procs.
func (Cgroups) Procs(dir string) ([]int, error) { return readIDs(filepath.Join(dir, "cgroup.procs")) }

// Threads reads dir/cgroup.threads.
func (Cgroups) Threads(dir string) ([]int, error) {
	return readIDs(filepath.Join(dir, "cgroup.threads"))
}

// readIDs reads a cgroup file of one id per line.
func readIDs(path string) ([]int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, f := range strings.Fields(string(b)) {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, n)
		}
	}
	return out, nil
}

// Freeze writes dir/cgroup.freeze.
func (Cgroups) Freeze(dir string, frozen bool) error {
	v := "0"
	if frozen {
		v = "1"
	}
	return os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte(v), 0)
}

// Make creates the cgroup dir (mkdir(2) on cgroup2 makes it a cgroup).
func (Cgroups) Make(dir string) error { return os.Mkdir(dir, 0o755) }

// Exists reports whether dir is a directory holding a cgroup.procs.
func (Cgroups) Exists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "cgroup.procs"))
	return err == nil
}

// Pidfds is the system's pidfd_open as a Liveness.
type Pidfds struct{}

// Watch opens a pidfd on pid.
func (Pidfds) Watch(pid int) (Watch, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	return pidfdWatch(fd), nil
}

type pidfdWatch int

// Exited polls the pidfd without waiting: it is readable once the process has exited.
func (w pidfdWatch) Exited() bool {
	for {
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(w), Events: unix.POLLIN}}, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err == nil && n > 0
	}
}

func (w pidfdWatch) Close() error { return unix.Close(int(w)) }
