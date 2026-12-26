// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"math"
	"runtime"
	"runtime/debug"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// holds counts the HeldCalls in progress, and keeps the collector settings the first of them replaced: they belong to
// the whole process, so the last of the holds to end restores them, whichever order the holds end in.
var holds struct {
	mu      sync.Mutex
	n       int
	percent int
	limit   int64
}

// beginHold turns the collector off for the first hold of a set and runs a collection to completion then. A later hold
// finds it off and no collection in progress (the first one finished its collection before it let go of the lock), and
// must not run one itself: a collection stops the world, which an earlier hold's thread, in a call the runtime counts
// as running, would never let it do.
func beginHold() {
	holds.mu.Lock()
	defer holds.mu.Unlock()
	if holds.n == 0 {
		holds.percent = debug.SetGCPercent(-1)
		holds.limit = debug.SetMemoryLimit(math.MaxInt64)
		runtime.GC()
	}
	holds.n++
}

// endHold restores the collector's settings when the last hold ends.
func endHold() {
	holds.mu.Lock()
	defer holds.mu.Unlock()
	if holds.n--; holds.n == 0 {
		debug.SetMemoryLimit(holds.limit)
		debug.SetGCPercent(holds.percent)
	}
}

// HeldCall runs held, a call that stays blocked in the kernel until a goroutine answers a notification (a seccomp
// user notification, a fanotify permission event, an open that waits for its answer), while answer serves it on a
// goroutine of its own. It returns when held has, and after answer has ended: answer is given a channel that is closed
// when held has returned, and must return once it is closed (a poll for the next notification must be bounded, or
// watch that channel), so that a call that returned by itself, by an error, never leaves it behind.
//
// A held call is how three hosted runs ended in a 44-minute hang: the thread that makes it is, to the Go runtime, in
// a call it counts as running unless it was made as a system call (HeldSyscall), so a collection that has to stop
// the world waits for it, and the goroutine that would answer, stopped in an allocation or held in the first one a
// collection in progress allows, never runs: the call waits for the answer, the collection for the call. HeldCall
// does the whole ritual in one place, in the order that closes every window:
//  1. the collector's two triggers are turned off (the heap's, and the memory limit's, which a test binary with a
//     low limit would otherwise reach) and restored when it returns;
//  2. a collection is run to completion (runtime.GC waits out one a goroutine had already decided on: it checked its
//     trigger before step 1 and starts the collection after), so none is in progress or can start;
//  3. only then is the answering goroutine made, and held run.
//
// It is for a hold of a call and its answer: nothing is collected while it lasts, so keep it to the seconds the test
// needs. Holds may overlap (a test that holds two threads at once, tests that run in parallel): the settings are
// restored when the last one ends. A held call whose answer is never given waits for ever, as it would without the
// helper: answer must serve until stop is closed.
func HeldCall(held func(), answer func(stop <-chan struct{})) {
	beginHold()
	defer endHold()
	stop, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		answer(stop)
	}()
	defer func() {
		close(stop)
		<-ended
	}()
	held()
}

// HeldSyscall makes the system call trap through unix.Syscall, which tells the runtime the thread is in a system call
// (entersyscall): a collection goes on without it while the kernel holds the call. Never make a held call with
// unix.RawSyscall or with a wrapper that does (unix.Getppid, unix.Getpid and unix.Gettid are raw, and so is the
// fork of syscall.ForkExec), and tools/rulecheck fails a test file that does outside this package. Used inside a
// HeldCall: the call returns the system call's result and its error number.
func HeldSyscall(trap, a1, a2, a3 uintptr) (r1 uintptr, errno syscall.Errno) {
	r1, _, e := unix.Syscall(trap, a1, a2, a3)
	return r1, e
}
