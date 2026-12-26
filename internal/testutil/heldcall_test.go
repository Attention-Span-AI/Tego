// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestHeldCallRunsTheRitual: while the held call runs both of the collector's triggers are off, a collection has run
// to completion before the answering goroutine was made, and when HeldCall returns the answerer has ended and both
// triggers are what the test had set.
func TestHeldCallRunsTheRitual(t *testing.T) {
	prevPercent := debug.SetGCPercent(77)
	defer debug.SetGCPercent(prevPercent)
	prevLimit := debug.SetMemoryLimit(1 << 40)
	defer debug.SetMemoryLimit(prevLimit)

	var before, atAnswer runtime.MemStats
	runtime.ReadMemStats(&before)
	answered := make(chan struct{})
	var percentInHold int
	var limitInHold int64
	HeldCall(func() {
		percentInHold = debug.SetGCPercent(-1) // reads, and leaves it off
		limitInHold = debug.SetMemoryLimit(-1)
	}, func(stop <-chan struct{}) {
		runtime.ReadMemStats(&atAnswer)
		<-stop
		close(answered)
	})
	select {
	case <-answered:
	default:
		t.Fatal("HeldCall returned before its answering goroutine ended")
	}
	if percentInHold != -1 {
		t.Errorf("GC percent during the hold = %d, want it off (-1)", percentInHold)
	}
	if limitInHold != math.MaxInt64 {
		t.Errorf("memory limit during the hold = %d, want it lifted", limitInHold)
	}
	if atAnswer.NumGC <= before.NumGC {
		t.Errorf("collections done when the answerer started = %d, before the call %d: none was run to completion first", atAnswer.NumGC, before.NumGC)
	}
	if got := debug.SetGCPercent(77); got != 77 {
		t.Errorf("GC percent after the hold = %d, want the 77 the test had", got)
	}
	if got := debug.SetMemoryLimit(-1); got != 1<<40 {
		t.Errorf("memory limit after the hold = %d, want the 1<<40 the test had", got)
	}
}

// TestOverlappingHoldsRestoreWhenTheLastEnds: a hold made inside another leaves the collector off, and the settings come
// back only when the outer one ends.
func TestOverlappingHoldsRestoreWhenTheLastEnds(t *testing.T) {
	prev := debug.SetGCPercent(55)
	defer debug.SetGCPercent(prev)
	var afterInner int
	HeldCall(func() {
		HeldCall(func() {}, func(stop <-chan struct{}) { <-stop })
		afterInner = debug.SetGCPercent(-1)
	}, func(stop <-chan struct{}) { <-stop })
	if afterInner != -1 {
		t.Errorf("GC percent after the inner hold ended = %d, want it still off while the outer one lasts", afterInner)
	}
	if got := debug.SetGCPercent(55); got != 55 {
		t.Errorf("GC percent after both ended = %d, want the 55 the test had", got)
	}
}

// notifyGetppid installs, on the calling (locked) thread, a seccomp filter that has every getppid wait for an answer
// from the listener it returns; it skips the test where the kernel or a profile has no such listener.
func notifyGetppid(t *testing.T) int {
	t.Helper()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Skipf("no_new_privs: %v", err)
	}
	prog := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_GETPPID, Jt: 0, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_USER_NOTIF},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	fd, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, uintptr(unsafe.Pointer(&fprog)))
	if errno != 0 {
		t.Skipf("no seccomp user notification listener here: %v", errno)
	}
	return int(fd)
}

// answerContinue serves one notification on fd with CONTINUE, or returns when stop is closed first.
func answerContinue(fd int, stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		default:
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if n, _ := unix.Poll(fds, 50); n > 0 {
			break
		}
	}
	var req [80]byte // seccomp_notif: id, pid, flags, seccomp_data
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SECCOMP_IOCTL_NOTIF_RECV, uintptr(unsafe.Pointer(&req[0]))); e != 0 {
		return
	}
	var resp [24]byte // seccomp_notif_resp: id, val, error, flags
	copy(resp[:8], req[:8])
	*(*uint32)(unsafe.Pointer(&resp[20])) = unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE
	unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SECCOMP_IOCTL_NOTIF_SEND, uintptr(unsafe.Pointer(&resp[0])))
}

// TestHeldSyscallIsServedUnderANotification: a getppid held by a seccomp notification on this thread is answered by
// the goroutine HeldCall made, with every collection forced: the shape of the hangs HeldCall closes, in the order it
// makes safe, many times over. (Run it with GOGC=1 in a race build for the harshest form.)
func TestHeldSyscallIsServedUnderANotification(t *testing.T) {
	want := os.Getppid()
	rounds := 40
	if testing.Short() {
		rounds = 5
	}
	for i := range rounds {
		got := make(chan int, 1)
		go func() {
			runtime.LockOSThread() // never unlocked: the filtered thread ends with this goroutine
			fd := notifyGetppid(t)
			defer unix.Close(fd)
			var r uintptr
			HeldCall(func() { r, _ = HeldSyscall(unix.SYS_GETPPID, 0, 0, 0) }, func(stop <-chan struct{}) { answerContinue(fd, stop) })
			got <- int(r)
		}()
		if g := <-got; g != want {
			t.Fatalf("round %d: held getppid = %d, want %d", i, g, want)
		}
	}
}
