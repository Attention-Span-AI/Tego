// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"log"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ownFilterStage is `actor own-filter <path> <argv...>`: the exec of an OwnFilter cell, made under a seccomp filter of
// the actor's own (ADR 0174 D17).
const ownFilterStage = "own-filter"

// ownFilterExec installs a seccomp filter that answers readlink and readlinkat with ENOENT, as any program of a run may
// stack one, and execs path with argv, the filter kept across the exec: Ubuntu's build of the Rust core tools then
// cannot read /proc/self/exe and skips its own check of the name a start chose. It exits stageErrnoBase+errno when the
// filter or the exec fails; an exec that succeeds is the program's.
func ownFilterExec(path string, argv []string) {
	// The filter binds the thread that installs it, which must be the one that execs.
	runtime.LockOSThread()
	if err := installReadlinkFilter(); err != nil {
		log.Printf("own-filter: %v", err)
		os.Exit(stageErrnoBase + int(errnoOf(err)))
	}
	err := unix.Exec(path, argv, os.Environ())
	os.Exit(stageErrnoBase + int(errnoOf(err)))
}

// installReadlinkFilter is no_new_privs and a filter for this thread: the native arch's readlink calls answer ENOENT,
// every other call is allowed.
func installReadlinkFilter() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	const (
		ldArch = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq    = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ret    = unix.BPF_RET | unix.BPF_K
	)
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	enoent := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.ENOENT)
	n := uint8(len(readlinkCalls))
	// arch at 4, nr at 0 (struct seccomp_data); another arch is allowed, a listed nr answers ENOENT.
	prog := []unix.SockFilter{
		{Code: ldArch, K: 4},
		{Code: jeq, Jt: 0, Jf: n + 1, K: auditArch},
		{Code: ldArch, K: 0},
	}
	for i, nr := range readlinkCalls {
		prog = append(prog, unix.SockFilter{Code: jeq, Jt: n - uint8(i), Jf: 0, K: nr})
	}
	prog = append(prog, unix.SockFilter{Code: ret, K: allow}, unix.SockFilter{Code: ret, K: enoent})
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); errno != 0 {
		return errno
	}
	return nil
}

// errnoOf is err's errno, EINVAL for an error that carries none.
func errnoOf(err error) unix.Errno {
	if e, ok := err.(unix.Errno); ok {
		return e
	}
	return unix.EINVAL
}
