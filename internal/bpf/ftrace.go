// SPDX-License-Identifier: AGPL-3.0-only

package bpf

import (
	"errors"
	"os"
	"strings"
)

// Programs that the kernel attaches through a BPF trampoline (fentry, fexit, fmod_ret and the LSM programs) are
// patched into their function through ftrace. With kernel.ftrace_enabled at 0 the kernel does not refuse such an
// attach, and the program never runs. An administrator set that switch; Tego does not change it, and does not try to
// attach what cannot work: the probe and Prepare ask FtraceOff first and make no attach of these kinds when it holds.
// tp_btf (a raw tracepoint), a syscall tracepoint, a cgroup program and a kprobe-free uprobe do not go through ftrace.

// FtraceEnabledPath is the sysctl file.
const FtraceEnabledPath = "/proc/sys/kernel/ftrace_enabled"

// ErrFtraceOff is the refusal to attach a program that needs ftrace on a machine that has it off.
var ErrFtraceOff = errors.New("kernel.ftrace_enabled is 0 on this machine: the kernel cannot attach these programs; an " +
	"administrator set it; Tego does not change it")

// FtraceFix is what a person would choose.
const FtraceFix = "set kernel.ftrace_enabled to 1 (sysctl -w kernel.ftrace_enabled=1) if that is acceptable on this " +
	"machine, or use a tier that does not need it (landlock)"

// ftraceFile is the file FtraceOff reads; a variable so that a test can point it elsewhere.
var ftraceFile = FtraceEnabledPath

// FtraceOff reports whether kernel.ftrace_enabled is off: it reads 0, or reads as anything but 1, or cannot be read for
// a reason other than the file's absence (a doubt means off, so nothing is attached). A kernel without the file
// (no ftrace at all) is not off here: the attach is made as before and the kernel answers it.
func FtraceOff() bool { return ftraceOffAt(ftraceFile) }

func ftraceOffAt(path string) bool {
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		return strings.TrimSpace(string(b)) != "1"
	case errors.Is(err, os.ErrNotExist):
		return false
	}
	return true
}

// AttachNeedsFtrace reports whether the host-wide program called name is attached through a trampoline (fentry or
// fexit), as against a raw tracepoint (tp_btf) or a syscall tracepoint.
func AttachNeedsFtrace(name string) bool {
	kind, _, ok := AttachKindOf(name)
	if !ok || kind != AttachKindTracing {
		return false
	}
	switch name {
	case ProgSchedExec, ProgSchedExit, ProgCgroupMkdir, ProgCgroupRmdir:
		return false
	}
	return true
}
