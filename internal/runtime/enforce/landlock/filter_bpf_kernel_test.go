// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package landlock

import (
	"errors"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestFilterRefusesBPFOnKernel is the bpf arm against the real kernel: under tier landlock's filter bpf(2) answers
// EPERM. The call is BPF_OBJ_GET of a pin that does not exist, a command kernel.unprivileged_bpf_disabled does not
// refuse on a current kernel (it refuses the creation of a map and the load of a program), so the control, the same
// call under the filter without the arm, reaches the kernel's own lookup and answers ENOENT: the commands that take
// a descriptor or a pin are what the arm closes. A kernel that refuses every command of an unprivileged task
// answers the control EPERM too; the arm's answer is still asked there, and the log says the control showed nothing.
func TestFilterRefusesBPFOnKernel(t *testing.T) {
	const bpfObjGet = 7
	pin, err := unix.BytePtrFromString(filepath.Join(t.TempDir(), "no-such-pin"))
	if err != nil {
		t.Fatal(err)
	}
	// union bpf_attr's BPF_OBJ_* member: pathname, bpf_fd, file_flags.
	attr := struct {
		pathname uint64
		fd       uint32
		flags    uint32
	}{pathname: uint64(uintptr(unsafe.Pointer(pin)))}
	call := func() []error {
		_, _, e := unix.Syscall(unix.SYS_BPF, bpfObjGet, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
		return []error{errnoOrNil(e)}
	}
	for _, tc := range []struct {
		name string
		arm  bool
	}{{"without the arm", false}, {"tier landlock's filter", true}} {
		prog, err := assembleFilter(NativeArch(), filterOpts{abi: minTruncateABI, bpfDeny: tc.arm})
		if err != nil {
			t.Fatalf("assemble: %v", err)
		}
		errs, ok := runFiltered(prog, call)
		if !ok {
			t.Skip("could not install a seccomp filter on this thread")
		}
		switch {
		case tc.arm && !errors.Is(errs[0], unix.EPERM):
			t.Errorf("%s: bpf(BPF_OBJ_GET) returned %v, want EPERM", tc.name, errs[0])
		case !tc.arm && errors.Is(errs[0], unix.EPERM):
			t.Logf("%s: this kernel refuses the command itself (%v), so the control shows nothing of the arm", tc.name, errs[0])
		case !tc.arm && !errors.Is(errs[0], unix.ENOENT):
			t.Errorf("%s: bpf(BPF_OBJ_GET) of a missing pin returned %v, want the kernel's ENOENT", tc.name, errs[0])
		}
	}
	runtime.KeepAlive(pin) // attr holds its address as an integer
}
