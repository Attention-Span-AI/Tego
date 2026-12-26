// SPDX-License-Identifier: AGPL-3.0-only

package bpf

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestFtraceOffReadsTheSysctlSafely: 0 is off, 1 is on, anything else and any read error but "no such file" is off (a
// doubt attaches nothing), and a kernel without the file is not off here (the kernel answers the attach).
func TestFtraceOffReadsTheSysctlSafely(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, tc := range map[string]struct {
		path string
		off  bool
	}{
		"0":                {write("zero", "0\n"), true},
		"1":                {write("one", "1\n"), false},
		"2":                {write("two", "2\n"), true},
		"garbage":          {write("garbage", "on"), true},
		"empty":            {write("empty", ""), true},
		"absent":           {filepath.Join(dir, "none"), false},
		"unreadable (dir)": {dir, true},
	} {
		if got := ftraceOffAt(tc.path); got != tc.off {
			t.Errorf("%s: off = %v, want %v", name, got, tc.off)
		}
	}
}

// TestOnlyTrampolineProgramsNeedFtrace: fentry and fexit programs do, tp_btf and the syscall tracepoints do not.
func TestOnlyTrampolineProgramsNeedFtrace(t *testing.T) {
	for _, n := range TrackPrograms {
		if AttachNeedsFtrace(n) {
			t.Errorf("%s is a raw tracepoint program and needs no ftrace", n)
		}
	}
	for _, n := range []string{ProgSchedExec, ProgSchedExit} {
		if AttachNeedsFtrace(n) {
			t.Errorf("%s is a raw tracepoint program and needs no ftrace", n)
		}
	}
	for _, n := range []string{ProgFileOpen, ProgPathUnlink, ProgSocketConnect} {
		if !AttachNeedsFtrace(n) {
			t.Errorf("%s is attached through a trampoline and needs ftrace", n)
		}
	}
	for n := range ExecResultTracepoints {
		if AttachNeedsFtrace(n) {
			t.Errorf("%s is a syscall tracepoint program and needs no ftrace", n)
		}
	}
	if AttachNeedsFtrace("not-a-program") {
		t.Error("an unknown name needs ftrace")
	}
}

// TestAttachTraceMakesNoTrampolineAttachWithFtraceOff: Prepare's attach of a host-wide program refuses a fentry or fexit
// program before the kernel is asked when kernel.ftrace_enabled is 0, and a raw tracepoint program is not affected.
func TestAttachTraceMakesNoTrampolineAttachWithFtraceOff(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ftrace_enabled")
	if err := os.WriteFile(p, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := ftraceFile
	ftraceFile = p
	t.Cleanup(func() { ftraceFile = old })
	if _, err := AttachTrace(ProgFileOpen, nil); !errors.Is(err, ErrFtraceOff) {
		t.Errorf("fexit at ftrace_enabled=0: %v, want ErrFtraceOff", err)
	}
	if _, err := AttachTrace(ProgSchedExec, nil); !errors.Is(err, ErrAttachRefused) || errors.Is(err, ErrFtraceOff) {
		t.Errorf("tp_btf at ftrace_enabled=0: %v, want the nil-program refusal only", err)
	}
	if err := os.WriteFile(p, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AttachTrace(ProgFileOpen, nil); !errors.Is(err, ErrAttachRefused) || errors.Is(err, ErrFtraceOff) {
		t.Errorf("fexit at ftrace_enabled=1: %v, want the nil-program refusal only", err)
	}
}
