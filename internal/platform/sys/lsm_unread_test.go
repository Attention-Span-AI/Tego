// SPDX-License-Identifier: AGPL-3.0-only

package sys

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestLSMListUnreadNamesTheCauseThatIsTrue: the words for an unreadable active LSM list say which way failed and
// why, from the errors themselves, and offer only a remedy that exists for that cause. On a kernel older than 6.8 there
// is no syscall to permit; under Docker's default profiles the call is refused by seccomp and the file by AppArmor.
func TestLSMListUnreadNamesTheCauseThatIsTrue(t *testing.T) {
	onKernel(t, "6.1.0-37-amd64") // Debian 12's: the cases below that say ENOSYS are an old kernel's
	pathErr := &os.PathError{Op: "open", Path: "/sys/kernel/security/lsm", Err: unix.ENOENT}
	deniedFile := &os.PathError{Op: "open", Path: "/sys/kernel/security/lsm", Err: unix.EACCES}
	for _, tc := range []struct {
		name         string
		sysErr, file error
		why, remedy  []string
		notWhy       []string
	}{
		{"Debian 12 under Docker's defaults: no syscall, no file", fmt.Errorf("lsm_list_modules(2): %w", unix.ENOSYS), pathErr,
			[]string{"ENOSYS", "older than Linux 6.8", "/sys/kernel/security/lsm is not there"},
			[]string{"older than 6.8 only the file can answer", "expose a readable /sys/kernel/security/lsm", "kernel 6.8 or later"}, []string{"seccomp filter outside Tego, such as Docker"}},
		{"Debian 13 under Docker's defaults: seccomp refuses the call, AppArmor the file", fmt.Errorf("lsm_list_modules(2): %w", unix.EPERM), deniedFile,
			[]string{"was refused (operation not permitted)", "seccomp filter outside Tego, such as Docker's default profile", "docker-default AppArmor"},
			[]string{"permit lsm_list_modules in the outer seccomp filter", "expose a readable /sys/kernel/security/lsm"}, []string{"older than Linux 6.8"}},
		{"a bare errno and the standard not-exist error", unix.EPERM, os.ErrNotExist,
			[]string{"was refused (operation not permitted)", "is not there"}, []string{"permit lsm_list_modules"}, nil},
		{"the call was not tried", nil, deniedFile, []string{"/sys/kernel/security/lsm was refused"}, []string{"permit lsm_list_modules"}, []string{"lsm_list_modules(2)"}},
		{"some other failure", errors.New("boom"), errors.New("bang"), []string{"lsm_list_modules(2) failed (boom)", "could not be read (bang)"}, []string{"permit lsm_list_modules"}, nil},
	} {
		why, remedy := LSMListUnreadVia(tc.sysErr, tc.file, "", nil)
		for _, w := range tc.why {
			if !strings.Contains(why, w) {
				t.Errorf("%s: why %q lacks %q", tc.name, why, w)
			}
		}
		for _, w := range tc.notWhy {
			if strings.Contains(why, w) {
				t.Errorf("%s: why %q says %q, which is not what happened", tc.name, why, w)
			}
		}
		for _, w := range tc.remedy {
			if !strings.Contains(remedy, w) {
				t.Errorf("%s: remedy %q lacks %q", tc.name, remedy, w)
			}
		}
	}
}

// TestLSMListUnreadViaNamesTheListFile: with a list file named, the words say what is wrong with it and the remedy
// starts with fixing it; with none named, the remedy says that a list can be handed in and how. The kernel's two ways are
// worded as before in both.
func TestLSMListUnreadViaNamesTheListFile(t *testing.T) {
	onKernel(t, "6.1.0-37-amd64")
	sysErr := fmt.Errorf("lsm_list_modules(2): %w", unix.ENOSYS)
	fileErr := &os.PathError{Op: "open", Path: "/sys/kernel/security/lsm", Err: unix.ENOENT}
	listErr := errors.New("lsm.list_file /run/tego-lsm/lsm-list was written in another boot")
	why, remedy := LSMListUnreadVia(sysErr, fileErr, "/run/tego-lsm/lsm-list", listErr)
	for _, w := range []string{"older than Linux 6.8", "is not there", "lsm.list_file /run/tego-lsm/lsm-list was written in another boot"} {
		if !strings.Contains(why, w) {
			t.Errorf("why %q lacks %q", why, w)
		}
	}
	if !strings.HasPrefix(remedy, "make the list file /run/tego-lsm/lsm-list what the entrypoint writes at each start") ||
		!strings.Contains(remedy, "examples/container/compose.yaml") || !strings.Contains(remedy, "only the file can answer") {
		t.Errorf("remedy with a file: %q", remedy)
	}
	why, remedy = LSMListUnreadVia(sysErr, fileErr, "", nil)
	if strings.Contains(why, "lsm.list_file") || strings.Contains(remedy, "make the list file") ||
		!strings.Contains(remedy, "hand the list in") || !strings.Contains(remedy, "lsm.list_file") || !strings.Contains(remedy, "only the file can answer") {
		t.Errorf("with no file named: why %q, remedy %q", why, remedy)
	}
}

// onKernel makes the running kernel the release rel for the test.
func onKernel(t *testing.T, rel string) {
	t.Helper()
	k, err := ParseKernelRelease(rel)
	if err != nil {
		t.Fatal(err)
	}
	was := RunningKernel
	RunningKernel = func() (KernelVersion, error) { return k, nil }
	t.Cleanup(func() { RunningKernel = was })
}

// TestLSMListENOSYSWordsFollowTheRunningKernel (public issue 111): ENOSYS from lsm_list_modules(2) read "this kernel is
// older than Linux 6.8, which added it, or a seccomp filter outside Tego hides it" on a 6.12 and a 6.8 kernel, where
// the first half is false. The running kernel's release picks the one cause that is true: at or after 6.8 only the
// filter outside Tego, and the remedy is to permit the call or expose the file, never "run on a host kernel 6.8 or later";
// before 6.8 only the old kernel, and the file as the only way; with no release read, both, as before.
func TestLSMListENOSYSWordsFollowTheRunningKernel(t *testing.T) {
	enosys := fmt.Errorf("lsm_list_modules(2): %w", unix.ENOSYS)
	absent := &os.PathError{Op: "open", Path: "/sys/kernel/security/lsm", Err: unix.ENOENT}
	for _, tc := range []struct {
		name         string
		rel          string
		unknown      bool
		why, notWhy  []string
		remedy, notR []string
	}{
		{"6.12 (Debian 13)", "6.12.74+deb13-amd64", false,
			[]string{"this kernel (6.12.74+deb13-amd64) has the call", "Linux 6.8 added it", "something outside Tego hides it", "container runtime's seccomp filter"},
			[]string{"older than"},
			[]string{"permit lsm_list_modules in the outer seccomp filter", "expose a readable /sys/kernel/security/lsm"}, []string{"older than 6.8", "host kernel 6.8 or later"}},
		{"exactly 6.8 (Ubuntu 24.04)", "6.8.0-147-generic", false,
			[]string{"this kernel (6.8.0-147-generic) has the call", "something outside Tego hides it"}, []string{"older than"},
			[]string{"permit lsm_list_modules in the outer seccomp filter"}, []string{"older than 6.8"}},
		{"7.0", "7.0.1", false, []string{"has the call"}, []string{"older than"}, []string{"permit lsm_list_modules"}, []string{"older than 6.8"}},
		{"6.1 (Debian 12)", "6.1.0-37-amd64", false,
			[]string{"this kernel (6.1.0-37-amd64) is older than Linux 6.8, which added it"}, []string{"seccomp", "outside Tego"},
			[]string{"on a kernel older than 6.8 only the file can answer", "host kernel 6.8 or later"}, nil},
		{"release unreadable", "", true,
			[]string{"this kernel is older than Linux 6.8, which added it, or a seccomp filter outside Tego hides it"}, nil,
			[]string{"on a kernel older than 6.8 only the file can answer"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var k KernelVersion
			if !tc.unknown {
				var err error
				if k, err = ParseKernelRelease(tc.rel); err != nil {
					t.Fatal(err)
				}
			}
			why, remedy := LSMListUnreadOn(k, !tc.unknown, enosys, absent, "", nil)
			for _, w := range tc.why {
				if !strings.Contains(why, w) {
					t.Errorf("why %q lacks %q", why, w)
				}
			}
			for _, w := range tc.notWhy {
				if strings.Contains(why, w) {
					t.Errorf("why %q says %q", why, w)
				}
			}
			for _, w := range tc.remedy {
				if !strings.Contains(remedy, w) {
					t.Errorf("remedy %q lacks %q", remedy, w)
				}
			}
			for _, w := range tc.notR {
				if strings.Contains(remedy, w) {
					t.Errorf("remedy %q says %q", remedy, w)
				}
			}
			// Via is On with the running kernel's release.
			if !tc.unknown {
				onKernel(t, tc.rel)
				if w2, r2 := LSMListUnreadVia(enosys, absent, "", nil); w2 != why || r2 != remedy {
					t.Errorf("Via differs from On for the running kernel")
				}
			}
		})
	}
}
