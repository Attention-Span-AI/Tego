// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/internal/runscope"
)

const (
	procVisible = "28 22 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw\n"
	procHidden  = "28 22 0:23 / /proc rw,relatime shared:13 - proc proc rw,hidepid=invisible\n"
	procNoAcc   = "28 22 0:23 / /proc rw,relatime - proc proc rw,hidepid=noaccess,gid=1\n"
	procNumeric = "28 22 0:23 / /proc rw,relatime - proc proc rw,hidepid=2\n"
	procOthers  = "40 22 0:30 / /home/proc rw - proc proc rw,hidepid=2\n" + procVisible
)

// With /proc mounted hidepid, another user's /proc/<pid> is gone for an ordinary user, pid 1's included, so a missing
// /proc/1/cgroup there says nothing about the service manager. It stands for "at the top" only where the cgroup
// namespace is the machine's first one (the rule's own path-only case) and the mount table says why it is missing.
func TestHiddenInitCgroupIsNotAServiceManagerBelowTheTop(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		mount string
		ns    uint64
		want  bool
	}{
		{"hidepid=invisible, no such file", os.ErrNotExist, procHidden, runscope.InitCgroupNS, true},
		{"hidepid=noaccess, permission denied", syscall.EACCES, procNoAcc, runscope.InitCgroupNS, true},
		{"hidepid=2 spelled as a number", syscall.ENOENT, procNumeric, runscope.InitCgroupNS, true},
		{"/proc not mounted hidepid: a manager that is not there", os.ErrNotExist, procVisible, runscope.InitCgroupNS, false},
		{"another mount's hidepid is not /proc's", os.ErrNotExist, procOthers, runscope.InitCgroupNS, false},
		{"not the first cgroup namespace", os.ErrNotExist, procHidden, runscope.InitCgroupNS + 1, false},
		{"another read failure", syscall.EIO, procHidden, runscope.InitCgroupNS, false},
		{"no mount table", os.ErrNotExist, "", runscope.InitCgroupNS, false},
	} {
		if got := hiddenByHidepid(tc.err, []byte(tc.mount), tc.ns); got != tc.want {
			t.Errorf("%s: hiddenByHidepid = %v, want %v", tc.name, got, tc.want)
		}
	}
}
