// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/internal/runscope"
)

// procHidepid matches the option of a procfs mounted so that a user sees only their own processes (hidepid=1 and 2, or
// their names noaccess and invisible; ptraceable hides too).
var procHidepid = regexp.MustCompile(`(^|,)hidepid=(1|2|4|noaccess|invisible|ptraceable)(,|$)`)

// hiddenByHidepid says that readErr, the failure to read pid 1's cgroup file, is because /proc hides the other users'
// processes and not because the file is not there: the error is the one hidepid gives (no such file, permission
// denied), the mount table's /proc line (the last one: the top of the stack) shows hidepid, and the cgroup namespace
// is the machine's first one, where the rule asks nothing of pid 1 (runscope.Decide).
func hiddenByHidepid(readErr error, mountinfo []byte, cgroupNS uint64) bool {
	if cgroupNS != runscope.InitCgroupNS {
		return false
	}
	if !errors.Is(readErr, os.ErrNotExist) && !errors.Is(readErr, syscall.EACCES) && !errors.Is(readErr, syscall.EPERM) {
		return false
	}
	hidden := false
	for _, line := range strings.Split(string(mountinfo), "\n") {
		// id parent major:minor root mountpoint options [optional fields] - fstype source superblock-options
		f := strings.Fields(line)
		sep := slices.Index(f, "-")
		if len(f) < 7 || f[4] != "/proc" || sep < 0 || len(f) <= sep+3 {
			continue
		}
		hidden = procHidepid.MatchString(f[sep+3])
	}
	return hidden
}

// procMountInfo is this process's mount table, nil when it cannot be read.
func procMountInfo() []byte {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	return b
}

// ownCgroupNS is the inode of this process's cgroup namespace, 0 when it cannot be read.
func ownCgroupNS() uint64 {
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/cgroup", &st); err != nil {
		return 0
	}
	return st.Ino
}
