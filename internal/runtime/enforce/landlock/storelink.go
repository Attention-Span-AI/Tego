// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// A loader with several names on an optimised Nix store (ADR 0174 D5). holdLoader refuses a multiply linked loader
// while an enforced deny_read directory exists, because one of its other names could be an unenumerated child of that
// directory and the grant, on the inode, would open the denied name itself (E29, E32). With auto-optimise-store every
// store file with a twin has two or more names, the glibc loader included, so on such a system every run of a dynamic
// program failed closed at every tier. The exemption below holds such a loader when no other name of it can be a
// secret: it lies on the store's own mount, of a local disk file system, owned by the machine's root with no group or
// other write bit, readable by every user (its content is public through its store name), and no enforced deny_read
// directory resolves into the store. Only root makes a name inside the store, and the Nix optimiser links store files
// with store files only. fs.protected_hardlinks is recorded, not required: root goes round it, and the agent never
// runs as root.

// nixStore is the store the exemption admits loaders beneath; tests point it at a directory of their own, since the
// host running them has none.
var nixStore = agent.NixStore

// storeLinkFacts is what the exemption asks of the machine about the loader held at fd, beyond its path: who owns it,
// its mode, its mount, its file system, the user namespace and the sysctl. Tests replace it: they can make neither a
// root-owned file nor a mount.
var storeLinkFacts = readStoreLinkFacts

// readStoreLinkFacts asks the held descriptor itself (agent.StoreLinkFactsOf), never its path again.
func readStoreLinkFacts(fd int, st *unix.Stat_t) agent.StoreLinkFacts {
	return agent.StoreLinkFactsOf(st, func(sfs *unix.Statfs_t) error { return unix.Fstatfs(fd, sfs) },
		func(mask int, sx *unix.Statx_t) error {
			return unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, mask, sx)
		}, nixStore)
}

// mountPoint is agent.MountPointOf; tests stand in a mount of their own.
var mountPoint = agent.MountPointOf

// deniedMountDev is the device ("major:minor") of the mount-table row of the mount holding a held deny_read folder,
// from its descriptor's statx mount id; tests stand in another mount. Never the folder's st_dev (agent.DeniedOnStoreFS).
var deniedMountDev = func(fd int) (string, bool) {
	var sx unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, unix.STATX_MNT_ID, &sx) != nil || sx.Mask&unix.STATX_MNT_ID == 0 {
		return "", false
	}
	return mountDevOfID(sx.Mnt_id)
}

// pathMountDev is deniedMountDev for a path (an overlay's layer folder), its links followed.
var pathMountDev = func(p string) (string, bool) {
	var sx unix.Statx_t
	if unix.Statx(unix.AT_FDCWD, p, unix.AT_STATX_DONT_SYNC, unix.STATX_MNT_ID, &sx) != nil || sx.Mask&unix.STATX_MNT_ID == 0 {
		return "", false
	}
	return mountDevOfID(sx.Mnt_id)
}

// mountDevOfID is the "major:minor" of the mount with id in this process's table.
func mountDevOfID(id uint64) (string, bool) {
	r, ok := agent.MountRowOf(id)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%d:%d", r.Major, r.Minor), true
}

// exemptFSType is the file system a link_exemptions item records: the statfs name on a local disk, and the mount
// table's type for a store a virtual machine is given (ADR 0174 D5's amendment), since virtiofs reports FUSE's magic.
func exemptFSType(f agent.StoreLinkFacts) string {
	if agent.LocalDiskFS(f.Magic) == "" && agent.SharedStoreFS(f.MountType, f.Magic) {
		return f.MountType
	}
	return f.FSName
}

// heldPath is the path the kernel gives the descriptor, every link resolved: where the loader really is; "" when it
// cannot be read.
func heldPath(fd int) string {
	p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return ""
	}
	return p
}
