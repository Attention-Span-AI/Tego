// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// NixStore is where Nix keeps every program of a NixOS system, one directory per build. With auto-optimise-store
// (or `nix-store --optimise`) identical files there are hard links of one inode, so every loader, shell and
// interpreter on such a system has two or more names (ADR 0174 D5).
const NixStore = "/nix/store"

// zfsSuperMagic is ZFS's statfs magic; ZFS is built outside the kernel tree, so golang.org/x/sys does not name it.
const zfsSuperMagic = 0x2fc12fc1

// localDiskFS maps the statfs magic of each file system a store file may lie on for ADR 0174 D5's loader exemption to
// its name: the disk file systems NixOS installs on. Each keeps st_uid, st_mode and st_nlink as the inode holds them on
// a local device. Not on the list, on purpose: overlayfs (a live ISO's store: its upper layer's inode is not the lower
// one's, and a copy-up gives a new inode), FUSE (its server reports any owner and link count it likes), every network
// file system (the server decides ownership), and tmpfs (no installed store lives there). ext2, ext3 and ext4 share
// one magic.
var localDiskFS = map[int64]string{
	unix.EXT4_SUPER_MAGIC:     "ext4",
	unix.XFS_SUPER_MAGIC:      "xfs",
	unix.BTRFS_SUPER_MAGIC:    "btrfs",
	zfsSuperMagic:             "zfs",
	unix.BCACHEFS_SUPER_MAGIC: "bcachefs",
	unix.F2FS_SUPER_MAGIC:     "f2fs",
}

// LocalDiskFS names the file system of statfs magic m when it is one D5's loader exemption accepts, "" for any other.
func LocalDiskFS(m int64) string { return localDiskFS[m] }

// sharedStoreFS maps the mount-table type of a store a virtual machine is given to the statfs magic that type reports
// (ADR 0174 D5, amended 2026-12-09): a NixOS test machine's default store is an overlay of the host's store, and with
// virtualisation.writableStore = false the host's store itself, shared as 9p or virtiofs. Each is decided by the mount
// table's type, never by the magic alone: virtiofs reports FUSE's magic, and a user's own FUSE mount (fusermount3) is
// typed fuse or fuse.<subtype> in the table, which no user can make read virtiofs or 9p. The magic must agree with the
// type, so a row whose type and file system disagree is refused.
var sharedStoreFS = map[string]int64{
	"overlay":  unix.OVERLAYFS_SUPER_MAGIC,
	"9p":       unix.V9FS_MAGIC,
	"virtiofs": unix.FUSE_SUPER_MAGIC,
}

// SharedStoreFS reports whether a mount typed fstype in the mount table, whose statfs magic is m, is a store a virtual
// machine is given that D5's amendment holds a loader on.
func SharedStoreFS(fstype string, m int64) bool {
	want, ok := sharedStoreFS[fstype]
	return ok && want == m
}

// FSName names the file system of statfs magic m for a message: LocalDiskFS's name, overlay, fuse, tmpfs, or the
// magic in hex.
func FSName(m int64) string {
	if n := localDiskFS[m]; n != "" {
		return n
	}
	switch m {
	case unix.OVERLAYFS_SUPER_MAGIC:
		return "overlay"
	case unix.FUSE_SUPER_MAGIC:
		return "fuse"
	case unix.TMPFS_MAGIC:
		return "tmpfs"
	case unix.NFS_SUPER_MAGIC:
		return "nfs"
	case unix.V9FS_MAGIC:
		return "9p"
	}
	return "magic 0x" + strconv.FormatUint(uint64(m), 16)
}

// protectedHardlinksPath is the sysctl fs.protected_hardlinks. D5 records it and decides nothing on it: root goes round
// it, and the agent never runs as root (ADR 0174 D5).
const protectedHardlinksPath = "/proc/sys/fs/protected_hardlinks"

// ProtectedHardlinks reads fs.protected_hardlinks: "0", "1", or "" when it cannot be read.
func ProtectedHardlinks() string {
	b, err := os.ReadFile(protectedHardlinksPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// UnderStore reports whether p, a clean absolute path, lies strictly beneath store (the store directory itself is
// not a store file).
func UnderStore(store, p string) bool {
	return strings.HasPrefix(p, store+"/") && len(p) > len(store)+1
}

// RootOnlyWritable is the test the tree uses for "the agent cannot change this file" (compile_own.go, ADR 0174 D5):
// the inode's owner is uid 0 as the initial user namespace sees it, it has no group or other write bit, and the
// agent can never hold root's ids (agentMayBeRoot: a root launcher with no sudo user, an adoption, or setuid: true).
// A Landlock or DAC grant never overrides the inode's mode, so no name of such a file, however many it has, lets the
// agent write it. initialNS is config.InitialUserNamespace's answer: in a nested user namespace st_uid 0 is that namespace's
// root, the user who made it, so the uid says nothing and the test fails closed. It returns "" when the test holds,
// else the first condition that does not.
//
// A launch from inside a user namespace (`unshare -Ur tego run`) is refused before either place asks: the machine
// configuration's trust walk sees / owned by the overflow uid and stops the run ([config-untrusted]). The namespace
// test here is the hold's own check, which its unit tests prove on their own.
func RootOnlyWritable(uid, mode uint32, initialNS, agentMayBeRoot bool) string {
	switch {
	case !initialNS:
		return "tego does not run in the initial user namespace, so its owner uid 0 may be another user's"
	case uid != 0:
		return "it is not owned by root (uid " + strconv.FormatUint(uint64(uid), 10) + ")"
	case mode&0o022 != 0:
		return fmt.Sprintf("a group or other write bit is set (mode %#o)", mode&0o7777)
	case agentMayBeRoot:
		return "the agent may run as root (a root launcher with no sudo user, an adoption, or setuid: true)"
	}
	return ""
}

// LinkExemption is one file a run holds although it has several names (ADR 0174 D5): one item of run_start.link_exemptions.
type LinkExemption struct {
	// Site is where in the code the exemption was made: LinkSiteLoader or LinkSiteHarnessHook.
	Site string
	// Path is the held file's resolved path; Dev and Ino its identity; Nlink its link count.
	Path     string
	Dev, Ino uint64
	Nlink    uint64
	// UID and Mode are its owner and permission bits as the initial user namespace sees them.
	UID, Mode uint32
	// Mount is the mount it lies on (the store's), and FSType that mount's file system.
	Mount, FSType string
	// ProtectedHardlinks is fs.protected_hardlinks as read at the start of the run, "" when unreadable.
	ProtectedHardlinks string
}

// The places a file with several names is held (LinkExemption.Site).
const (
	// LinkSiteLoader is the Landlock builder's ELF loader grant (holdLoader).
	LinkSiteLoader = "loader"
	// LinkSiteHarnessHook is the harness hook's own program and its loader (WithHarnessHook, AdmitHook).
	LinkSiteHarnessHook = "harness_hook"
)

// AgentMayBeRoot is compile_own.go's agentMayBeRoot for a compiled table (ADR 0174 D5), from the table's own agent:
// its uid is root's, the table is an adoption's (WithAdoption), or the contract lets a setuid program inside the run
// gain its ids (setuid: true). A table with no contract fails closed.
func (rt *RuleTable) AgentMayBeRoot() bool {
	c := rt.DecisionContract()
	return rt.agentUID == 0 || rt.adopted || c == nil || c.Setuid
}

// StoreLinkFacts are what ADR 0174 D5's loader exemption asks of the machine about one held loader
// (StoreLinkFactsOf).
type StoreLinkFacts struct {
	UID, Mode uint32
	// StoreMount says the descriptor lies on the mount that holds the store itself (statx's mount id, equal on both),
	// so a bind mount of a store directory elsewhere, or another file system mounted inside the store, is not it.
	StoreMount bool
	// Magic is the statfs type of the descriptor's file system; FSName names it.
	Magic  int64
	FSName string
	// InitialNS says tego runs in the initial user namespace (config.InitialUserNamespace), where uid 0 is root's.
	InitialNS bool
	// ProtectedHardlinks is fs.protected_hardlinks as read, "" when unreadable; recorded only.
	ProtectedHardlinks string
	// MountID is the mount id statx gave the file (0 when it gave none): where the record finds the real mount point.
	MountID uint64
	// UnsearchableParent is the first folder between the store and the file that others cannot search (no o+x), so
	// the file's store name is not readable by every user after all; "" when every one is searchable. The caller that
	// knows the file's path sets it (StoreParentsSearchable).
	UnsearchableParent string
	// MountType is the type the mount table gives the mount with MountID ("" when the table has no such row), and
	// MountLayers the layer directories an overlay row's options name: what D5's amendment decides a store a virtual
	// machine is given by (SharedStoreFS).
	MountType   string
	MountLayers []string
	// MountDev is that row's device as the mount table gives it ("major:minor"): the file system's own number. On an
	// overlay without xino a regular file reports its layer's device in st_dev (round sixteen measured the glibc loader
	// at 0:36 while /nix/store and its folders show 0:34), so a file's st_dev never decides what file system it is on.
	MountDev string
	// DeniedOnFS is the first enforced deny_read directory that lies on the loader's file system, or, for an overlay, on
	// the file system of a layer directory its options name that can be examined; "" when none does. The caller that
	// holds the deny_read directories sets it (DeniedOnStoreFS). Only D5's amendment reads it: on a local disk the store
	// shares the root's file system with every home folder, and only root makes a store name there.
	DeniedOnFS string
}

// StoreParentsSearchable is StoreLinkFacts.UnsearchableParent for p, a path beneath store: the first folder from store
// down to p's own folder, store excluded (its mode is root:nixbld 1775), whose mode has no o+x, read without
// following a link; "" when there is none. A folder that cannot be examined counts as one.
func StoreParentsSearchable(store, p string) string {
	if !UnderStore(store, p) {
		return ""
	}
	var dirs []string
	for d := filepath.Dir(p); d != store && UnderStore(store, d); d = filepath.Dir(d) {
		dirs = append(dirs, d)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		var st unix.Stat_t
		if err := unix.Lstat(dirs[i], &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o001 == 0 {
			return dirs[i]
		}
	}
	return ""
}

// StoreLinkFactsOf is StoreLinkFacts of a file whose stat is st: statfs and statx ask the file itself (the run asks
// its held descriptor, so no path is resolved again; tego doctor, holding none, asks the path), and store is the
// store's directory, whose mount the file's is compared with.
func StoreLinkFactsOf(st *unix.Stat_t, statfs func(*unix.Statfs_t) error, statx func(mask int, sx *unix.Statx_t) error, store string) StoreLinkFacts {
	f := StoreLinkFacts{UID: st.Uid, Mode: st.Mode, InitialNS: config.InitialUserNamespace(), ProtectedHardlinks: ProtectedHardlinks()}
	var sfs unix.Statfs_t
	if statfs(&sfs) == nil {
		f.Magic = int64(sfs.Type) // uint32 on s390x
		f.FSName = FSName(f.Magic)
	}
	var held, at unix.Statx_t
	if statx(unix.STATX_MNT_ID, &held) == nil && held.Mask&unix.STATX_MNT_ID != 0 {
		f.MountID = held.Mnt_id
		if unix.Statx(unix.AT_FDCWD, store, unix.AT_STATX_DONT_SYNC, unix.STATX_MNT_ID, &at) == nil && at.Mask&unix.STATX_MNT_ID != 0 {
			f.StoreMount = held.Mnt_id == at.Mnt_id
		}
		if r, ok := mountRowOf(f.MountID); ok {
			f.MountType, f.MountLayers, f.MountDev = r.FSType, r.Layers, fmt.Sprintf("%d:%d", r.Major, r.Minor)
		}
	}
	return f
}

// MountRowOf is the row of the mount with id in this process's mount table, read anew.
func MountRowOf(id uint64) (MountRecord, bool) { return mountRowOf(id) }

// mountRowOf is MountRowOf; tests stand in a table of their own.
var mountRowOf = func(id uint64) (MountRecord, bool) {
	mt, _, err := ReadMountSnapshot(DefaultMountInfo)
	if err != nil {
		return MountRecord{}, false
	}
	for _, r := range mt.Records() {
		if uint64(r.ID) == id {
			return r, true
		}
	}
	return MountRecord{}, false
}

// DeniedOnStoreFS is StoreLinkFacts.DeniedOnFS for a loader whose mount's row has device storeDev ("major:minor", from
// the mount table): the first of denied whose own mount's row (mountDevOf: the mount id of the folder's held descriptor,
// looked up in the table) has storeDev or the device of the mount holding one of layers that can be examined. Decided by
// mount, never by a file's st_dev, which on an overlay without xino is its layer's (the code review's finding 6,
// measured in round sixteen). A deny_read folder whose mount cannot be read counts as on it, as does an unknown storeDev.
func DeniedOnStoreFS(storeDev string, layers []string, denied []string, mountDevOf func(string) (string, bool)) string {
	devs := []string{storeDev}
	for _, l := range layers {
		if d, ok := mountDevOf(l); ok {
			devs = append(devs, d)
		}
	}
	for _, d := range denied {
		at, ok := mountDevOf(d)
		if !ok || storeDev == "" || slices.Contains(devs, at) {
			return d
		}
	}
	return ""
}

// StoreLinkFactsAt is StoreLinkFactsOf for the file at path, every link followed, with its stat.
func StoreLinkFactsAt(path, store string) (StoreLinkFacts, unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return StoreLinkFacts{}, st, err
	}
	f := StoreLinkFactsOf(&st, func(sfs *unix.Statfs_t) error { return unix.Statfs(path, sfs) },
		func(mask int, sx *unix.Statx_t) error {
			return unix.Statx(unix.AT_FDCWD, path, unix.AT_STATX_DONT_SYNC, mask, sx)
		}, store)
	return f, st, nil
}

// StoreLoaderRefusal decides ADR 0174 D5's exemption for a loader with several names whose resolved path is path and
// whose facts are f, in store: "" when it is held, else the condition that failed. denied is every enforced deny_read
// directory's resolved path.
func StoreLoaderRefusal(store, path string, f StoreLinkFacts, denied []string) string {
	if !UnderStore(store, path) {
		return "it is not in " + store
	}
	for _, d := range denied {
		if d == store || UnderStore(store, d) {
			return fmt.Sprintf("the deny_read directory %q is inside %s: a protected folder inside the store is readable by every user of the machine through its store name, and Tego cannot protect it", d, store)
		}
	}
	switch {
	case !f.StoreMount:
		return "it is not on the mount of " + store
	case LocalDiskFS(f.Magic) == "" && !SharedStoreFS(f.MountType, f.Magic):
		if _, shared := sharedStoreFS[f.MountType]; shared {
			return fmt.Sprintf("the mount table types the store %s, but its file system reports %s", f.MountType, f.FSName)
		}
		return fmt.Sprintf("the store's file system is %s, not a local disk file system (ext4, xfs, btrfs, zfs, bcachefs or f2fs), "+
			"nor a store a virtual machine is given (overlay, 9p or virtiofs by the mount table)", rawOr(f.MountType, f.FSName))
	case LocalDiskFS(f.Magic) == "" && f.DeniedOnFS != "":
		return fmt.Sprintf("the deny_read directory %q lies on the store's %s file system or a layer of it, where Tego cannot tell a second name of the loader from a protected file", f.DeniedOnFS, f.MountType)
	case f.Mode&(unix.S_ISUID|unix.S_ISGID) != 0:
		return fmt.Sprintf("it has a set-id bit (mode %#o)", f.Mode&0o7777)
	case f.Mode&0o004 == 0:
		return fmt.Sprintf("it is not readable by every user (mode %#o)", f.Mode&0o7777)
	case f.UnsearchableParent != "":
		return fmt.Sprintf("the folder %s above it is not searchable by every user, so its store name is not readable by every user", f.UnsearchableParent)
	}
	// The agent never runs as root here: the launcher refuses a root target (run_child.go), and setuid: true does not
	// change who owns the store's files, which only root can link.
	if why := RootOnlyWritable(f.UID, f.Mode, f.InitialNS, false); why != "" {
		return why
	}
	return ""
}

// MountPointOf is the point of the mount with id in this process's mount table, "" when the table cannot be read or has
// no such mount: run_start.link_exemptions names the real mount, so a reader can tell a store that is its own mount
// from a store that is a folder of a larger file system (Nix on another distribution, a ZFS or btrfs /nix).
func MountPointOf(id uint64) string {
	if id == 0 {
		return ""
	}
	mt, _, err := ReadMountSnapshot(DefaultMountInfo)
	if err != nil {
		return ""
	}
	for _, r := range mt.Records() {
		if uint64(r.ID) == id {
			return r.Point
		}
	}
	return ""
}
