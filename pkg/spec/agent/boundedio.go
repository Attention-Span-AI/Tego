// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Compile reads files and lists directories whose content someone other than the operator chose: the
// binaries R8 opens for their PT_INTERP loader or #! interpreter (the command, an mcp command and exec.allow
// entries, which often sit in the worktree: ./run.sh, .venv/bin/python, node_modules/.bin), and R20's .git
// files, commondir files and git configs beneath a write entry, and the directories beneath it. The next
// compile may run as root under sudo, and I6 bounds every read it makes, so every one of those reads goes
// through openData, which a file's owner cannot turn into a wait on the file, an unbounded read or a driver's
// side effect. The shapes it refuses: a FIFO blocks an ordinary open until a writer comes and then feeds the
// read as long as the writer likes; /dev/zero never ends; a sparse file can claim any size; opening some
// devices acts (a watchdog starts counting down when opened); a file of the kernel's own interfaces is a
// handler, not data: /proc/kmsg is a regular file of size 0 whose read, as root, consumes the unread kernel
// log and otherwise waits for the next message; and a file its owner holds a write lease on (F_SETLEASE,
// which any owner may take on its own files) holds a blocking open for the lease-break time, 45 s by
// default. O_NONBLOCK turns the lease wait and a lock's into EWOULDBLOCK, but Go's runtime poller turns
// EAGAIN on any descriptor that polls back into a wait, so O_NONBLOCK alone protects nothing through an
// *os.File.
//
// What openData does not bound is the path walk before it and how many there are. One walk is the kernel's:
// at most 40 links, each up to 4095 bytes, so a planted chain of 39 links through directories 1980 levels
// deep makes one lstat or open cost 5 to 11 ms (measured on two machines), against microseconds for an
// ordinary path. How many walks R20's search and the .env scan make is the agent's choice, so each has a time
// limit as a whole (denySearch, builtIn), and the walks of a compile's declared paths are as many as its
// contract has entries. Without /proc a path is resolved by filepath.EvalSymlinks instead (resolvePath), a
// walk in user space that follows up to 255 links and costs seconds through the same chain.

// dataFS are the file systems whose regular files hold data someone stored, which openData reads: local
// disk and flash file systems, the memory-backed tmpfs and ramfs (an initramfs root is one of them), the
// union and stacked ones over them (overlayfs, the container root; aufs and shiftfs, older Docker and LXD
// hosts; ecryptfs, an encrypted home), read-only images (squashfs, as snaps are; erofs; romfs; ISO 9660;
// UDF), the network, cluster and shared-folder file systems a home or a worktree is mounted from (NFS, SMB,
// 9p, Ceph, AFS, Coda, Lustre, IBM Storage Scale (GPFS), BeeGFS, PanFS, OrangeFS, Oracle ACFS, StorNext,
// the VirtualBox, VMware and Parallels shared folders, User-Mode Linux's hostfs, and FUSE, which carries
// virtiofs, sshfs and NTFS-3G). It is a list of what to read, not of what to skip: a file system not on it,
// a kernel interface file system (procfs, sysfs, debugfs, tracefs, securityfs, configfs, cgroup, bpffs,
// efivarfs, pstore), one whose regular files are pipes or endpoints (rpc_pipefs, mqueue, functionfs, xenfs)
// or one added to the kernel after this list, is not read, whatever its mode says, and a binary on one fails
// the run at Prepare (R8), so a data file system missing here is a bug to report, not a setting.
//
// A read on a network, cluster or FUSE file system waits on its server or its daemon, which O_NONBLOCK does
// not change, and so does each step of a path walk through one; and a walk that crosses an automount point
// (autofs: /net's -hosts map, a systemd automount unit for an NFS or SMB share) makes the kernel mount it
// first, waiting on that server, however it answers, down or not. That wait is the mounter's, not the file's
// owner's, and an agent inside a run whose Landlock domain handles filesystem rights cannot mount one itself
// (the domain refuses mount(2), SEMANTICS §10). It can still have one mounted, and left mounted, or name one
// the host mounts on demand: a FUSE file system it mounted in a run that enforced nothing (--observe); a
// mount a daemon outside the run made at its request, through a host socket R19 names (the session bus to
// gvfsd or udisks2, gio mount of an archive it built); or an automount point the host already has, which any
// path the agent chooses (a core.hooksPath value, a gitdir, a .env link) can name, so the walk triggers the
// mount itself, with no request of the agent's needed. None of these is bounded by R20's or the .env scan's
// time limit, which is asked between walks, not within one. They are the residual agent-contract R20 names.
var dataFS = map[uint32]bool{
	unix.EXT4_SUPER_MAGIC:      true, // ext2, ext3 and ext4 share it
	unix.XFS_SUPER_MAGIC:       true,
	unix.BTRFS_SUPER_MAGIC:     true,
	zfsMagic:                   true,
	unix.F2FS_SUPER_MAGIC:      true,
	unix.BCACHEFS_SUPER_MAGIC:  true,
	unix.REISERFS_SUPER_MAGIC:  true,
	jfsMagic:                   true,
	unix.NILFS_SUPER_MAGIC:     true,
	unix.OCFS2_SUPER_MAGIC:     true,
	gfs2Magic:                  true,
	unix.MSDOS_SUPER_MAGIC:     true, // vfat and msdos
	unix.EXFAT_SUPER_MAGIC:     true,
	ntfsMagic:                  true,
	ntfs3Magic:                 true,
	hfsPlusMagic:               true,
	hfsMagic:                   true,
	ufsMagic:                   true,
	vxfsMagic:                  true,
	ubifsMagic:                 true,
	unix.JFFS2_SUPER_MAGIC:     true,
	unix.MINIX_SUPER_MAGIC:     true,
	unix.MINIX_SUPER_MAGIC2:    true,
	unix.MINIX2_SUPER_MAGIC:    true,
	unix.MINIX2_SUPER_MAGIC2:   true,
	unix.MINIX3_SUPER_MAGIC:    true,
	unix.ADFS_SUPER_MAGIC:      true,
	unix.AFFS_SUPER_MAGIC:      true,
	unix.EFS_SUPER_MAGIC:       true,
	unix.HPFS_SUPER_MAGIC:      true,
	unix.QNX4_SUPER_MAGIC:      true,
	unix.QNX6_SUPER_MAGIC:      true,
	bfsMagic:                   true,
	befsMagic:                  true,
	unix.TMPFS_MAGIC:           true,
	unix.RAMFS_MAGIC:           true,
	unix.OVERLAYFS_SUPER_MAGIC: true,
	aufsMagic:                  true,
	shiftfsMagic:               true,
	unix.ECRYPTFS_SUPER_MAGIC:  true,
	unix.SQUASHFS_MAGIC:        true,
	unix.EROFS_SUPER_MAGIC_V1:  true,
	romfsMagic:                 true,
	unix.ISOFS_SUPER_MAGIC:     true,
	unix.UDF_SUPER_MAGIC:       true,
	unix.CRAMFS_MAGIC:          true,
	unix.NFS_SUPER_MAGIC:       true,
	unix.SMB_SUPER_MAGIC:       true,
	unix.SMB2_SUPER_MAGIC:      true,
	unix.CIFS_SUPER_MAGIC:      true,
	unix.V9FS_MAGIC:            true,
	unix.CEPH_SUPER_MAGIC:      true,
	unix.AFS_SUPER_MAGIC:       true,
	unix.AFS_FS_MAGIC:          true,
	unix.CODA_SUPER_MAGIC:      true,
	lustreMagic:                true,
	gpfsMagic:                  true,
	beegfsMagic:                true,
	panfsMagic:                 true,
	orangefsMagic:              true,
	acfsMagic:                  true,
	snfsMagic:                  true,
	unix.HOSTFS_SUPER_MAGIC:    true,
	unix.FUSE_SUPER_MAGIC:      true,
	vboxsfMagic:                true,
	vmhgfsMagic:                true,
	prlfsMagic:                 true,
}

// The magics dataFS names that golang.org/x/sys/unix does not define, each as its own file system sets
// f_type (and as GNU coreutils' stat -f, src/stat.c, names it).
const (
	zfsMagic      = 0x2fc12fc1 // OpenZFS include/sys/zfs_vfsops.h ZFS_SUPER_MAGIC
	jfsMagic      = 0x3153464a // fs/jfs/jfs_filsys.h JFS_SUPER_MAGIC
	gfs2Magic     = 0x01161970 // include/uapi/linux/gfs2_ondisk.h GFS2_MAGIC
	ntfsMagic     = 0x5346544e // fs/ntfs NTFS_SB_MAGIC, the driver ntfs3 replaced
	ntfs3Magic    = 0x7366746e // fs/ntfs3/super.c
	hfsPlusMagic  = 0x482b     // fs/hfsplus/hfsplus_raw.h HFSPLUS_SUPER_MAGIC
	hfsMagic      = 0x4244     // fs/hfs/hfs.h HFS_SUPER_MAGIC
	ufsMagic      = 0x00011954 // fs/ufs/ufs_fs.h UFS_MAGIC
	vxfsMagic     = 0xa501fcf5 // fs/freevxfs/vxfs.h VXFS_SUPER_MAGIC
	ubifsMagic    = 0x24051905 // fs/ubifs/ubifs.h UBIFS_SUPER_MAGIC
	bfsMagic      = 0x1badface // include/uapi/linux/bfs_fs.h BFS_MAGIC
	befsMagic     = 0x42465331 // fs/befs/befs_fs_types.h BEFS_SUPER_MAGIC1
	romfsMagic    = 0x7275     // include/uapi/linux/romfs_fs.h ROMFS_MAGIC
	aufsMagic     = 0x61756673 // aufs include/uapi/linux/aufs_type.h AUFS_SUPER_MAGIC ("aufs")
	shiftfsMagic  = 0x6a656a62 // Ubuntu's fs/shiftfs.c SHIFTFS_MAGIC
	lustreMagic   = 0x0bd00bd0 // Lustre lustre/include/uapi/linux/lustre/lustre_user.h LL_SUPER_MAGIC
	gpfsMagic     = 0x47504653 // IBM Storage Scale (GPFS), coreutils S_MAGIC_GPFS
	beegfsMagic   = 0x19830326 // BeeGFS (formerly FhGFS), coreutils S_MAGIC_FHGFS
	panfsMagic    = 0xaad7aaea // Panasas PanFS, coreutils S_MAGIC_PANFS
	orangefsMagic = 0x20030528 // fs/orangefs/orangefs-kernel.h ORANGEFS_SUPER_MAGIC (coreutils "pvfs2")
	acfsMagic     = 0x61636673 // Oracle ACFS, coreutils S_MAGIC_ACFS
	snfsMagic     = 0xbeefdead // Quantum StorNext, coreutils S_MAGIC_SNFS
	vboxsfMagic   = 0x786f4256 // fs/vboxsf/super.c VBOXSF_SUPER_MAGIC
	vmhgfsMagic   = 0xbacbacbc // VMware's vmhgfs shared folders, coreutils S_MAGIC_VMHGFS
	prlfsMagic    = 0x7c7c6673 // Parallels Tools' prl_fs
)

// fsNames names the file systems a refusal most often meets, for its message; the rest are named by magic.
var fsNames = map[uint32]string{
	unix.PROC_SUPER_MAGIC:     "procfs",
	unix.SYSFS_MAGIC:          "sysfs",
	unix.DEBUGFS_MAGIC:        "debugfs",
	unix.TRACEFS_MAGIC:        "tracefs",
	unix.SECURITYFS_MAGIC:     "securityfs",
	unix.CGROUP_SUPER_MAGIC:   "cgroup",
	unix.CGROUP2_SUPER_MAGIC:  "cgroup2",
	unix.BPF_FS_MAGIC:         "bpffs",
	unix.EFIVARFS_MAGIC:       "efivarfs",
	unix.PSTOREFS_MAGIC:       "pstore",
	unix.DEVPTS_SUPER_MAGIC:   "devpts",
	unix.HUGETLBFS_MAGIC:      "hugetlbfs",
	unix.XENFS_SUPER_MAGIC:    "xenfs",
	unix.ZONEFS_MAGIC:         "zonefs",
	unix.SELINUX_MAGIC:        "selinuxfs",
	unix.SMACK_MAGIC:          "smackfs",
	unix.BINFMTFS_MAGIC:       "binfmt_misc",
	unix.AUTOFS_SUPER_MAGIC:   "autofs",
	unix.NSFS_MAGIC:           "nsfs",
	configfsMagic:             "configfs",
	mqueueMagic:               "mqueue",
	rpcPipefsMagic:            "rpc_pipefs",
	functionfsMagic:           "functionfs",
	unix.OPENPROM_SUPER_MAGIC: "openpromfs",
}

// kernelFS reports whether a file system is the kernel's own interface, where nobody stores a file: each fsNames names but
// autofs, whose folders are the mount points of others.
func kernelFS(magic uint32) bool { return fsNames[magic] != "" && magic != unix.AUTOFS_SUPER_MAGIC }

const (
	configfsMagic   = 0x62656570 // fs/configfs/mount.c CONFIGFS_MAGIC
	mqueueMagic     = 0x19800202 // ipc/mqueue.c MQUEUE_MAGIC
	rpcPipefsMagic  = 0x67596969 // net/sunrpc/rpc_pipe.c RPCAUTH_GSSMAGIC
	functionfsMagic = 0xa647361  // include/uapi/linux/usb/functionfs.h FUNCTIONFS_MAGIC
)

// pathMax is PATH_MAX (include/uapi/linux/limits.h), counting the terminating NUL: the kernel refuses a
// longer path name, so no program opens one by name.
const pathMax = 4096

// procSelfFD is where this process's descriptors are named, through which every probe (resolveProbe) and
// every read (openData) goes. A variable so a test can take it away, as a system without /proc mounted does.
var procSelfFD = "/proc/self/fd/"

// procMounted reports whether procSelfFD is there: without it, R20's search resolves and reads nothing, and
// says so rather than naming nothing in silence.
func procMounted() bool {
	return unix.Access(procSelfFD, unix.F_OK) == nil
}

// refusal says why openData read nothing; it is the Err of the *fs.PathError openData returns.
type refusal string

func (r refusal) Error() string { return string(r) }

// fsRefusal is openData's refusal of a regular file on a file system that is not in dataFS.
type fsRefusal struct{ magic uint32 }

func (r fsRefusal) Error() string {
	name := ""
	if n := fsNames[r.magic]; n != "" {
		name = n + ", "
	}
	return "on a file system not known to store data (" + name + "magic 0x" + strconv.FormatUint(uint64(r.magic), 16) +
		"), which is not on the list of file systems read"
}

// errOverBound is the Err of the *fs.PathError readSmallErr returns for a file larger than its bound, including
// one that grew past it while read.
var errOverBound = errors.New("larger than the bound of this read")

// errReadCap is what a boundedReaderAt answers once a read would pass its cap.
var errReadCap = errors.New("read past the bound")

// openData is the one way this package opens a file whose content someone other than the operator chose
// (in compile, and in the Landlock tier's Prepare through ReadInterp and ReadShebang), and returns a
// descriptor to read it with and fstat's view of it. The path is opened O_PATH first, which runs
// no driver's open and breaks no lease, and fstat and fstatfs on that descriptor decide: only a regular
// file on one of dataFS is then opened for reading, through /proc/self/fd, so the file read is the one
// fstat saw even if the path is swapped in between, and with O_NONBLOCK, so a lease or a lock held on it is
// EWOULDBLOCK, not a wait. A final symlink is followed only when follow is set. The caller closes the
// descriptor and reads it with read(2) or pread(2) only (readBounded, preadFull), never through an *os.File.
func openData(path string, follow bool) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	flags := unix.O_PATH | unix.O_CLOEXEC
	if !follow {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := sysOpenData(path, flags, 0)
	if err != nil {
		return -1, st, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Fstat(fd, &st); err != nil {
		return -1, st, &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return -1, st, &fs.PathError{Op: "open", Path: path, Err: refusal("not a regular file (" + fileType(st.Mode) + ")")}
	}
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return -1, st, &fs.PathError{Op: "fstatfs", Path: path, Err: err}
	}
	if !dataFS[uint32(sfs.Type)] {
		return -1, st, &fs.PathError{Op: "open", Path: path, Err: fsRefusal{uint32(sfs.Type)}}
	}
	rfd, err := sysOpenData(procSelfFD+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return rfd, st, nil
}

// fileType names a file type fstat reported, for a refusal's message.
func fileType(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFIFO:
		return "a FIFO"
	case unix.S_IFCHR:
		return "a character device"
	case unix.S_IFBLK:
		return "a block device"
	case unix.S_IFSOCK:
		return "a socket"
	case unix.S_IFDIR:
		return "a directory"
	case unix.S_IFLNK:
		return "a symlink"
	}
	return "type " + strconv.FormatUint(uint64(mode&unix.S_IFMT), 8)
}

// readSmallErr returns the content of the file at path when openData opens it and it is at most limit bytes,
// or the reason it read nothing: openData's, errOverBound, or the read's own error. The read is readBounded's loop, which stops one byte past limit, so a file that grew beyond the
// bound after fstat is refused, not read to its end.
func readSmallErr(path string, limit int64, follow bool) ([]byte, error) {
	fd, st, err := openData(path, follow)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	if st.Size > limit {
		return nil, &fs.PathError{Op: "read", Path: path, Err: errOverBound}
	}
	data, err := readBounded(fd, st.Size, limit)
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: path, Err: err}
	}
	return data, nil
}

// readBounded reads fd to its end with read(2), starting from a buffer of size+1 bytes (fstat's size, and one
// more to see growth), and refuses the content when it passes limit (errOverBound) or any read fails. It is
// the raw read(2) loop, never an *os.File: Go registers any descriptor that supports poll with its poller
// and parks the goroutine on EAGAIN until the descriptor is readable, which for a file that only becomes
// readable when the kernel says so is a hang. Here EAGAIN and every other error refuse the file, except EINTR,
// which is retried (retryEINTR).
func readBounded(fd int, size, limit int64) ([]byte, error) {
	buf := make([]byte, min(size, limit)+1)
	n := 0
	var eintr retryEINTR
	for {
		if n == len(buf) {
			if int64(n) > limit {
				return nil, errOverBound
			}
			buf = append(buf, make([]byte, limit+1-int64(n))...)
		}
		m, err := sysRead(fd, buf[n:])
		if eintr.again(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if m == 0 {
			return buf[:n], nil
		}
		n += m
	}
}

// preadFull fills p from fd at off with pread(2), for the same reason readBounded uses read(2); it returns
// fewer bytes than len(p) only at the end of the file, and the first error, EAGAIN among them, as it comes,
// except EINTR, which is retried (retryEINTR).
func preadFull(fd int, p []byte, off int64) (int, error) {
	n := 0
	var eintr retryEINTR
	for n < len(p) {
		m, err := sysPread(fd, p[n:], off+int64(n))
		if eintr.again(err) {
			continue
		}
		if err != nil {
			return n, err
		}
		if m == 0 {
			break
		}
		n += m
	}
	return n, nil
}

// sysRead and sysPread are read(2) and pread(2), sysOpenat2 and sysReadlinkat ReadPlaceLink's openat2(2) and
// readlinkat(2), sysOpen, sysLstat, sysStat and sysReadlink the probes' open(2), lstat(2), stat(2) and readlink(2)
// (probeAt, fdPath, readLink, the deny_write search's look at a git directory), sysOpenData openData's two opens, and
// sysOpenDir listDir's open: variables so a test can interrupt them or make them fail.
var (
	sysRead       = unix.Read
	sysPread      = unix.Pread
	sysOpenat2    = unix.Openat2
	sysReadlinkat = unix.Readlinkat
	sysOpen       = unix.Open
	sysLstat      = unix.Lstat
	sysStat       = unix.Stat
	sysReadlink   = unix.Readlink
	sysOpenData   = unix.Open
	sysOpenDir    = os.OpenFile
)

// maxEINTR is how many interrupted reads one readBounded or preadFull call retries before it refuses the file.
const maxEINTR = 16

// retryEINTR counts the retries of one read loop. A read on a local file system is not interrupted, but one
// on FUSE or a network file system can answer EINTR when a signal arrives while it waits on the daemon or
// the server (a FUSE daemon that honours FUSE_INTERRUPT does, under SA_RESTART too, and the Go runtime's
// preemption signal is one such), and os.File retries it. Refusing it instead failed a run on such a
// mount at Prepare (R8), now and then. A retry is a new read(2) with no wait of its own: it waits only as the
// interrupted read did, on the mounter's daemon or server, never on the file's owner (EAGAIN still refuses),
// and the count bounds a signal storm.
type retryEINTR int

// again reports whether err is EINTR with retries left, counting the retry.
func (r *retryEINTR) again(err error) bool {
	if !errors.Is(err, unix.EINTR) || *r >= maxEINTR {
		return false
	}
	*r++
	return true
}

// retrying calls op again while it answers EINTR, maxEINTR times at most (retryEINTR), as os.Lstat and os.Readlink
// retry it, and returns its last answer.
func retrying(op func() error) error {
	var eintr retryEINTR
	err := op()
	for eintr.again(err) {
		err = op()
	}
	return err
}

// walking is a probe's lstat, open or stat (op) as retrying makes it, and made once more when it answers ELOOP. The
// kernel answers ELOOP now and then for a walk within its 40 links: the opens of a link at the head of a chain of 40
// answered it 7 times in 460,800 (a busy machine, load 7 to 15), presumably where a walk the kernel restarts partway,
// from its lock-free walk to a referenced one, keeps the links it counted before. A loop, or a walk past 40 links,
// answers ELOOP again, so one more walk tells the two apart without changing the answer for either; a following open
// that answers it twice is asked of the walk that counts links itself (fdPath).
func walking(op func() error) error {
	err := retrying(op)
	if errors.Is(err, unix.ELOOP) {
		err = retrying(op)
	}
	return err
}

// statMode is the file type (the S_IFMT bits) lstat(2) reports for path, or stat(2) when follow is set, retried as
// walking says.
func statMode(path string, follow bool) (uint32, error) {
	var st unix.Stat_t
	err := walking(func() error {
		if follow {
			return sysStat(path, &st)
		}
		return sysLstat(path, &st)
	})
	return st.Mode & unix.S_IFMT, err
}

// boundedReaderAt is an io.ReaderAt over a descriptor openData returned that reads at most left bytes in
// all: the ELF reader's reads are few and small (readInterp), and the cap makes that a property of the
// reader rather than of the parser.
type boundedReaderAt struct {
	fd   int
	left int
}

func (r *boundedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if len(p) > r.left {
		return 0, errReadCap
	}
	r.left -= len(p)
	n, err := preadFull(r.fd, p, off)
	if err != nil {
		return n, err
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// resolveProbe returns where path leads when it exists, resolved by the kernel: the path is opened O_PATH,
// following links, and the descriptor's /proc/self/fd link names what it reached. A final symlink that
// leads nowhere, or loops, exists as itself: opened O_NOFOLLOW, its link names the symlink in its resolved
// directory, as compiler.resolve has it. ok is false when nothing is at path, the kernel refuses to resolve
// it, or /proc is not mounted. err is a probe the kernel did not answer (probeError), and ok is then false: the
// caller refuses rather than take it for any of those answers (compiler.probeFailed).
//
// The path can be chosen by the agent (R20's core.hooksPath values, a .git file's gitdir), and the lstat
// first answers the common case, a candidate that does not exist, with one walk. Each walk is the kernel's:
// a name of PATH_MAX bytes or more is refused before any, and a walk through more than 40 links is refused
// when it reaches the 41st, but each link can be up to 4095 bytes, so one walk through a planted chain costs
// milliseconds, and a probe makes up to three (4.3 ms a probe through 39 links of 3.9 KiB here), four where the
// following open answers ELOOP, which is walked again (walking), and one more where a look answers ENOTDIR, ELOOP or
// ENAMETOOLONG, which a second look must give too (access.answerHolds). That is the cost of
// one probe, not of the search: how many the search makes is its count budgets', those whose walk meets a link
// its link budget's (maxSearchLinks), and a search still making them when the scans' guard ends refuses the
// compile (denySearch, scanGuardTime).
// filepath.EvalSymlinks, which this replaces, re-walks the path from the root at every component and follows
// up to 255 links: 2000 real directories cost it 90 ms, where the kernel's walk costs 0.3 ms.
func (a *access) resolveProbe(path string) (string, bool, error) {
	l, ok, err := a.probeLanding(path)
	return l.at, ok, err
}

// landing is where a probe's walk of a path lands.
type landing struct {
	// at is where the walk lands, every link followed; a final symlink the walk could not follow, the link itself.
	at string
	// name is where the path's own final name is (probeLandingName): for a final symlink the walk followed, the link
	// itself, else at.
	name string
	// followed says the walk followed the path to where it leads: false for a final symlink answered as itself because
	// the following open answered for the path (it leads nowhere yet, it loops, or a directory on the way to its target
	// is not searchable). A loader that opens such a path follows the link, and a file made where it leads is what the
	// loader reads, so neither placePath's directory nor R20's candidates take that answer as where the walk lands.
	followed bool
	// reads is how many names a walk read where the following open answered ELOOP twice (fdPath), for the search to
	// charge.
	reads int
}

// probeLanding is resolveProbe's answer with whether the walk followed path (landing.followed).
func (a *access) probeLanding(path string) (landing, bool, error) {
	return a.probeAt(path, false)
}

// probeLandingName is probeLanding with the place of path's own final name (landing.name), opened O_NOFOLLOW for a
// final symlink (one walk more, still at most three). R20's candidates are held at both places, since a link beneath a
// write entry can be replaced whatever it leads to.
func (a *access) probeLandingName(path string) (landing, bool, error) {
	return a.probeAt(path, true)
}

// probeAt is the walk of probeLanding and probeLandingName. Each lstat and open keeps today's answer only where it
// failed with the path's own answer (pathAnswer); any other failure, and every failure to read where /proc/self/fd says
// an open landed, is err, never one of the answers, since the answer it would make (the link itself where its walk leads
// elsewhere, no candidate where one is) would come from the machine's state, not from the tree.
func (a *access) probeAt(path string, wantName bool) (landing, bool, error) {
	var st unix.Stat_t
	if err := walking(func() error { return sysLstat(path, &st) }); err != nil {
		return landing{}, false, a.failure("lstat", path, err)
	}
	p, reads, err := a.fdPath(path, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return landing{reads: reads}, false, err
	}
	if p != "" {
		l := landing{at: p, name: p, followed: true}
		if wantName && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			n, _, err := a.fdPath(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC) // no walk of its own: it follows nothing
			if err != nil {
				return landing{}, false, err
			}
			if n != "" {
				l.name = n
			}
		}
		return l, true, nil
	}
	p, _, err = a.fdPath(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC)
	return landing{at: p, name: p, reads: reads}, p != "", err
}

// probeError is a probe of path the kernel did not answer: op failed for a reason of the machine's, not of the path's
// (pathAnswer), the walk landed where /proc/self/fd cannot name (unnamed), or a place of the agent's own refused it
// (locked). Compile refuses for it (compiler.probeRefusal).
type probeError struct {
	op, path string
	err      error
	// locked is the place of the agent's own that refused op (access.refused): a folder that refused its search or its
	// listing, or, lockedFile, a file that refused its read; notOwner, refused to a compile that runs as another uid
	// than its owner (a root tier); ownerUnread, a place such a compile could not read the owner of either; othersIn, a
	// place of another account's whose other bits, or group bits of a group of the agent's, give what such a compile was
	// refused.
	locked                                      string
	lockedFile, notOwner, ownerUnread, othersIn bool
	// unpinned says a permission refusal no place explains (access.refused); changed is what on its way changed while
	// the compile ran, when something did, and changedAs what that is (access.changedOnTheWay); upFrom is the first
	// folder the second walk left by "..", whose search it did not ask; unmapped is the place whose owner the mount
	// shows as one it gives an owner it cannot map (access.unmapped).
	unpinned                             bool
	changed, changedAs, upFrom, unmapped string
	// unconfirmed says err is an answer a path gives of itself (a file in the way, a loop, a name too long) that a second
	// look did not give (access.answerHolds).
	unconfirmed bool
	// value is, for opMagic, the value path holds whose walk passes a link of the process walking it.
	value string
}

// opMagic is a probeError's op for a value git reads (in the file path) whose walk passes a link of the process walking
// it (throughMagicLink).
const opMagic = "a link of the walking process"

// throughMagicLink reports whether the kernel's walk of path passes a magic link, one that leads where the process
// walking it stands (/proc/self/cwd, /proc/<pid>/root, /proc/self/fd/N and /dev/fd/N through it): an O_PATH open with
// RESOLVE_NO_MAGICLINKS answers ELOOP where the plain open of the same path answers anything else (it lands, finds
// nothing there, a file in the way, a folder it may not search), so ELOOP there is no loop: it is met at the magic
// link, before any failure past it. Such a value names one place for compile and another for git. false where openat2
// is refused (ENOSYS or EPERM: a kernel before 5.6, a seccomp filter without it), which tells nothing, where the
// plain open loops too, which a loop of plain links does as well, and where the machine failed the plain open, which
// the probe of the value meets in turn. Asked only for a walk that meets a link (meetsLink), so a walk of real folders
// costs nothing more.
func throughMagicLink(path string) bool {
	var eintr retryEINTR
	if err := openResolving(path, 0, unix.RESOLVE_NO_MAGICLINKS, &eintr, func(int) {}); !errors.Is(err, unix.ELOOP) {
		return false
	}
	plain := walking(func() error {
		var eintr retryEINTR
		return openResolving(path, 0, 0, &eintr, func(int) {})
	})
	return plain == nil || ((pathAnswer(plain) || permission(plain)) && !errors.Is(plain, unix.ELOOP))
}

func (e *probeError) Error() string {
	if e.err == nil {
		return e.op + " " + strconv.Quote(e.path) + ": " + strconv.Quote(e.value)
	}
	return e.op + " " + strconv.Quote(e.path) + ": " + e.err.Error()
}
func (e *probeError) Unwrap() error { return e.err }

// unnamed says the open of path landed at a place spelled with PATH_MAX bytes or more, which the kernel opens but
// /proc/self/fd does not name (its read answers ENAMETOOLONG): a place the tree makes at every compile, not a failure of
// the machine.
func (e *probeError) unnamed() bool {
	return e.op == opPlace && errors.Is(e.err, unix.ENAMETOOLONG)
}

// opPlace is a probeError's op for the read of /proc/self/fd that names where an open landed.
const opPlace = "read /proc/self/fd"

// leased says a read of a file of the agent's own found a lease or a lock a process holds on it (EAGAIN, openData's
// O_NONBLOCK): a process the agent left can hold it while the compile runs.
func (e *probeError) leased() bool {
	return e.op == "read" && errors.Is(e.err, unix.EAGAIN)
}

// pathAnswer reports whether err, from an lstat, an open or a readlink of a path, is the path's own answer, the same
// at every compile of the same tree: ENOENT (nothing there yet, or a link leading nowhere), ENOTDIR (a name on the way
// is no directory), ELOOP (links that loop, or more than 40 on one walk, answered twice: walking; a link where the
// walk refuses one), ENAMETOOLONG (the path, a name in it or a link's text past the kernel's limits) and EACCES (a
// directory on the way this process may not search: root's walk goes on, which walkCut reports to a prediction),
// except where a place of the agent's own refused, or a second look does not give the same ENOTDIR, ELOOP or
// ENAMETOOLONG (access.failure). Every other failure is the machine's: ENOMEM, the
// descriptor table full (EMFILE, ENFILE), EIO or ESTALE from a disk or a server, ENOTCONN from a FUSE mount whose
// daemon ended, EPERM from a security module, EINTR past the retries (retrying).
func pathAnswer(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) ||
		errors.Is(err, unix.ENAMETOOLONG) || errors.Is(err, unix.EACCES)
}

// evalFailure is access.failure for filepath.EvalSymlinks's err on path. Its one failure that is no errno, more than 255
// links, is the path's answer as ELOOP is.
func (a *access) evalFailure(path string, err error) error {
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return nil
	}
	return a.failure("resolve", path, err)
}

// resolvePath is placePath's answer for a reader outside a compile (the doctor's and learn's looks at one file, the
// live command blocks' index), or p itself when no walk places it: a probe the kernel did not answer is dropped there,
// and the answer is the one placePath falls back to. Compile asks compiler.place, which refuses instead.
func resolvePath(p string) string {
	r, _, _ := outsideCompile.placePath(p)
	return r
}

// placePath is where the kernel's walk of p leads, for a path compile compares as a rule names it (compiler.resolve:
// write, deny and exec entries): resolveProbe's answer when something is at p, a final symlink leading nowhere (or
// looping) as itself, as an O_PATH rule on that name pins it; else p's directory resolved the same way with p's name
// kept (a write directory run creates); else, with p's directory not made yet either, ResolveUnixPlace's place, where
// the walk lands once the missing directories are made, as realpath -m places it. ok is false, and p
// as given, for "" and for a path no walk places (a relative one, a loop of links, a read that fails:
// ResolveUnixPlace). A place tego itself loads or keeps (R10's targets, OwnState, OwnReadable) is walkTarget's, not
// this: it follows a final link leading nowhere, and names every directory the walk reads a name in.
// Compile resolves every path it compares this way (compiler.resolve). Each call is
// at most six walks of resolveProbe's, each one's cost bounded as resolveProbe says, so a declared path
// through a chain the agent planted costs tens of milliseconds; how many calls there are is the contract's
// (its entries, their loaders and interpreters), except the .env scan's results, whose links the scan holds to a
// budget (envScanMaxLinks). Where /proc is not mounted resolveProbe answers nothing, and the walk is
// filepath.EvalSymlinks's instead: the same answer, at its cost, which that bound does not hold for. It
// lstats the path from the root at every component and follows up to 255 links, so one call through the
// 39-link chain took 3.3 s, and a resolution makes up to two (p, then its directory): a declared path the
// agent linked into the chain costs seconds each, so without /proc the .env scan's guard, which is checked between
// resolutions, not within one, can end before its link budget does, and overruns by up to one resolution. The last
// fallback, ResolveUnixPlace, is one read a name, bounded by unixPlaceNames, and is reached only for a path whose
// directory is missing too.
//
// A directory is always followed: the walk of p goes through p's directory to where it leads, so a directory that is a
// symlink leading nowhere yet (or looping) is placed by ResolveUnixPlace, never as the link's own spelling with p's
// name beneath it, which no walk reaches (a registry root linked to a directory not made yet placed its agents/
// beside the link).
//
// err is the first step the kernel did not answer (probeError: a probe, an EvalSymlinks walk, a name ResolveUnixPlace
// read), and the place is then the one placePath fell back to, which a compile does not take (compiler.place).
func (a *access) placePath(p string) (string, bool, error) {
	if p == "" {
		return "", false, nil
	}
	r, ok, err := a.resolveProbe(p)
	if err != nil || ok {
		return r, ok, err
	}
	if dir, name, ok := splitAsWalked(p); ok {
		l, ok, err := a.probeLanding(dir)
		if err != nil {
			return p, false, err
		}
		if ok && l.followed {
			return filepath.Join(l.at, name), true, nil
		}
		if !procMounted() {
			r, err := filepath.EvalSymlinks(p)
			if err == nil {
				return r, true, nil
			}
			if err := a.evalFailure(p, err); err != nil {
				return p, false, err
			}
			d, err := filepath.EvalSymlinks(dir)
			if err == nil {
				return filepath.Join(d, name), true, nil
			}
			if err := a.evalFailure(dir, err); err != nil {
				return p, false, err
			}
		}
	}
	reads := placeReads{a: a}
	place, ok := ResolveUnixPlace(p, reads.read)
	return place, ok, reads.failed
}

// placeReads is ReadPlaceLink for one placement (ResolveUnixPlace) that keeps the first read the machine failed, or a
// place of the agent's own refused (failed, access.failure): the placement answers such a path as not placed, the path
// as given, which is not the tree's answer, so a compile refuses for it (compiler.probeFailed).
type placeReads struct {
	a      *access
	failed error
}

func (r *placeReads) read(name string) (string, error) {
	t, err := ReadPlaceLink(name)
	if err != nil && !namesNoLink(err) && r.failed == nil {
		r.failed = r.a.failure("readlink", name, err)
	}
	return t, err
}

// targetWalk is the kernel's walk of a path tego loads or keeps (ADR 0059 (1)): where it lands and
// every name it reads on the way.
type targetWalk struct {
	place  string   // where the walk lands, a name not there yet taken as a directory the run could make (realpath -m)
	placed bool     // false, and place the path as given: no walk places it (ResolveUnixPlace)
	names  []string // every name the walk looks up, in walk order, each by its placed directory and its name
	links  []string // those of names that are symlinks the walk follows
	failed error    // the first read the machine failed (placeReads), which leaves the path not placed
}

// walkTarget is the walk of the absolute path p as a loader's open takes it, one name at a time from the root, never
// cleaned (ResolveUnixPlace, each name read with ReadPlaceLink): a symlink is followed to where it points, whether its
// target is there yet or not, and its text walked the same way; a ".." is taken from where the walk stands; a name not
// there yet is kept, as the directory the run could make. Every name the walk looks up is recorded, a ".." none: the
// kernel takes it from the directory the walk stands in, which a name in the directory before it led to. So the
// places R10 compares are the walk's own, and none is a spelling: a probe's /proc/self/fd name answered a final link
// leading nowhere as the link itself, and the /proc-less fallback did too; and the
// directories holding a link were R10's only other targets, so a name a later ".." leaves (<w>/sub/x/../../reg), which
// the agent could make a link once it wrote <w>/sub, was compared with nothing. A relative or empty p
// is not placed. The cost is ResolveUnixPlace's: one read a name, at most unixPlaceNames, with no /proc needed.
func (a *access) walkTarget(p string) targetWalk {
	var w targetWalk
	if !filepath.IsAbs(p) {
		w.place = p
		return w
	}
	reads := placeReads{a: a}
	w.place, w.placed = ResolveUnixPlace(p, func(name string) (string, error) {
		w.names = append(w.names, name)
		t, err := reads.read(name)
		if err == nil {
			w.links = append(w.links, name)
		}
		return t, err
	})
	w.failed = reads.failed
	return w
}

// splitAsWalked is p's directory and last name as the kernel's walk takes them: the text before p's last name, never
// cleaned, since filepath.Dir cleans and a ".." after a link is then taken from the link's directory, not from where
// the link leads (a registry's agents/ not made yet was placed beside the link's spelling). ok is false
// when the last name is "." or "..", which name a directory, not a name in it.
func splitAsWalked(p string) (dir, name string, ok bool) {
	p = strings.TrimRight(p, "/")
	dir, name = ".", p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		dir, name = p[:i], p[i+1:]
	}
	if dir == "" {
		dir = "/"
	}
	return dir, name, name != "" && name != "." && name != ".."
}

// WalkedPath is the absolute path p spelled where the kernel's walk of it lands, for a path some loader opens as
// given (a contract file, a machine config layer, a registry): filepath.Clean's spelling when no name of p is "..",
// since cleaning then names the same file; else the directory up to p's last "..", placed by the kernel's walk
// (ResolveUnixPlace, every link on the way followed), with the names after it kept as written. filepath.Clean (and
// filepath.Abs, filepath.Join and filepath.Dir, which clean) removes a ".." with the name before it, where the
// kernel's walk goes up from the directory a link before it led to: <dir>/lnk/../x is <lnk's target's parent>/x, not
// <dir>/x (reviews RS5-1..3). ok is false, and p as given, for a relative p or one ResolveUnixPlace cannot place.
func WalkedPath(p string) (string, bool) {
	w, ok, _ := outsideCompile.walkedPath(p)
	return w, ok
}

// walkedPath is WalkedPath with the first read of the placement the machine failed (placeReads), for a compile, which
// refuses for it (compiler.walked).
func (a *access) walkedPath(p string) (string, bool, error) {
	if !filepath.IsAbs(p) {
		return p, false, nil
	}
	names := placeNames(p)
	up := -1
	for i, n := range names {
		if n == ".." {
			up = i
		}
	}
	if up < 0 {
		return filepath.Clean(p), true, nil
	}
	reads := placeReads{a: a}
	dir, ok := ResolveUnixPlace("/"+strings.Join(names[:up+1], "/"), reads.read)
	if !ok {
		return p, false, reads.failed
	}
	return filepath.Join(append([]string{dir}, names[up+1:]...)...), true, nil
}

// resolveDeepest is a declared unix: path's place (NetRule.UnixResolved): ResolveUnixPlace over this process's view,
// its symlinks read with ReadPlaceLink, or the path as given when it cannot be placed. err is the first read the
// machine failed (placeReads), which refuses the compile (compiler.probeFailed).
func (a *access) resolveDeepest(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	reads := placeReads{a: a}
	r, _ := ResolveUnixPlace(p, reads.read)
	return r, reads.failed
}

// ReadPlaceLink reads the symlink at p, one name of a unix path being placed (ResolveUnixPlace), without following any
// symlink before its last name: p's directory is opened with openat2 RESOLVE_NO_SYMLINKS and the name read with
// readlinkat there. A directory on the way that is a symlink fails ELOOP. ResolveUnixPlace reads only names whose
// directories its walk passed and found no symlink, so it meets ELOOP only when one of them became a symlink after
// the walk passed it — an agent's thread racing the placement — and that placement ends, not placed. One read so
// costs one walk of at most PATH_MAX bytes through plain directories, whatever links the agent makes meanwhile
// (a readlink of the whole path walked it from the root again and followed a name the agent had just made a symlink,
// up to 40 links of PATH_MAX bytes on every later read, 1.17 s for one placement). Where
// openat2 is refused (ENOSYS or EPERM: a kernel before 5.6, or a seccomp filter without it, as a governed run's is)
// the read is readlink's of the whole path, whose cost that bound does not hold for against a racing agent: it is
// then bounded only by the constants, 1024 reads each through up to 40 links (1.46 s measured for one placement).
// EINTR (a FUSE or network file system's lookup interrupted by a signal) is retried, as os.Readlink retries it, up
// to maxEINTR times; still interrupted, it is returned, and ResolveUnixPlace then does not place the path, where an
// unread name would otherwise be kept as if it were no link.
func ReadPlaceLink(p string) (string, error) {
	dir, name := filepath.Split(p)
	if dir == "" || name == "" {
		return os.Readlink(p)
	}
	var eintr retryEINTR
	var target string
	var readErr error
	err := openNoLinks(dir, unix.O_DIRECTORY, &eintr, func(fd int) {
		for size := 128; ; size *= 2 {
			buf := make([]byte, size)
			n, err := sysReadlinkat(fd, name, buf)
			for eintr.again(err) {
				n, err = sysReadlinkat(fd, name, buf)
			}
			if err != nil {
				readErr = &fs.PathError{Op: "readlinkat", Path: p, Err: err}
				return
			}
			if n < size || size >= unix.PathMax {
				target = string(buf[:n])
				return
			}
		}
	})
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		return os.Readlink(p)
	}
	if err != nil {
		return "", &fs.PathError{Op: "openat2", Path: dir, Err: err}
	}
	return target, readErr
}

// openNoLinks opens path O_PATH, with flags beside it, through no symlink (openat2 RESOLVE_NO_SYMLINKS: a symlink
// anywhere on the walk, the last name's included, fails ELOOP), retrying EINTR on eintr's count, and hands the
// descriptor to use before closing it. err is openat2's.
func openNoLinks(path string, flags uint64, eintr *retryEINTR, use func(fd int)) error {
	return openResolving(path, flags, unix.RESOLVE_NO_SYMLINKS, eintr, use)
}

// openResolving is openNoLinks with the openat2 resolve flags given (0: the walk an open(2) makes).
func openResolving(path string, flags, resolve uint64, eintr *retryEINTR, use func(fd int)) error {
	how := unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC | flags, Resolve: resolve}
	fd, err := sysOpenat2(unix.AT_FDCWD, path, &how)
	for eintr.again(err) {
		fd, err = sysOpenat2(unix.AT_FDCWD, path, &how)
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	use(fd)
	return nil
}

// unixPlaceLinks is how many symlinks ResolveUnixPlace follows on one path: the kernel's own bound (MAXSYMLINKS).
const unixPlaceLinks = 40

// unixPlaceNames is how many names ResolveUnixPlace takes on one path, those of the link targets it follows included:
// a path a person writes, or a socket's name, has tens. It bounds one placement's cost by a constant, one read
// (ReadPlaceLink) per name, each a walk of at most PATH_MAX bytes through directories with no symlink (a chain of
// dangling links an agent made through thousands of directories and back cost tens of seconds of the supervisor's
// time per connect before).
const unixPlaceNames = 1024

// ResolveUnixPlace is the place a unix socket path p names (SEMANTICS §5): where the kernel's lookup
// of p lands once the directories and the socket below its deepest existing ancestor are made, as realpath -m
// resolves a path. The path is walked as the kernel walks it, one name at a time from the root, never cleaned
// lexically first: a name that is a symlink (readlink reads it, whether or not its target exists yet) is followed to
// where it points, relative to its own directory, as the kernel follows it once the run makes that target, and its
// target's names are walked the same way; a ".." removes the name before it, a symlink before it already followed;
// any other name, one that names nothing yet included, is kept. Each name costs one read at most, so a placement is
// linear in the names walked; with ReadPlaceLink each read walks only directories the walk kept, never through a
// symlink, so a name an agent's thread turns into a link after the walk passed it cannot make the later reads
// longer: the read meets it, fails ELOOP, and the placement ends there, not placed. One placement so costs at most
// unixPlaceNames reads through plain directories, raced or not: 35 to 56 ms measured for a path 1100 directories
// deep (TestResolveUnixPlaceIsBounded).
// Compile (NetRule.UnixResolved) and the supervisor (its table's entries and scopes when the loop is built, and the
// name of a connect whose socket or directory is not there yet) resolve with this one function, each over its own
// view, so compile --test and the run place a scope alike. ok is false, and the place p as given, for a relative
// path, one through more than 40 links, one of more than unixPlaceNames names (theirs included), one whose place
// grows past PATH_MAX, or one whose read fails with anything but EINVAL, ENOENT or ENOTDIR (namesNoLink: ELOOP when a
// directory the walk kept became a symlink meanwhile, EINTR past ReadPlaceLink's retries, EMFILE, EACCES and the
// like, whether the name is a link unknown): the kernel's walk fails ELOOP on the second, and the others cannot be a
// socket's place this process can compare (a scope's then matches only the place it spells; a connect's name is no
// scope's).
func ResolveUnixPlace(p string, readlink func(string) (string, error)) (string, bool) {
	return resolveUnixPlace(p, readlink, nil)
}

// resolveUnixPlace is ResolveUnixPlace that tells up, when set, each folder a ".." leaves, which the kernel's walk
// searches and this one does not read.
func resolveUnixPlace(p string, readlink func(string) (string, error), up func(dir string)) (string, bool) {
	if !filepath.IsAbs(p) {
		return p, false
	}
	at, todo := "/", placeNames(p)
	for taken, links := 0, 0; len(todo) > 0; taken++ {
		if taken == unixPlaceNames {
			return p, false
		}
		name := todo[0]
		todo = todo[1:]
		if name == ".." {
			if up != nil {
				up(at)
			}
			at = filepath.Dir(at)
			continue
		}
		next := strings.TrimSuffix(at, "/") + "/" + name
		if len(next) >= unix.PathMax {
			return p, false
		}
		target, err := readlink(next)
		if err != nil {
			if !namesNoLink(err) {
				return p, false // a directory the walk kept is a symlink by now (ReadPlaceLink), or the name's kind unknown
			}
			at = next // not a symlink, or nothing there yet
			continue
		}
		if links++; links > unixPlaceLinks {
			return p, false
		}
		if filepath.IsAbs(target) {
			at = "/"
		}
		todo = append(placeNames(target), todo...)
	}
	return at, true
}

// namesNoLink reports whether a failed read of one name of a unix path being placed says the name is no symlink:
// EINVAL (readlink's answer for a name that is something else), ENOENT or ENOTDIR (nothing is there yet, which the
// kernel's own lookup finds too). Every other failure leaves the name's kind unknown — ELOOP (a directory the walk
// kept became a symlink, ReadPlaceLink), EINTR past the retries, the descriptor table full (EMFILE, ENFILE: the
// openat2 takes a descriptor), ENOMEM, EIO, EACCES (this process may not search a directory the task may) — and
// ResolveUnixPlace then does not place the path: keeping such a name as if it were no link would place the path
// where the kernel's lookup does not land.
func namesNoLink(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR)
}

// placeNames is a path's components as the kernel's walk takes them: "" and "." are no step and dropped, ".." is kept
// for the walk to apply where it stands.
func placeNames(p string) []string {
	names := strings.Split(p, "/")
	kept := names[:0]
	for _, n := range names {
		if n != "" && n != "." {
			kept = append(kept, n)
		}
	}
	return kept
}

// fdPath opens path with flags and returns the absolute path the kernel reached. "" with no error is an answer for the
// path: the open failed with one (pathAnswer), or the descriptor is no file a path names (a kernel object a magic link
// reaches, such as /proc/self/ns/net), or /proc is not mounted, which placePath walks without. err (probeError) is the
// open's failure for any other reason, or the read of /proc/self/fd's: none fails for the path but one that names a place
// past PATH_MAX (probeError.unnamed). EINTR and one ELOOP are retried (walking). An open that answers ELOOP twice is
// asked of the walk that counts links itself (walkTarget), of the path for a following open, of its folder for an
// O_NOFOLLOW one, which follows the links on the way and opens the last name as it is: where that walk places it
// within 40 links, the kernel's ELOOP was its own, not the path's, and err says so; reads is how many names that walk
// read, which the deny_write search charges (targetSet.add), since a planted loop makes it read up to unixPlaceNames.
func (a *access) fdPath(path string, flags int) (place string, reads int, err error) {
	var fd int
	err = walking(func() (err error) {
		fd, err = sysOpen(path, flags, 0)
		return err
	})
	if err != nil {
		walked := path
		if dir, _, ok := splitAsWalked(path); ok && flags&unix.O_NOFOLLOW != 0 {
			walked = dir
		}
		if errors.Is(err, unix.ELOOP) && filepath.IsAbs(walked) {
			w := a.walkTarget(walked)
			if w.failed != nil {
				return "", len(w.names), w.failed
			}
			if w.placed {
				return "", len(w.names), &probeError{op: "open", path: path, err: err}
			}
			return "", len(w.names), nil // a loop, or a walk past 40 links: the path's own answer
		}
		need := needWay
		if flags&unix.O_NOFOLLOW != 0 {
			need = needName
		}
		return "", 0, a.failureOf("open", path, err, need)
	}
	defer func() { _ = unix.Close(fd) }()
	p, err := readLink(procSelfFD + strconv.Itoa(fd))
	switch {
	case errors.Is(err, unix.ENOENT) && !procMounted():
		return "", 0, nil
	case err != nil:
		return "", 0, &probeError{op: opPlace, path: path, err: err}
	case !filepath.IsAbs(p):
		return "", 0, nil
	}
	return p, 0, nil
}

// meetsLink reports whether the kernel's walk of path meets a symlink: an O_PATH open with RESOLVE_NO_SYMLINKS
// stops at the first one with ELOOP. That walk costs at most the path's own names, since it follows no link, so a
// scan can ask it before a walk whose cost the agent sets through a chain of links (denySearch.linkWalk). false where
// openat2 is refused (ENOSYS or EPERM: a kernel before 5.6, a seccomp filter without it): nothing is counted there,
// and the scans' guard alone bounds such walks. false too where the walk stops before any link (ENOENT, ENOTDIR,
// EACCES, ENAMETOOLONG); any other failure says nothing of links and counts as one.
func meetsLink(path string) bool {
	var eintr retryEINTR
	switch err := openNoLinks(path, 0, &eintr, func(int) {}); {
	case err == nil:
		return false
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.EACCES), errors.Is(err, unix.ENAMETOOLONG):
		return false // the walk that follows stops at the same name, before any link
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EPERM):
		return false // no openat2: nothing is counted
	default:
		return true // ELOOP, or an answer that says nothing of links (EMFILE, ENOMEM, EINTR past the retries)
	}
}

// readLink is os.Readlink read with a buffer of PATH_MAX bytes first, which holds any link's text whole (symlink(2)
// takes no longer one), for a /proc/self/fd name above all: the kernel builds the descriptor's whole path at every read
// of that link, whatever the buffer, and os.Readlink starts at 128 bytes and doubles, so a path of 3000 bytes was built
// six times, a walk of its names each time, for every probe. EINTR is retried (retrying).
func readLink(name string) (string, error) {
	// The kernel builds the name in a page and answers ENAMETOOLONG past it; the cap holds the loop to that here too.
	for size := unix.PathMax; size <= 16*unix.PathMax; size *= 2 {
		buf := make([]byte, size)
		var n int
		err := retrying(func() (err error) {
			n, err = sysReadlink(name, buf)
			return err
		})
		if err != nil {
			return "", err
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
	return "", unix.ENAMETOOLONG
}

// readDirN is (*os.File).ReadDir; a test replaces it to fail a listing partway.
var readDirN = (*os.File).ReadDir

// partialListError is a listing that failed after it began (getdents' EIO, a network or FUSE file
// system's error): the entries before it were returned, but the directory was not read whole.
type partialListError struct{ err error }

func (e *partialListError) Error() string { return "listing stopped partway: " + e.err.Error() }
func (e *partialListError) Unwrap() error { return e.err }

// listDir returns up to max entries of the directory at path, sorted by name, and more when the
// directory held further entries that were not read. Which entries a bounded read returns is the file
// system's order, not the names', so a caller that must find one name uses a lookup of that name instead.
// O_DIRECTORY makes the kernel refuse anything but a directory before any driver's open runs, and O_NOFOLLOW
// refuses a symlink in the final component, so a FIFO, a device or a link planted where a directory was
// expected yields nothing. epoll refuses a directory's descriptor (no directory implements poll), so Go's
// poller never parks these reads: each is a plain getdents call.
//
// err is the error that left it listing nothing, or, as a *partialListError beside the entries read before
// it, the one that stopped it partway, for a caller that must tell a directory that is not there from one it
// could not open or read whole. A partial listing with no error
// read as the whole directory, so a scan said nothing of the names it never saw.
func listDir(path string, max int) (entries []os.DirEntry, more bool, err error) {
	return listFolder(path, max, false)
}

// listStored is listDir for a search for what someone stored, a repository or a .env file: a folder of a kernel interface
// file system (kernelFS) lists nothing. A search that began at / or at a container's root spent its budget in /proc, and
// was refused when a process of another account's ended between its two looks.
func listStored(path string, max int) (entries []os.DirEntry, more bool, err error) {
	return listFolder(path, max, true)
}

func listFolder(path string, max int, stored bool) (entries []os.DirEntry, more bool, err error) {
	var at unix.Statfs_t
	if stored && unix.Statfs(path, &at) == nil && kernelFS(uint32(at.Type)) {
		return nil, false, nil
	}
	f, err := sysOpenDir(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	// ReadDir may return fewer entries than asked before the end, as a read may: only the end (io.EOF), an error, or
	// max+1 entries end the listing.
	var rerr error
	for len(entries) <= max && rerr == nil {
		var next []os.DirEntry
		next, rerr = readDirN(f, max+1-len(entries))
		if len(next) == 0 && rerr == nil {
			break
		}
		entries = append(entries, next...)
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		err = &partialListError{rerr}
	}
	if len(entries) > max {
		entries, more = entries[:max], true
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, more, err
}
