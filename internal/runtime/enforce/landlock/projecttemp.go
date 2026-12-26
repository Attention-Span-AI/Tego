// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// afterProjectTempChecked, set by this package's tests, runs once both folders are checked and before the grant is
// opened by path, so a test swaps the folder there with no clock involved.
var afterProjectTempChecked func()

// afterProjectFolderMissing, set by this package's tests, runs when a folder was found missing and before it is made.
var afterProjectFolderMissing func()

// projectTemp makes and holds the run's own temporary folder, .tego/tmp in the working directory (ADR 0174 D15).
// Everything is judged on descriptors: the working directory is opened with no link on its path (beneath.Root), each
// folder beneath it with none either, both are made as the agent (mkdirWrite: no capabilities, never root and then a
// chown), and the folder the grant lands on is the one that was checked. The one place other users could meddle with
// is a working directory they can write, so a folder is never made there.
func (bd *builder) projectTemp(r agent.FSRule) error {
	wd := r.ProjectTemp
	root, err := beneath.Root(wd)
	if err != nil {
		return fmt.Errorf("%w: the working directory %s: %w", ErrRulesetBuild, wd, err)
	}
	defer func() { _ = root.Close() }()
	tego, _, err := bd.projectFolder(root, wd, ".tego", true, wd)
	if err != nil {
		return err
	}
	defer func() { _ = tego.Close() }()
	tmp, made, err := bd.projectFolder(tego, filepath.Join(wd, ".tego"), "tmp", false, wd)
	if err != nil {
		return err
	}
	defer func() { _ = tmp.Close() }()
	if made {
		if err := bd.ignoreProjectTemp(tmp); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrRulesetBuild, filepath.Join(wd, agent.ProjectTempDir), err)
		}
	}
	if afterProjectTempChecked != nil {
		afterProjectTempChecked()
	}
	return bd.holdProjectTemp(r, filepath.Join(wd, agent.ProjectTempDir), tmp)
}

// holdProjectTemp grants path and refuses the grant when its descriptor is not the folder that was checked: hold
// opens by path and follows links, so a link put at .tego or at tmp since would move the grant where it points.
func (bd *builder) holdProjectTemp(r agent.FSRule, path string, checked *sys.FD) error {
	var want, got unix.Stat_t
	if err := checked.Fstat(&want); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrRulesetBuild, path, err)
	}
	idx, err := bd.hold(path, kindWrite, bd.writeMask(r))
	if err != nil {
		return err
	}
	if err := unix.Fstat(bd.fds.open[idx].FD, &got); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrRulesetBuild, path, err)
	}
	if got.Dev != want.Dev || got.Ino != want.Ino {
		return fmt.Errorf("%w: %s is no longer the folder the run checked: a link or a rename put another folder there since", ErrRulesetBuild, path)
	}
	return nil
}

// projectFolder opens the folder name beneath parent (at parentPath), never through a link, and makes it as the
// agent, mode 0700, when it is missing and nobody else can write parent (wd is the working directory, for the words
// that say what to make by hand). made says this call made it. The folder must be the agent's own (.tego may also be root's) with no write bit for its group or for others.
func (bd *builder) projectFolder(parent *sys.FD, parentPath, name string, rootOK bool, wd string) (d *sys.FD, made bool, err error) {
	path := filepath.Join(parentPath, name)
	d, err = beneath.Walk(parent, parentPath, name)
	if errors.Is(err, unix.ENOENT) {
		var pst unix.Stat_t
		if err := parent.Fstat(&pst); err != nil {
			return nil, false, fmt.Errorf("%w: %s: %w", ErrRulesetBuild, parentPath, err)
		}
		// Words only: a parent whose file system cannot be read here is judged as before, by its mode.
		var pfs unix.Statfs_t
		noOwners := ""
		if parent.Fstatfs(&pfs) == nil {
			noOwners = noOwnerWords(int64(pfs.Type)) //nolint:unconvert // Type is int32 on some architectures
		}
		if pst.Mode&0o022 != 0 {
			return nil, false, writableParentRefusal(path, parentPath, wd, noOwners)
		}
		if afterProjectFolderMissing != nil {
			afterProjectFolderMissing()
		}
		if merr := bd.mkdirIn(parent, name, 0o700); merr != nil && !errors.Is(merr, os.ErrExist) {
			if noOwners != "" {
				return nil, false, fmt.Errorf("%w: making %s: %w. %s", ErrRulesetBuild, path, merr, noOwners)
			}
			return nil, false, fmt.Errorf("%w: making %s: %w", ErrRulesetBuild, path, merr)
		} else if merr == nil {
			made = true
		}
		d, err = beneath.Walk(parent, parentPath, name)
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: %s: %w", ErrRulesetBuild, path, err)
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if err = d.Fstat(&st); err == nil {
		err = d.Fstatfs(&fs)
	}
	if err != nil {
		_ = d.Close()
		return nil, false, fmt.Errorf("%w: %s: %w", ErrRulesetBuild, path, err)
	}
	if why := projectFolderWhy(&st, bd.agentUID(), rootOK, int64(fs.Type)); why != "" { //nolint:unconvert // Type is int32 on some architectures
		_ = d.Close()
		return nil, false, fmt.Errorf("%w: %s %s", ErrRulesetBuild, path, why)
	}
	return d, made, nil
}

// sharedTempRoots are the folders every user may write (pkg/spec/agent's sharedWritable): a project there is never given
// a temporary folder, by the run or by hand.
var sharedTempRoots = []string{"/tmp", "/var/tmp", "/dev/shm"}

// madeByHand is what a refusal tells the person to do about a temporary folder the run will not make in the working
// directory wd. The command makes both folders mode 0700 whatever the person's umask is, so the next run accepts them
// and no other user can read what the agent keeps there. In a shared temporary folder it gives no command: a folder
// made there is the very one another user could have made first.
func madeByHand(wd string) string {
	if underSharedTempRoot(wd) {
		return "the working directory " + wd + " is in a folder every user can write: run from a folder of your own"
	}
	return "make it yourself as the user the agent runs as, with `" + strings.Join(madeByHandCommand(wd), " ") + "`"
}

// madeByHandCommand is the command madeByHand names, as its words.
func madeByHandCommand(wd string) []string {
	return []string{"install", "-d", "-m", "700", filepath.Join(wd, ".tego"), filepath.Join(wd, agent.ProjectTempDir)}
}

// underSharedTempRoot reports whether d is one of sharedTempRoots or lies beneath one.
func underSharedTempRoot(d string) bool {
	d = filepath.Clean(d)
	return slices.ContainsFunc(sharedTempRoots, func(root string) bool { return d == root || strings.HasPrefix(d, root+"/") })
}

// writableParentRefusal is the refusal for a folder that is missing in a parent its group or every user can write. On a
// file system with no owners (noOwners holds its words) no command can change the mode: the mount names it.
func writableParentRefusal(path, parentPath, wd, noOwners string) error {
	advice := noOwners
	if advice == "" {
		advice = madeByHand(wd)
	}
	return fmt.Errorf("%w: %s is missing, and the run does not make it in %s, which its group or every user can write (another user could "+
		"make it first, or swap it): %s", ErrRulesetBuild, path, parentPath, advice)
}

// agentUID is the user the agent runs as: the one the child drops to at a root launch, else this process's.
func (bd *builder) agentUID() uint32 {
	if bd.run.Drop {
		return uint32(bd.run.DropUID)
	}
	return uint32(os.Geteuid())
}

// noOwnerFS are the file systems with no owner for a file: every file belongs to the user the mount names, and every
// mode is the mount's (statfs magic numbers: msdos and vfat, exfat, ntfs and ntfs3, and FUSE, which ntfs-3g and
// exfat-fuse mount through).
var noOwnerFS = map[int64]string{0x4d44: "vfat", 0x2011bab0: "exfat", 0x5346544e: "NTFS", 0x7366746e: "NTFS", 0x65735546: "FUSE"}

// noOwnerWords says what a folder on a file system with no owners costs and how to mount it, or is "" for any other
// file system.
func noOwnerWords(fsType int64) string {
	fs, ok := noOwnerFS[fsType]
	if !ok {
		return ""
	}
	what := fs + " file system, which has no owners"
	if fs == "FUSE" {
		what = "FUSE file system; a FUSE mount of NTFS or exFAT (ntfs-3g, exfat-fuse) has no owners"
	}
	return "It is on a " + what + ": every folder there belongs to the user and has the mode the mount names " +
		"(uid=, gid= and umask= options), so mount it with the agent's uid and a umask that leaves no write bit for group and others " +
		"(umask=022 passes; umask=077 also keeps other users from reading it), or keep the project on another file system"
}

// projectFolderWhy is why the folder st, on a file system of type fsType, may not be one of the run's temporary
// folders, or "" when it may.
func projectFolderWhy(st *unix.Stat_t, agentUID uint32, rootOK bool, fsType int64) string {
	why := ""
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		why = "is not a folder"
	case st.Uid != agentUID && !(rootOK && st.Uid == 0):
		why = fmt.Sprintf("belongs to user %d, not to the user the agent runs as (%d)", st.Uid, agentUID)
	case st.Mode&0o022 != 0:
		why = "can be written by its group or by every user, so another user could change what the agent keeps in it (make it mode 0700)"
	default:
		return ""
	}
	if words := noOwnerWords(fsType); words != "" {
		why += ". " + words
	}
	return why
}

// ignoreProjectTemp writes the folder's own .gitignore, the line `*`, as the agent: the folder holds build leftovers,
// which a `git add -A` would otherwise commit. It is written only when the run made the folder; one the person made
// is theirs.
func (bd *builder) ignoreProjectTemp(tmp *sys.FD) error {
	write := func() error {
		f, err := tmp.Openat(".gitignore", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return err
		}
		werr := f.Borrow(func(n int) error { _, err := unix.Write(n, []byte("*\n")); return err })
		return errors.Join(werr, f.Close())
	}
	if !bd.run.Drop {
		return write()
	}
	var err error
	if rerr := runAsAgent(bd.run.DropUID, bd.run.DropGID, func() { err = write() }); rerr != nil {
		return rerr
	}
	return err
}
