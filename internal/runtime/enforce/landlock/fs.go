// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// fsEntries holds one fd per fs rule that is not a deny_read (those are enumerated by denyRead):
// write entries with their masked rights, ask/watch entries for identity, implicit entries for
// identity with no rights (R8). The FSKind switch refuses unknown kinds explicitly.
func (bd *builder) fsEntries() error {
	for _, r := range bd.rt.FS {
		var err error
		switch r.Kind {
		case agent.FSWrite:
			err = bd.writeEntry(r)
		case agent.FSAsk:
			_, err = bd.hold(r.Path, kindAsk, 0) // SEMANTICS §3.1: an ask entry carries no rights
		case agent.FSWatch:
			_, err = bd.hold(r.Path, kindWatch, 0) // SEMANTICS §7: recording only
		case agent.FSImplicit:
			err = bd.implicit(r.Path)
		case agent.FSDenyRead:
			continue
		default:
			return fmt.Errorf("%w: unknown fs rule kind %q for %q", ErrRulesetBuild, r.Kind, r.Path)
		}
		if err != nil {
			return err
		}
	}
	bd.tempDir()
	return nil
}

// afterTempDirWalked, set by this package's tests, runs once the folder above TMPDIR's is held and before the mkdir,
// so a test puts something at the name there with no clock involved.
var afterTempDirWalked func()

// tempDir makes the folder env.set.TMPDIR names when it lies inside a write entry and is missing
// (agent.RuleTable.TempDirInWrite): a contract that points TMPDIR into its one writable folder starts with a
// TMPDIR that exists. Only that folder is made, mode 0700, beneath the folder the entry's grant is on and with no
// link followed on the way: the entry is a place an earlier run's agent could fill, so what it left at a name is never
// walked through and never replaced. The whole walk and the mkdir are the agent's (asAgent), so the folder is made
// only where the agent could make it by its path. No rule is added; the entry's own covers the folder.
//
// Nothing here stops a launch. A folder above TMPDIR's that is missing, is a link or is not the agent's to pass
// through, a mkdir the file system refuses: each leaves the run with a TMPDIR that is not there, and changes nothing
// else. A folder already at the name is used as it is, whoever made it and whatever its mode. A refusal here would
// let one run's agent keep the next from starting, for a folder no rule depends on.
func (bd *builder) tempDir() {
	t, ok := bd.rt.TempDirInWrite()
	if !ok {
		return
	}
	idx, held := bd.fds.paths[t.Entry.Path]
	if !held {
		return
	}
	var granted unix.Stat_t
	if unix.Fstat(bd.fds.open[idx].FD, &granted) != nil {
		return
	}
	_ = bd.asAgent(func() error { return makeTempDir(t, &granted) }) // best effort, as the comment above says
}

// makeTempDir is tempDir's walk and mkdir. The entry's folder is opened again by its resolved path with no link on it,
// and used only if it is the folder the grant is on (granted): hold opened the entry following links, and a path that
// leads elsewhere by now is not made into.
func makeTempDir(t agent.TempDir, granted *unix.Stat_t) error {
	root, err := beneath.Root(resolvedOr(t.Entry.Resolved, t.Entry.Path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() // an O_PATH descriptor: nothing to flush
	var opened unix.Stat_t
	if err := root.Fstat(&opened); err != nil {
		return err
	}
	if granted.Dev != opened.Dev || granted.Ino != opened.Ino {
		return unix.ESTALE
	}
	parent, err := beneath.Walk(root, t.Entry.Path, filepath.Dir(t.Rel))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }() // an O_PATH descriptor: nothing to flush
	if afterTempDirWalked != nil {
		afterTempDirWalked()
	}
	return mkdirat(parent, filepath.Base(t.Rel), 0o700)
}

// asAgent runs fn with the credentials a missing write directory is made with: on a thread holding the dropped uid and
// gid and no capabilities at a root launch (runAsAgent), as this process otherwise.
func (bd *builder) asAgent(fn func() error) error {
	if !bd.run.Drop {
		return fn()
	}
	var ferr error
	if err := runAsAgent(bd.run.DropUID, bd.run.DropGID, func() { ferr = fn() }); err != nil {
		return err
	}
	return ferr
}

// writeEntry holds a write entry with the full read+write+create+remove set masked by the ABI. A
// declared directory that does not exist yet is created here (§7: "write: created by run"); any
// other vanished entry fails closed. At a root launch the directory is made with the credentials the
// child drops to (Run.Drop), so the agent owns it and DAC lets it create inside; the mkdir is then also
// judged as that user's, so a parent the user may not write into refuses it.
func (bd *builder) writeEntry(r agent.FSRule) error {
	if r.ProjectTemp != "" {
		return bd.projectTemp(r)
	}
	idx, err := bd.hold(r.Path, kindWrite, bd.writeMask(r))
	if err == nil && r.RuntimeIno != 0 {
		return bd.sameRuntimeDir(idx, r)
	}
	if err == nil && r.IsStandardDevice() {
		return bd.sameStandardDevice(idx, r)
	}
	if err == nil || !r.Missing || !errors.Is(err, ErrPathVanished) {
		return err
	}
	if merr := bd.mkdirWrite(r.Path, 0o755); errors.Is(merr, os.ErrNotExist) {
		return fmt.Errorf("%w: creating write entry %q: %w", ErrPathVanished, r.Path, merr) // its parent went
	} else if merr != nil && !errors.Is(merr, os.ErrExist) {
		// A parent this user may not write into: nothing vanished, and saying so sent the reader to the wrong place.
		return fmt.Errorf("landlock: creating write entry %q: %w", r.Path, merr)
	}
	_, err = bd.hold(r.Path, kindWrite, bd.writeMask(r))
	return err
}

// sameRuntimeDir refuses a runtime grant (the run's own CODEX_HOME) whose held descriptor is
// not the directory the runtime made: hold opens the path following links, so a link swapped in for it, or for a
// directory above it, after the runtime checked it would otherwise move the grant where it pointed.
// The comparison reads the descriptor that is granted, so nothing can be swapped in after it.
func (bd *builder) sameRuntimeDir(idx int, r agent.FSRule) error {
	var st unix.Stat_t
	if err := unix.Fstat(bd.fds.open[idx].FD, &st); err != nil {
		return fmt.Errorf("%w: runtime grant %q: %w", ErrRulesetBuild, r.Path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != r.RuntimeDev || st.Ino != r.RuntimeIno {
		return fmt.Errorf("%w: runtime grant %q is no longer the directory the run made", ErrRulesetBuild, r.Path)
	}
	return nil
}

// sameStandardDevice refuses a standard-device grant (ADR 0158) whose held descriptor is not that character device:
// the grant is by what the file is, so a file another device, a regular file or a mount of something else holds at
// the name by now gets none, and the run does not start rather than go without a rule it was compiled with. The
// comparison reads the descriptor the rule is made on, so nothing can be swapped in after it.
func (bd *builder) sameStandardDevice(idx int, r agent.FSRule) error {
	var st unix.Stat_t
	if err := unix.Fstat(bd.fds.open[idx].FD, &st); err != nil {
		return fmt.Errorf("%w: standard device %q: %w", ErrRulesetBuild, r.Path, err)
	}
	if !agent.StandardDeviceAt(r.Path, st.Mode, uint64(st.Rdev)) { //nolint:unconvert // Rdev is uint64 on amd64 and arm64, not everywhere
		return fmt.Errorf("%w: %q is not the standard character device it was when the run was compiled (mode %#o, device %d:%d)",
			ErrRulesetBuild, r.Path, st.Mode&unix.S_IFMT, unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev))) //nolint:unconvert // as above
	}
	return nil
}

// mkdirWrite creates a missing write directory at path with mode: as this process when there is nothing to drop to, and
// otherwise on a thread holding the dropped uid and gid and no capabilities (mkdirAs). Creating it as the
// agent rather than chowning it afterwards leaves no window in which a path the user controls could be
// swapped for a link, and a chown through it hand root's file to the user.
func (bd *builder) mkdirWrite(path string, mode os.FileMode) error {
	return bd.mkdirIn(nil, path, mode)
}

// mkdirIn is mkdirWrite of name beneath the held folder at, or of the path name when at is nil. Beneath a held folder the
// name is made where the descriptor is, whatever has been put at the folder's path since.
func (bd *builder) mkdirIn(at *sys.FD, name string, mode os.FileMode) error {
	if !bd.run.Drop {
		return mkdirat(at, name, mode)
	}
	return mkdirAs(at, name, mode, bd.run.DropUID, bd.run.DropGID)
}

// mkdirat is mkdirat(2) of name in the held folder at, or mkdir(2) of the path name when at is nil.
func mkdirat(at *sys.FD, name string, mode os.FileMode) error {
	if at == nil {
		return os.Mkdir(name, mode)
	}
	return at.Borrow(func(n int) error { return unix.Mkdirat(n, name, uint32(mode.Perm())) })
}

// mkdirAs is mkdirat as the given user and group with no capabilities; a test replaces it to see which credentials were asked for.
var mkdirAs = func(at *sys.FD, name string, mode os.FileMode, uid, gid int) error {
	var merr error
	if err := runAsAgent(uid, gid, func() { merr = mkdirat(at, name, mode) }); err != nil {
		return err
	}
	return merr
}

// runAsAgent runs fn on a thread holding uid and gid and no capabilities; a test replaces it to run fn as itself.
var runAsAgent = func(uid, gid int, fn func()) error {
	want := sys.TaskCreds{EUID: uint32(uid), EGID: uint32(gid), FSUID: uint32(uid), FSGID: uint32(gid), Groups: []uint32{uint32(gid)}}
	return sys.RunAs(want, fn)
}

// writeMask is the rights a write entry grants: the compiler's write set plus the read set (a write
// directory is fully usable), EXECUTE only while exec is unrestricted, IOCTL_DEV only under /dev
// (R2, ABI-5 row), and RESOLVE_UNIX whenever the ruleset handles it — ABI ≥ 9 under a net: section
// (newBuilder) — because a socket the run binds under a write path is allowed implicitly (SEMANTICS §5). Landlock
// cannot tell who bound a socket, so this grant is a name-level backstop: the supervisor, deciding first, refuses a
// socket there the run did not bind. fitAccess then masks by ABI and by file-ness.
func (bd *builder) writeMask(r agent.FSRule) accessFS {
	a := accessFS(r.Access) | readSet
	if bd.execUnrestricted {
		a |= accessExecute
	}
	if !underDev(r.Path) {
		a &^= accessIoctlDev
	}
	if bd.profile.FS&accessResolveUnix != 0 {
		a |= accessResolveUnix
	}
	return a
}

func underDev(p string) bool { return p == "/dev" || strings.HasPrefix(p, "/dev/") }

// implicit holds an identity-only fd (R8); a missing node (the ledger root before the first run,
// /sys/fs/bpf on a kernel without bpffs) is fine because omission already denies it.
func (bd *builder) implicit(path string) error {
	_, err := bd.hold(path, kindImplicitDeny, 0)
	if errors.Is(err, ErrPathVanished) {
		return nil
	}
	return err
}

// implicitRun holds the run directory itself (R8): the table's implicit entry is the ledger root,
// because the run id does not exist at compile time.
func (bd *builder) implicitRun() error {
	if bd.run.Dir == "" {
		return nil
	}
	return bd.implicit(bd.run.Dir)
}

// resolvedOr is a rule's symlink-resolved path, falling back to the declared one.
//
// Containment has to be asked of the resolved subtree, because the run opens each entry O_PATH without
// O_NOFOLLOW and so pins the link's target rather than the link (agent.FSRule.Resolved, E8). Comparing
// the names the author typed would let a write entry that is a symlink into a vault look disjoint from a
// deny_read target it actually encloses, which is the shape compile now rejects: this side has to ask
// the same question the same way or I5's cross-check fires on a contract that is merely unusual.
//
// The fallback covers a table built by hand in a test, where Resolved was never filled.
func resolvedOr(resolved, declared string) string {
	if resolved != "" {
		return resolved
	}
	return declared
}
