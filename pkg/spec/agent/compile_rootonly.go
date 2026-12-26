// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// A guessed layer place under a folder only root can search (ADR 0174 D16).
//
// On a NixOS test machine with its default store, /nix/store is an overlay whose lower layer is spelt as the initrd saw
// it (/sysroot/nix/.ro-store), which this namespace does not show. layerClosure then guesses the places that spelling
// maps to through every mount whose root is /, and one is inside systemd's credentials tmpfs for journald,
// /run/credentials/systemd-journald.service (root 0500): stat gets EACCES there, and every contract with a write entry
// was refused. The guess is a path inside that mount's own file system (layerGuesses keeps a guess only where the
// mount holding it is the row that made it), which almost certainly does not exist: EACCES hides ENOENT.
//
// Such a place is taken as absent, never as examined, only when every condition of the review holds; any other case is
// unseen and refuses every write grant, as before:
//
//	A. it is a guess (layerGuesses), not a layer the options name, a backing source or a place Aliases or Beneath gave;
//	B. the guess's own row is tmpfs or ramfs by the mount table, and no other row has its point strictly beneath D;
//	C. every folder from / to D is a real folder (no link: narrower than the review's "a link root owns"), owned by uid
//	   0 with no group or other write bit, on a local disk or memory file system by its statfs magic, held by a row the
//	   table does not type fuse;
//	D. D is owned by uid 0 with mode & 0o011 == 0, so neither its group nor others can search it and no ACL entry can
//	   (named entries are masked by the group class), the first EACCES of the walk is at D's child, and compile does
//	   not run as root;
//	E. tego runs in the initial user namespace;
//	F. the agent cannot be root (agentMayBeRoot) and the launcher's permitted, effective and ambient capability sets
//	   hold none of CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER and CAP_SYS_ADMIN;
//	G. no write or ask entry, declared or runtime, is at, over or inside D (rootOnlyReached, the caller's check);
//	H. one mount-table snapshot decides it (the compile's own), rules check prints a note naming the place, D and the
//	   row, and run_start.root_only_places lists it.
//
// The kernel's permission check on D refuses every lookup beneath it to the agent at every tier before Landlock or the
// BPF LSM is asked, and G keeps every grant off D, so the place stays out of the agent's reach.

// rootOnlyGuess is one such place: the guessed path, the folder D only root can search, D's mode, and the row the guess
// was mapped through.
type rootOnlyGuess struct {
	place, dir    string
	mode          uint32
	point, fstype string
	// gid is D's group when D's group may search it and the caller is not in that group (the extension's (2)); -1 when
	// D's mode alone refuses every user but root.
	gid int64
	// owner is D's owner when it is not root's (the amendment's B), -1 when root owns it.
	owner int64
	// twins are the points of the other mount-table rows that show m's file system (condition I).
	twins []string
}

// Seams for D16's facts: tests stand in a root-owned folder, a refusal, another euid, a nested namespace and
// capabilities, none of which a test can make.
var (
	rootOnlyLstat     = unix.Lstat
	rootOnlyStatfs    = unix.Statfs
	rootOnlyEuid      = os.Geteuid
	rootOnlyInitialNS = config.InitialUserNamespace
	rootOnlyCreds     = launcherCreds
	rootOnlyACL       = posixACL
	// rootOnlyAgentUID, where a test sets it, stands in for the agent's uid (access.agent).
	rootOnlyAgentUID func() int
)

// launcherCredsT are the launcher's capability sets (permitted, effective and ambient, or-ed), every group it holds
// (the four Gid: values and Groups:) and its four uids (Uid:), read once from /proc/self/status.
type launcherCredsT struct {
	caps uint64
	gids []uint32
	// uids are the real, effective, saved and file-system uid.
	uids []uint32
}

// posixACL is nil when the folder at p, which the walk lstat-ed as want, has no POSIX access ACL (lgetxattr answers ENODATA,
// or EOPNOTSUPP where the file system keeps none, as ramfs), else why not: an ACL, an answer that says neither, or a path
// that is no longer that folder. The path is asked once, without following a link, and the folder's device and inode are
// read again after the answer: they must be want's, so the answer is about the object the walk's decisions were made on.
func posixACL(p string, want *unix.Stat_t) error {
	_, aclErr := unix.Lgetxattr(p, "system.posix_acl_access", nil)
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil || st.Dev != want.Dev || st.Ino != want.Ino || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%s is not the folder that was examined", p)
	}
	switch {
	case aclErr == nil:
		return fmt.Errorf("an access-control list is set on %s", p)
	case errors.Is(aclErr, unix.ENODATA) || errors.Is(aclErr, unix.EOPNOTSUPP):
		return nil
	}
	return fmt.Errorf("its ACL cannot be read (%w)", aclErr)
}

// overridingCaps are the capabilities that pass or change a folder's permission check: CAP_DAC_OVERRIDE (1),
// CAP_DAC_READ_SEARCH (2), CAP_FOWNER (3) and CAP_SYS_ADMIN (21).
const overridingCaps = 1<<1 | 1<<2 | 1<<3 | 1<<21

// launcherCreds reads this process's permitted, effective and ambient capability sets, or-ed, and every group it holds
// (the real, effective, saved and file-system gid and the supplementary groups) from /proc/self/status, in one read.
func launcherCreds() (launcherCredsT, error) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return launcherCredsT{}, err
	}
	return parseLauncherCreds(string(b))
}

// parseLauncherCreds is launcherCreds of a status file's text.
func parseLauncherCreds(status string) (launcherCredsT, error) {
	var c launcherCredsT
	caps, gid, uid := 0, false, false
	sc := bufio.NewScanner(strings.NewReader(status))
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		switch key {
		case "CapPrm", "CapEff", "CapAmb":
			v, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
			if err != nil {
				return launcherCredsT{}, fmt.Errorf("%s: %w", key, err)
			}
			c.caps |= v
			caps++
		case "Gid", "Uid":
			// The kernel writes each once, with the real, effective, saved and file-system id. A line of any other shape
			// would shorten the list the folder's owner is tested against, so it is an error.
			f := strings.Fields(val)
			if len(f) != 4 || (key == "Gid" && gid) || (key == "Uid" && uid) {
				return launcherCredsT{}, fmt.Errorf("%s: want one line of four numbers", key)
			}
			for _, x := range f {
				v, err := strconv.ParseUint(x, 10, 32)
				if err != nil {
					return launcherCredsT{}, fmt.Errorf("%s: %w", key, err)
				}
				if key == "Uid" {
					c.uids = append(c.uids, uint32(v))
				} else {
					c.gids = append(c.gids, uint32(v))
				}
			}
			gid = gid || key == "Gid"
			uid = uid || key == "Uid"
		case "Groups":
			for _, x := range strings.Fields(val) {
				v, err := strconv.ParseUint(x, 10, 32)
				if err != nil {
					return launcherCredsT{}, fmt.Errorf("%s: %w", key, err)
				}
				c.gids = append(c.gids, uint32(v))
			}
		}
	}
	if err := sc.Err(); err != nil {
		return launcherCredsT{}, err
	}
	if caps != 3 || !gid || !uid {
		return launcherCredsT{}, errors.New("/proc/self/status does not list CapPrm, CapEff, CapAmb, Gid and Uid")
	}
	return c, nil
}

// rootOnlyRowType is condition B's type test: the guessing row is a memory file system the system makes, tmpfs or ramfs
// (a disk the user mounted, udisks', is refused; a kernel interface type makes no guess at all, layerGuesses).
func rootOnlyRowType(fstype string) bool {
	return fstype == "tmpfs" || fstype == "ramfs"
}

// rootOnlyModeExplains is condition D, as the extension's (2) states it: the folder D whose child answered EACCES,
// with its stat st, refuses THIS caller by its mode alone: D is owned by root; it has no other-search bit; either no
// group-search bit, or (only where the agent runs with the launcher's own credentials, tier landlock) D's group is none
// of the caller's groups; and no POSIX ACL on D (aclErr nil: lgetxattr answered ENODATA or EOPNOTSUPP). The caller's
// euid is not 0 (checked before). gid is D's group when the group branch decided, else -1; why says what fails.
func rootOnlyModeExplains(st *unix.Stat_t, creds launcherCredsT, aclErr error, tier1 bool) (gid int64, why string) {
	mode := st.Mode & 0o7777
	switch {
	case st.Uid != 0:
		return -1, "it is not owned by root"
	case mode&0o001 != 0:
		return -1, fmt.Sprintf("others may search it (mode %#o): the refusal is not its mode's", mode)
	case aclErr != nil:
		return -1, aclErr.Error()
	case mode&0o010 == 0:
		return -1, ""
	case !tier1:
		return -1, fmt.Sprintf("its group may search it (mode %#o), which only the first tier may take as refusing this caller", mode)
	case slices.Contains(creds.gids, st.Gid):
		return -1, fmt.Sprintf("its group (gid %d) may search it, and this user is in that group", st.Gid)
	}
	return int64(st.Gid), ""
}

// rootOnlyOwnerExplains is the amendment's B: the folder D, owned by a user other than root, whose child answered EACCES,
// with its stat st (the one the walk lstat-ed; acl is asked of that same object), is another user's whole memory file
// system and refuses this caller by that user's ownership alone: D is the guessing row's own mount point and the row's
// root is the whole file system (B1); the owner is no real-user sentinel, none of this launch's four uids and not the uid
// the agent will run as (agentUID, read where the launch reads it); no group or other bit is set at all (mode & 0o077 ==
// 0), and no POSIX ACL (aclErr nil). held is the row that holds D in the table: it must be m itself, by mount id and not
// by its point's text. why says what fails.
func rootOnlyOwnerExplains(st *unix.Stat_t, creds launcherCredsT, agentUID int, aclErr error, dir string, m, held mount) (why string) {
	mode := st.Mode & 0o7777
	switch {
	case dir != m.point || held.id != m.id: // the path text alone could name a row the table shows beneath another
		return fmt.Sprintf("it is not the top of its memory file system (%s is)", m.point)
	case m.root != "/":
		return "its mount shows only the part of a file system beneath " + m.root
	case st.Uid == 0xffffffff:
		return "it is owned by no real user"
	case slices.Contains(creds.uids, st.Uid):
		return fmt.Sprintf("it is owned by a uid this launch holds (%d)", st.Uid)
	case int64(st.Uid) == int64(agentUID):
		return fmt.Sprintf("it is owned by the uid the agent runs as (%d)", st.Uid)
	case mode&0o077 != 0:
		return fmt.Sprintf("its group or others may reach it (mode %#o)", mode)
	case aclErr != nil:
		return aclErr.Error()
	}
	return ""
}

// rootOnlyFS reports whether statfs magic m is a file system whose owner and mode are the kernel's: a local disk one
// (localDiskFS), tmpfs or ramfs. FUSE and network file systems report what their server likes.
func rootOnlyFS(m int64) bool {
	return localDiskFS[m] != "" || m == unix.TMPFS_MAGIC || m == unix.RAMFS_MAGIC
}

// rootOnlyGuessAt is layerClosure's rootOnly for this compile's table: conditions A (by its caller) to F. why says
// the first that fails.
func (k *compiler) rootOnlyGuessAt(mt *mountTable) func(p string, m mount) (rootOnlyGuess, string) {
	return func(p string, m mount) (rootOnlyGuess, string) {
		if !rootOnlyRowType(m.fstype) { // B
			return rootOnlyGuess{}, "the mount the guess was made through is " + m.fstype + ", not tmpfs or ramfs"
		}
		if !rootOnlyInitialNS() { // E
			return rootOnlyGuess{}, "tego does not run in the initial user namespace"
		}
		if rootOnlyEuid() == 0 { // D: a root compile that cannot examine the place keeps the refusal
			return rootOnlyGuess{}, "compile runs as root"
		}
		if k.agentMayBeRoot() { // F
			return rootOnlyGuess{}, "the agent may run as root"
		}
		creds, err := rootOnlyCreds()
		if err != nil || creds.caps&overridingCaps != 0 {
			return rootOnlyGuess{}, "the launcher holds a capability that passes a folder's permission check, or its capabilities cannot be read"
		}
		dir, st, why := rootOnlyWalk(mt, p) // C, and D's walk
		if why != "" {
			return rootOnlyGuess{}, k.rootOnlyBindCause(mt, m, why)
		}
		gid, owner := int64(-1), int64(-1)
		if st.Uid != 0 { // the amendment's B: another user's whole memory file system
			held, _, _ := mt.lookup(dir) // the walk found D held, so a miss leaves the zero row, whose id is no row's
			agent := k.acc.agent
			if rootOnlyAgentUID != nil {
				agent = rootOnlyAgentUID()
			}
			if why = rootOnlyOwnerExplains(&st, creds, agent, rootOnlyACL(dir, &st), dir, m, held); why != "" {
				return rootOnlyGuess{}, fmt.Sprintf("%s: %s", dir, why)
			}
			owner = int64(st.Uid)
		} else if gid, why = rootOnlyModeExplains(&st, creds, rootOnlyACL(dir, &st), k.rt.Tier == backend.TierLandlock); why != "" { // D
			return rootOnlyGuess{}, fmt.Sprintf("%s: %s", dir, why)
		}
		var twins []string
		for _, o := range mt.mounts { // I: another row showing m's file system
			if o.id != m.id && o.dev == m.dev && !slices.Contains(twins, o.point) {
				twins = append(twins, o.point)
			}
		}
		for _, o := range mt.mounts { // B: a row beneath D could be a real mount of a layer
			if o.id != m.id && o.point != dir && isAncestorOrSelf(dir, o.point) {
				return rootOnlyGuess{}, "the mount table shows " + o.point + " beneath " + dir
			}
		}
		return rootOnlyGuess{place: p, dir: dir, mode: st.Mode & 0o7777, point: m.point, fstype: m.fstype, gid: gid, owner: owner, twins: twins}, ""
	}
}

// rootOnlyBindCause is why the guess through row m is refused, when the walk to it (why) stopped at a folder this user
// owns, and says both when the walk stopped for another reason: a bind or second mount of a root-only file system inside a folder a write or ask entry reaches. The walk then
// ends in the user's own project, which says nothing of the bind; the cause is condition I's, as for the guess through
// the original row, so it is named: another mount shows the same file system, and an entry reaches it.
func (k *compiler) rootOnlyBindCause(mt *mountTable, m mount, why string) string {
	at := rootOnlyReached(m.point, k.rootOnlyReach(nil))
	if at == "" {
		return why
	}
	for _, o := range mt.mounts {
		if o.id != m.id && o.dev == m.dev {
			bind := fmt.Sprintf("%s shows the same file system as %s, and the write or ask entry %s reaches it", m.point, o.point, at)
			if strings.HasSuffix(why, " is not owned by root") {
				return bind // the walk ended in the user's own folder, which says nothing of the bind
			}
			return why + "; also " + bind // another fault of the walk is real too: both are named
		}
	}
	return why
}

// rootOnlyReach is the places a run's grants reach (condition G): the resolved entries given, the contract's write and
// ask entries, and the runtime's own grant places.
func (k *compiler) rootOnlyReach(entries []string) []string {
	var reach []string
	for _, list := range [][]string{entries, k.c.FS.Write, k.c.FS.Ask} {
		for _, raw := range list {
			reach = append(reach, k.resolve(k.abs(raw)))
		}
	}
	for _, d := range k.o.runtimeParents {
		reach = append(reach, k.resolve(k.asWalked(d)))
	}
	return reach
}

// rootOnlyWalk walks / to p one component at a time with lstat and returns D, the last folder it can examine, with its
// stat, when the walk stops with EACCES at D's child and condition C holds; why says what does not. D alone may be owned
// by a user other than root (the amendment's B, which rootOnlyOwnerExplains decides): any folder above it must be root's.
// Whether D's mode explains the refusal is rootOnlyModeExplains' or rootOnlyOwnerExplains'.
func rootOnlyWalk(mt *mountTable, p string) (dir string, dst unix.Stat_t, why string) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", dst, p + " is not a clean absolute path"
	}
	cur := "/"
	comps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i := 0; ; i++ {
		var st unix.Stat_t
		if err := rootOnlyLstat(cur, &st); err != nil {
			return "", dst, cur + " cannot be examined (" + err.Error() + ")"
		}
		switch {
		case st.Mode&unix.S_IFMT != unix.S_IFDIR:
			return "", dst, cur + " is not a folder"
		case st.Uid != 0 && i == 0:
			return "", dst, cur + " is not owned by root"
		case st.Mode&0o022 != 0:
			return "", dst, cur + " is writable by its group or others"
		}
		var sfs unix.Statfs_t
		if err := rootOnlyStatfs(cur, &sfs); err != nil || !rootOnlyFS(int64(sfs.Type)) { //nolint:unconvert // int32 on some platforms
			return "", dst, cur + " is not on a local disk or memory file system"
		}
		if m, _, ok := mt.lookup(cur); !ok || isFuseType(m.fstype) {
			return "", dst, cur + " is not held by a mount the table types as a kernel file system"
		}
		if i == len(comps) {
			if st.Uid != 0 {
				return "", dst, cur + " is not owned by root"
			}
			return "", dst, p + " can be examined"
		}
		next := filepath.Join(cur, comps[i])
		var child unix.Stat_t
		err := rootOnlyLstat(next, &child)
		if err == nil {
			if st.Uid != 0 { // only D may be another user's, and D is the folder whose child cannot be examined
				return "", dst, cur + " is not owned by root"
			}
			cur = next
			continue
		}
		if !errors.Is(err, unix.EACCES) {
			return "", dst, next + " cannot be examined (" + err.Error() + ")"
		}
		return cur, st, ""
	}
}

// rootOnlyReached is condition G: the first of reach (the resolved write and ask entries, and the runtime's own grant
// places) at, over or inside dir, "" when none is.
func rootOnlyReached(dir string, reach []string) string {
	for _, r := range reach {
		if r != "" && (isAncestorOrSelf(r, dir) || isAncestorOrSelf(dir, r)) {
			return r
		}
	}
	return ""
}

// RootOnlyPlace is one item of RuleTable.RootOnlyPlaces: a guessed place a layer of the file system holding tego's
// binaries might be shown, under a folder only root can search, which compile took as absent (ADR 0174 D16).
type RootOnlyPlace struct {
	// Path is the guessed place; Dir the folder only root can search on its way, and Mode that folder's permission bits.
	Path, Dir string
	Mode      uint32
	// Mount and FSType are the mount-table row the guess was made through.
	Mount, FSType string
	// GID is Dir's group when its group may search it and the launching user is not in that group (ADR 0174 D16's
	// extension); nil when Dir's mode alone refuses every user but root.
	GID *uint32 `json:",omitempty"`
	// OwnerUID is Dir's owner when it is another user's, not root's: a whole memory file system of that user (ADR 0174
	// D16's amendment); nil when root owns Dir.
	OwnerUID *uint32 `json:",omitempty"`
	// Twins are, for a folder another user owns, the points of the other mount-table rows that show its file system
	// (condition I), which the run's grants must stay off as they stay off Dir.
	Twins []string `json:",omitempty"`
}

// rootOnlyOutcome is D16's end in fs.write's R10 check (compile_fs.go): for each place, either a write or ask entry
// reaches its folder (condition G) and the place is unseen again, or the note and the table's record of it.
func (k *compiler) rootOnlyOutcome(own *ownNames, entries []string) {
	if len(own.rootOnly) == 0 || own.unseen != "" {
		return
	}
	reach := k.rootOnlyReach(entries)
	for _, g := range own.rootOnly {
		if at := rootOnlyReached(g.dir, reach); at != "" {
			own.unseen = fmt.Sprintf("%s, a layer beneath the filesystem holding tego's binaries, cannot be examined (permission denied) "+
				"(the write or ask entry %s is at, over or inside %s, the folder on its way that refuses this user)%s", g.place, at, g.dir, narrowWords(g))
			return
		}
		for _, tw := range g.twins { // I
			if at := rootOnlyReached(tw, reach); at != "" {
				own.unseen = fmt.Sprintf("%s, a layer beneath the filesystem holding tego's binaries, cannot be examined (permission denied) "+
					"(%s shows the same file system as %s, and the write or ask entry %s reaches it)%s", g.place, tw, g.point, at, narrowWords(g))
				return
			}
		}
	}
	if len(entries) == 0 {
		return
	}
	if len(own.kernelSkipped) > 0 {
		k.ds.warnf(k.pos("fs.write.0"), CodeOwnRootOnly, "R10: %d guessed other names of a layer beneath tego's binaries were not made, through the kernel interface "+
			"mounts %s, which hold no files of a layer (ADR 0174 D16)", len(own.kernelSkipped), strings.Join(own.kernelSkipped, ", ")).plainNote()
	}
	for _, g := range own.rootOnly {
		if slices.ContainsFunc(k.rt.RootOnlyPlaces, func(r RootOnlyPlace) bool { return r.Path == g.place }) {
			continue
		}
		place := RootOnlyPlace{Path: g.place, Dir: g.dir, Mode: g.mode, Mount: g.point, FSType: g.fstype}
		who := "which only root can search"
		owner := "root's"
		switch {
		case g.owner >= 0:
			uid := uint32(g.owner)
			place.OwnerUID, place.Twins = &uid, g.twins
			owner = fmt.Sprintf("uid %d's", uid)
			who = fmt.Sprintf("which only that user can search: %s, the whole memory file system", anotherUsersFolder(g.dir))
		case g.gid >= 0:
			gid := uint32(g.gid)
			place.GID = &gid
			who = fmt.Sprintf("whose group (gid %d) may search it; this user is not in that group", gid)
		}
		k.rt.RootOnlyPlaces = append(k.rt.RootOnlyPlaces, place)
		k.ds.warnf(k.pos("fs.write.0"), CodeOwnRootOnly, "R10: %s, a guessed other name of a layer beneath tego's binaries, is under %s (%#o, %s), "+
			"%s, on the %s mounted at %s; no write or ask entry of this run reaches it, so the run does not refuse for it "+
			"and its start line lists it (ADR 0174 D16)", g.place, g.dir, g.mode, owner, who, g.fstype, g.point).plainNote()
	}
}
