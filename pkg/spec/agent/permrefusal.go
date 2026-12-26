// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// A compile walks, lists and reads places the agent owns, and chmod is refused at no tier: a run can take its own read
// or search away from a folder or file of its own, and give it back in a later run. What compile then misses is the
// agent's answer, not the tree's, so one classifier (access.refused) decides every permission refusal a probe, a
// listing or a read meets: a place of the agent's own refuses the compile, naming it, and another account's place keeps
// its answer, since the agent can neither reach nor change what lies behind it.

// access is what one compile knows to tell a permission refusal of the agent's from one of the tree's (refused): the
// agent's uid, the uid its walks run as, and when it began. A compile makes one (newAccess); outsideCompile, nil, is a
// walk outside a compile (the doctor's and learn's looks, a preparation's recheck), whose refusals keep their answer.
type access struct {
	// agent is the uid the agent runs as, whose places only it and root can give a mode back to: the one uid every step
	// of a compile names the agent by (the built-in refusals, the baseline's owner, agentMayBeRoot).
	agent int
	// owner is whose places count as the agent's (refused, owns): agent's, or the uid a test names (searchOwner).
	owner int
	// euid is the uid the compile's walks run as: the agent's at tier landlock, root at a root tier.
	euid int
	// since is when the compile began (accessSince): a place whose ctime is at or after it may have changed its mode
	// while the compile ran.
	since unix.Timespec
	// unmappedUIDs are the owners a FUSE or network mount shows for one it cannot map (accessUnmappedUIDs), read once a
	// compile needs them (unmappedRead).
	unmappedUIDs []int64
	unmappedRead bool
	// groups are the agent's groups (accessAgentGroups), read once a compile needs them (groupsRead); groupsKnown is
	// false where they could not be read, and then every group counts as the agent's.
	groups                  []int64
	groupsRead, groupsKnown bool
}

// outsideCompile is the access of a walk outside a compile.
var outsideCompile *access

// searchOwner, where a test sets it, is whose places count as the agent's in place of the agent's own uid
// (access.owner), so a folder of the test's own reads as another account's.
var searchOwner func() int

// accessEuid is the uid the compile's walks run as; a variable so a test can describe a compile that runs as another
// uid than the places' owner (a root tier on a home exported with root_squash).
var accessEuid = os.Geteuid

// accessSince is CLOCK_REALTIME_COARSE, the clock the kernel stamps a ctime by, less two seconds, since a file system
// that keeps whole seconds (FAT keeps two) stamps a change made after the compile began with an earlier time. A clock
// that cannot be read answers 0, which every ctime is after. A variable so a test can place the start before or after
// a place's ctime.
var accessSince = func() unix.Timespec {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_REALTIME_COARSE, &ts) != nil {
		return unix.Timespec{}
	}
	ts.Sec -= 2
	return ts
}

// accessUnmappedUIDs are the owners a FUSE or network mount may show for one it cannot map: the overflow uid the kernel
// shows for an id a namespace cannot map (/proc/sys/fs/overflowuid), 65534 (the kernel's default for it, and the usual
// nobody), 4294967294 (-2, an NFS client's for an owner its server did not name) and the passwd uid of nobody (the
// account NFSv4's idmapd names an owner it cannot map by, Nobody-User). A variable so a test can name them.
var accessUnmappedUIDs = func() []int64 {
	uids := []int64{65534, 4294967294}
	if b, err := os.ReadFile("/proc/sys/fs/overflowuid"); err == nil {
		if uid, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			uids = append(uids, uid)
		}
	}
	if u, err := config.LookupPasswdName("nobody"); err == nil {
		if uid, err := strconv.ParseInt(u.Uid, 10, 64); err == nil {
			uids = append(uids, uid)
		}
	}
	return uids
}

// accessStatfs is statfs(2), a variable so a test can place a folder on a network file system.
var accessStatfs = unix.Statfs

// accessAgentGroups are the groups the agent of uid may hold: its passwd group, which a root launcher drops it to, and
// the groups the group database lists it in, which an adopted agent's login gave it. ok is false where the passwd or
// group database cannot be read. A variable so a test can name them.
var accessAgentGroups = func(uid int) (groups []int64, ok bool) {
	u, err := config.LookupPasswd(uid)
	if err != nil {
		return nil, false
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, false
	}
	for _, s := range append(ids, u.Gid) {
		g, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, false
		}
		groups = append(groups, g)
	}
	return groups, true
}

// agentsGroup reports whether gid may be one of the agent's groups: it is among them, or they could not be read.
func (a *access) agentsGroup(gid uint32) bool {
	if !a.groupsRead {
		a.groups, a.groupsKnown = accessAgentGroups(a.agent)
		a.groupsRead = true
	}
	return !a.groupsKnown || slices.Contains(a.groups, int64(gid))
}

// newAccess is the access of a compile given o: the agent's uid is WithOwnerUID's (tego adopt --uid), else the
// caller's, else the invoking user's (config.InvokingUID: the real uid, or SUDO_UID under sudo).
func newAccess(o *compileOptions) *access {
	a := &access{euid: accessEuid(), since: accessSince()}
	switch {
	case o.ownerSet:
		a.agent = o.ownerUID
	case o.caller != nil:
		a.agent = o.caller.UID
	default:
		a.agent, _ = config.InvokingUID()
	}
	a.owner = a.agent
	if searchOwner != nil {
		a.owner = searchOwner()
	}
	return a
}

// lastNeed is what an operation asks of its path's last name beyond a search of every folder on the way.
type lastNeed uint8

const (
	needWay  lastNeed = iota // a probe that follows its last name: a stat, an O_PATH open
	needName                 // a probe of the last name itself: an lstat, an O_NOFOLLOW open, a readlink
	needList                 // a listing: the folder's read
	needRead                 // a read: the file's read
)

// denial is what refused says of a permission refusal. refusal, when set, refuses the compile (a probeError: a place
// of the agent's own refused); otherwise the refusal is the tree's answer, and other says the place is another
// account's, which this user may still search when searchable, so a name inside it opens by its name.
type denial struct {
	refusal           error
	other, searchable bool
}

// refused classifies the permission refusal err (EACCES, EPERM) that op met at path, whose last name it asked need of.
// It walks path again name by name (ResolveUnixPlace, each name read from its folder with ReadPlaceLink), the last
// name not followed for an op that does not follow it (needName): the first read that is refused names the folder that
// refused its search; with none, a listing's or a read's refusal is the last name's own, its read. One lstat of that
// place then decides. Another account's place is the tree's answer, unless a FUSE or network mount shows its owner as
// one it shows for an owner it cannot map (unmapped), or the compile runs as another uid and the place's other bits, or
// its group's where its group is one of the agent's (agentsGroup), give what was refused (a server with root_squash
// judges root by the bits for others), each of which refuses the compile. One of the agent's refuses the compile, locked, where the compile runs as another uid (a root tier),
// whatever its bits say, and where its mode takes the owner's bit away: only the agent or root can give it back, the
// same way at every compile until then. A place whose lstat such a compile is refused too (a FUSE mount's root)
// refuses it the same way, its owner unread, the place a probe itself looked at included when no folder on the way
// refused. One whose mode gives the bit is the tree's too, a security module's refusal the agent cannot change. A kept answer holds only where the place and
// every link the second walk followed are older than the compile (changedOnTheWay): what the second walk reads after
// the refusal need not be what refused. Every other answer refuses the compile with the advice to compile again
// (unpinned): no refusal met on the second walk, a walk past the names or links compile follows, a folder that became
// a link or a place gone between the looks; a read of that walk the machine failed is the machine's. The walk is made
// only on a refusal, so no look at an ordinary tree costs more.
func (a *access) refused(op, path string, err error, need lastNeed) denial {
	if a == nil {
		return denial{}
	}
	// upFrom is the first folder the second walk leaves by "..", whose search it does not ask: the unpinned text names it.
	var upFrom string
	unpinned := func(changed, as string) denial {
		return denial{refusal: &probeError{op: op, path: path, err: err, unpinned: true, changed: changed, changedAs: as, upFrom: upFrom}}
	}
	walked := path
	if !filepath.IsAbs(walked) {
		wd, werr := os.Getwd()
		if werr != nil {
			return denial{refusal: &probeError{op: "getcwd", path: path, err: werr}}
		}
		walked = wd + "/" + path
	}
	// An op that does not follow its last name asks of the walk only the search of that name's folder: the second walk
	// follows every name before it and reads that one from its folder, never where it leads. A last name of "." or
	// "..", or a final slash, is followed by every op.
	walk, last := walked, ""
	if dir, name, ok := splitAsWalked(walked); need == needName && ok && !strings.HasSuffix(walked, "/") {
		walk, last = dir, name
	}
	var stop error
	var stopAt string
	var links []string
	at, placed := resolveUnixPlace(walk, func(name string) (string, error) {
		t, rerr := ReadPlaceLink(name)
		switch {
		case rerr == nil:
			links = append(links, name)
		case !namesNoLink(rerr):
			stop, stopAt = rerr, name
		}
		return t, rerr
	}, func(dir string) {
		if upFrom == "" {
			upFrom = dir
		}
	})
	if placed && last != "" {
		at = strings.TrimSuffix(at, "/") + "/" + last
		if _, rerr := ReadPlaceLink(at); rerr != nil && !namesNoLink(rerr) {
			stop, stopAt = rerr, at
		}
	}
	place, bit := at, uint32(unix.S_IRUSR)
	switch {
	case stop != nil && permission(stop) && !folderOpen(stop):
		place, bit = filepath.Dir(stopAt), unix.S_IXUSR
	case stop != nil && (permission(stop) || errors.Is(stop, unix.ELOOP)):
		return unpinned("", "") // a folder's open refused, or a folder the walk kept became a link (ReadPlaceLink)
	case stop != nil:
		return denial{refusal: &probeError{op: "readlink", path: stopAt, err: stop}}
	case !placed:
		return unpinned("", "")
	case need == needWay, need == needName:
		// No folder on the way refused, so what refused is the look at the place itself, which a FUSE mount without
		// allow_root refuses at its root to every uid but its mounter's: at a root tier that is the cause notOwner names.
		var st unix.Stat_t
		if a.euid != a.agent && permission(retrying(func() error { return sysLstat(at, &st) })) {
			return denial{refusal: &probeError{op: op, path: path, err: err, locked: at, notOwner: true, ownerUnread: true}}
		}
		return unpinned("", "")
	}
	folder := bit == unix.S_IXUSR || need == needList
	var st unix.Stat_t
	if lerr := retrying(func() error { return sysLstat(place, &st) }); lerr != nil {
		switch {
		case permission(lerr) && a.euid != a.agent:
			// A FUSE mount without allow_root refuses the look at its own root to every uid but its mounter's: the owner
			// is unknown, and the cause is the one notOwner names.
			return denial{refusal: &probeError{op: op, path: path, err: err, locked: place, lockedFile: !folder, notOwner: true, ownerUnread: true}}
		case permission(lerr) || errors.Is(lerr, unix.ENOENT) || errors.Is(lerr, unix.ENOTDIR):
			return unpinned("", "")
		}
		return denial{refusal: &probeError{op: "lstat", path: place, err: lerr}}
	}
	if typ := st.Mode & unix.S_IFMT; (folder && typ != unix.S_IFDIR) || (!folder && typ != unix.S_IFREG) {
		return unpinned("", "")
	}
	kind := "folder"
	if !folder {
		kind = "file"
	}
	if int64(st.Uid) != int64(a.owner) {
		if a.unmapped(place, &st) {
			return denial{refusal: &probeError{op: op, path: path, err: err, unpinned: true, unmapped: place}}
		}
		if a.euid != a.agent && (st.Mode&(bit>>6) != 0 || st.Mode&(bit>>3) != 0 && a.agentsGroup(st.Gid)) {
			// A server that judges the compile's uid as another account (root_squash) refuses it by the bits for others,
			// while the agent may pass by those, or by the group's bits where the place's group is one of its own:
			// compile cannot see what the agent may reach.
			return denial{refusal: &probeError{op: op, path: path, err: err, locked: place, lockedFile: !folder, notOwner: true, othersIn: true}}
		}
		if changed, as := a.changedOnTheWay(place, &st, links, "another account's "+kind); changed != "" {
			return unpinned(changed, as)
		}
		return denial{other: true, searchable: folder && searchable(place)}
	}
	locked := &probeError{op: op, path: path, err: err, locked: place, lockedFile: !folder}
	if a.euid != a.agent {
		// The owner's bits decide only a walk that runs as the owner: a server that judges root as another account
		// (an export with root_squash, a FUSE mount without allow_root) refuses a root tier's walk by the bits for others,
		// and the agent can change those too.
		locked.notOwner = true
		return denial{refusal: locked}
	}
	if st.Mode&bit == 0 {
		return denial{refusal: locked}
	}
	if changed, as := a.changedOnTheWay(place, &st, links, "a "+kind+" of this user's whose mode lets its owner in"); changed != "" {
		return unpinned(changed, as)
	}
	return denial{}
}

// changedOnTheWay is what changed while the compile ran (a ctime at or after a.since) of place, whose lstat is st, and
// of the links the second walk followed, with what it is (as, for place): a folder renamed into the place, a link
// re-pointed and a mode changed all stamp a new ctime, so a refusal the tree answers is the tree's at the first look
// only where none did. "" when none did; a link that can no longer be looked at counts as changed.
func (a *access) changedOnTheWay(place string, st *unix.Stat_t, links []string, as string) (changed, what string) {
	if !before(st.Ctim, a.since) {
		return place, as
	}
	for _, l := range links {
		var lst unix.Stat_t
		if retrying(func() error { return sysLstat(l, &lst) }) != nil || !before(lst.Ctim, a.since) {
			return l, "a link on the way"
		}
	}
	return "", ""
}

// unmapped reports whether st, the lstat of place, shows as its owner one of the uids a mount shows for an owner it
// cannot map (accessUnmappedUIDs) on a file system whose owners are its server's (not rootOnlyFS: FUSE, a network file
// system). Such a mount shows that uid for every owner it cannot map (NFSv4 whose idmap domains differ) while its
// server checks the real one, who may be the agent, so compile cannot tell another account's place from the agent's
// there. A statfs that fails tells nothing, and counts as such a file system.
func (a *access) unmapped(place string, st *unix.Stat_t) bool {
	if !a.unmappedRead {
		a.unmappedUIDs, a.unmappedRead = accessUnmappedUIDs(), true
	}
	if !slices.Contains(a.unmappedUIDs, int64(st.Uid)) {
		return false
	}
	var sfs unix.Statfs_t
	return accessStatfs(place, &sfs) != nil || !rootOnlyFS(int64(sfs.Type)) //nolint:unconvert // int32 on some platforms
}

// before reports whether t is earlier than u.
func before(t, u unix.Timespec) bool {
	return t.Sec < u.Sec || (t.Sec == u.Sec && t.Nsec < u.Nsec)
}

// failure is err as the probeError of op on path when it is not the path's own answer (pathAnswer): the machine's, a
// permission refusal of the agent's or one no place explains (refused), or an answer a second look does not give
// (answerHolds); nil when there is none or it is the path's. An EPERM no mode of the agent's explains is a security
// module's, which is the machine's. An lstat and a readlink look at the last name itself (needName); every other op
// follows it.
func (a *access) failure(op, path string, err error) error {
	need := needWay
	if op == "lstat" || op == "readlink" {
		need = needName
	}
	return a.failureOf(op, path, err, need)
}

// failureOf is failure for an op whose last name asks need.
func (a *access) failureOf(op, path string, err error, need lastNeed) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EACCES):
		return a.refused(op, path, err, need).refusal
	case errors.Is(err, unix.EPERM):
		var pe *probeError
		if d := a.refused(op, path, err, need); errors.As(d.refusal, &pe) && pe.locked != "" {
			return d.refusal
		}
	case pathAnswer(err):
		if a.answerHolds(path, err, need) {
			return nil
		}
		return &probeError{op: op, path: path, err: err, unconfirmed: true}
	}
	return &probeError{op: op, path: path, err: err}
}

// answerHolds reports whether err, a path's own answer that drops what lies at or beyond path (ENOTDIR, ELOOP,
// ENAMETOOLONG), is the answer a second look at path gets: an O_PATH openat2 of the same walk, its last name followed or
// not as need asks, so a call the first look did not make. A file in the way, a loop and a name too long answer every
// look alike; where the second look answers otherwise the tree changed between the two looks, or a file system or a
// security module answered the first alone, and the answer is not the tree's. A second look openat2 refuses (ENOSYS or
// EPERM: a kernel before 5.6, a seccomp filter without it) tells nothing, and the answer holds. ENOENT is not looked at
// again: a name not there is held by its name. Outside a compile every answer holds.
func (a *access) answerHolds(path string, err error, need lastNeed) bool {
	var errno unix.Errno
	if a == nil || !errors.As(err, &errno) || (errno != unix.ENOTDIR && errno != unix.ELOOP && errno != unix.ENAMETOOLONG) {
		return true
	}
	var flags uint64
	switch need {
	case needWay, needRead: // the last name is followed
	case needName:
		flags = unix.O_NOFOLLOW
	case needList:
		flags = unix.O_NOFOLLOW | unix.O_DIRECTORY
	}
	var eintr retryEINTR
	again := walking(func() error { return openResolving(path, flags, 0, &eintr, func(int) {}) })
	return errors.Is(again, errno) || errors.Is(again, unix.ENOSYS) || errors.Is(again, unix.EPERM)
}

// owns reports whether uid is the agent's; outside a compile, the uid this process walks as.
func (a *access) owns(uid uint32) bool {
	if a == nil {
		return int64(uid) == int64(os.Geteuid())
	}
	return int64(uid) == int64(a.owner)
}

// permission reports whether err is a permission refusal: EACCES, or EPERM.
func permission(err error) bool {
	return errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)
}

// folderOpen reports whether err is ReadPlaceLink's open of a name's folder, not its read of the name: that open
// asks a search of the folders above the one it opens, which the walk's earlier reads passed, so its refusal names no
// folder.
func folderOpen(err error) bool {
	var pe *fs.PathError
	return errors.As(err, &pe) && pe.Op == "openat2"
}

// searchable reports whether this process may search the folder dir: a walk of dir/. asks it.
func searchable(dir string) bool {
	_, err := statMode(dir+"/.", true)
	return err == nil
}
