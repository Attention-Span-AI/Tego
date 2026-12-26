// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"cmp"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Snapshot is the deny_read enumeration as Prepare froze it (R3, E28), kept so the supervisor can say what the kernel
// will answer for a read beneath an enumerated ancestor (ADR 0069). Landlock is an allow-list:
// a deny_read is built by granting every sibling of each ancestor of the target, as one listing at launch named them,
// and the ancestor itself READ_DIR only. A name made beside an ancestor after that listing (a directory a person
// creates in $HOME while a run's built-in ~/.ssh deny_read is in force, a file in the project's root beside ./secret/)
// is no sibling: Landlock refuses a read of any file beneath it for the rest of the run, while the decision core,
// which reasons on the contract's paths, answers allow. The snapshot never widens anything; it lets the record say
// what happened instead of allow.
//
// It holds no descriptor: the ancestors, and the identity of every inode the ruleset grants READ_FILE on, 16 bytes for
// each enumerated name, in a sorted slice. The ruleset's own references keep those inodes alive while the run's domain
// lives and their file system is mounted, and the launcher's descriptors keep it mounted: the ancestors', and that of
// each sibling another file system is mounted at (listedDir.mountedAt). So an identity in reads never names another
// file during the run. A name is kept only where a file system may
// renumber the file under it (snapshotLevel.listed). It is immutable after Prepare and safe for concurrent use.
type Snapshot struct {
	levels map[string]snapshotLevel // each enumerated ancestor
	reads  inodeSet                 // every inode a rule of which grants READ_FILE
	held   inodeSet                 // every held inode whose rule grants nothing to read
	lstat  func(path string, st *unix.Stat_t) error
	// renumbers reports whether the file system at a path may give a file a new inode number without replacing it
	// (an overlayfs copy-up, ADR 0010).
	renumbers func(path string) bool
}

// snapshotLevel is one enumerated ancestor.
type snapshotLevel struct {
	// listed is the names its listing at launch gave for objects of a file system that may renumber them, sorted: the
	// one case where Refuses asks for a name, not an identity. Empty on every other file system.
	listed []string
	// onPath is the names on the path to a target, which the enumeration did not grant and the decision core decides.
	onPath map[string]bool
}

// lists reports whether name was in the level's listing at launch, on a file system that may have renumbered it.
func (l snapshotLevel) lists(name string) bool {
	_, found := slices.BinarySearch(l.listed, name)
	return found
}

// inodeSet is a sorted set of identities.
type inodeSet []devIno

func compareDevIno(a, b devIno) int {
	if c := cmp.Compare(a.dev, b.dev); c != 0 {
		return c
	}
	return cmp.Compare(a.ino, b.ino)
}

func (s inodeSet) has(id devIno) bool {
	_, found := slices.BinarySearchFunc(s, id, compareDevIno)
	return found
}

// noteLevel records one enumerated ancestor, with the names it keeps sorted.
func (bd *builder) noteLevel(dir string, listed []string, onPath map[string]bool) {
	if bd.levels == nil {
		bd.levels = map[string]snapshotLevel{}
	}
	slices.Sort(listed)
	bd.levels[dir] = snapshotLevel{listed: listed, onPath: onPath}
}

// snapshot is the run's Snapshot once every stage has held and unioned its rights, nil when no ancestor was
// enumerated (nothing denied, or every target unenforced). A sibling a later stage holds too is in both sets where that
// stage's own rule reads nothing; reads is asked first, as the kernel unions the two rules.
func (bd *builder) snapshot() *Snapshot {
	if len(bd.levels) == 0 {
		return nil
	}
	reads := make(inodeSet, 0, len(bd.granted)+len(bd.fds.open))
	reads = append(reads, bd.granted...)
	var held inodeSet
	for i := range bd.fds.open {
		if e := &bd.fds.open[i]; e.Access&accessReadFile != 0 {
			reads = append(reads, e.id)
		} else {
			held = append(held, e.id)
		}
	}
	slices.SortFunc(reads, compareDevIno)
	slices.SortFunc(held, compareDevIno)
	return &Snapshot{levels: bd.levels, reads: slices.Compact(reads), held: held, lstat: lstatNoAutomount, renumbers: onOverlay}
}

// onOverlay reports whether path lies on an overlayfs, whose copy-up can renumber a non-directory (ADR 0010); a
// file system that cannot be asked counts as one.
func onOverlay(path string) bool {
	var fs unix.Statfs_t
	return unix.Statfs(path, &fs) != nil || fs.Type == unix.OVERLAYFS_SUPER_MAGIC
}

// lstatNoAutomount stats a path without following its final symlink or triggering an automount, so the question asked
// changes nothing it asks about.
func lstatNoAutomount(path string, st *unix.Stat_t) error {
	return unix.Fstatat(unix.AT_FDCWD, path, st, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
}

// DenyReadSnapshot is the run's Snapshot's Refuses, nil when the ruleset enumerated no ancestor.
func (h *Handle) DenyReadSnapshot() func(path string) bool {
	if h.snapshot == nil {
		return nil
	}
	return h.snapshot.Refuses
}

// DenyReadFrozen is the directories the run's deny_read enumeration listed once at launch (Snapshot.Frozen), nil when
// the ruleset enumerated no ancestor.
func (h *Handle) DenyReadFrozen() []string { return h.snapshot.Frozen() }

// Frozen is every ancestor the enumeration listed (R3 (3), E28), sorted, in a slice of its own: a name made directly in
// one of them after launch is no sibling the ruleset grants, so a read beneath it is refused until the run ends
// (GAPS A12). run_start.deny_read_frozen and the run's note name them. nil for a nil Snapshot.
func (s *Snapshot) Frozen() []string {
	if s == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(s.levels))
}

// Refuses reports whether the run's Landlock ruleset refuses a read open of the object at p, a resolved absolute path
// (no symlink on it) that the decision core allows, because p lies beneath an enumerated ancestor through a name that
// ancestor's listing did not grant. It answers as the kernel will, from the tree as it stands now: Landlock unions the
// rights of the rules on every inode from p up to the root, so p is readable when any inode on that chain is one the
// ruleset grants READ_FILE on, and a directory is listable beneath any ancestor (READ_DIR). It answers true only when
// it knows that no such inode lies on the chain and p is no directory; every doubt answers false, leaving the open
// to the kernel and its line to the decision core:
//
//   - p not beneath any enumerated ancestor, or beneath a target's name (the decision core decides those);
//   - a component that cannot be stat'ed, or one that is a symlink now (the tree moved since p was resolved);
//   - a non-directory named at launch whose inode the ruleset does not hold, on an overlayfs: a copy-up can renumber a
//     file (ADR 0010), which reads as the replacement it may also be. Elsewhere such a file is a replacement (an
//     editor's save by rename, a file deleted and made again), and the ruleset refuses it as a new name.
//
// The fast path is one fstatat: the name beneath the deepest ancestor, granted at launch. A rename keeps a granted
// sibling granted under its new name (Landlock's rule is on the inode), and a directory held as a write entry and moved
// into a new directory stays readable; both are found by identity, not by name.
func (s *Snapshot) Refuses(p string) bool {
	if s == nil || !strings.HasPrefix(p, "/") {
		return false
	}
	p = filepath.Clean(p)
	level, name := "", ""
	for cur := p; cur != "/"; cur = filepath.Dir(cur) {
		if _, ok := s.levels[filepath.Dir(cur)]; ok {
			level, name = filepath.Dir(cur), filepath.Base(cur)
			break
		}
	}
	if level == "" || s.levels[level].onPath[name] {
		return false
	}
	var st unix.Stat_t
	if s.lstat(filepath.Join(level, name), &st) != nil {
		return false
	}
	id := devIno{dev: st.Dev, ino: st.Ino}
	read := s.reads.has(id)
	if read || (!s.held.has(id) && s.levels[level].lists(name) && st.Mode&unix.S_IFMT != unix.S_IFDIR && s.renumbers(filepath.Join(level, name))) {
		return false
	}
	for cur := p; ; cur = filepath.Dir(cur) {
		if err := s.lstat(cur, &st); err != nil || st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return false
		}
		if (cur == p && st.Mode&unix.S_IFMT == unix.S_IFDIR) || s.reads.has(devIno{dev: st.Dev, ino: st.Ino}) {
			return false
		}
		if cur == "/" {
			return true
		}
	}
}

// LandlockDecidesTruncate reports whether the run's Landlock ruleset decides truncate(2): the probed ABI has the
// truncate right (ABI 3, kernel 6.2 or a backport). Below it the filter notifies every truncation the ruleset cannot
// refuse and the supervisor refuses them (supervisor.Options.LandlockTruncate); the same ABI picks the filter's arm, so
// the two cannot differ.
func (h *Handle) LandlockDecidesTruncate() bool { return h.abi >= minTruncateABI }
