// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// liveHeap is the heap still reachable after a collection.
func liveHeap() int64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.HeapAlloc)
}

// measuringSyscalls counts the path rules instead of logging them, so what it keeps does not grow with them, and takes
// the largest descriptor number a rule went in through and, every thousand rules, the live heap.
type measuringSyscalls struct {
	landlockSyscalls
	rules, highest int
	heap           int64
}

func (s *measuringSyscalls) AddPathRule(_ int, attr *unix.LandlockPathBeneathAttr, _ int) error {
	s.rules++
	s.highest = max(s.highest, int(attr.Parent_fd))
	if s.rules%1000 == 0 {
		s.heap = max(s.heap, liveHeap())
	}
	return nil
}

// withFSType has the mount table give every mount this file system type.
func withFSType(t *testing.T, fsType string) {
	t.Helper()
	prev := fsTypeOf
	fsTypeOf = func(uint64) string { return fsType }
	t.Cleanup(func() { fsTypeOf = prev })
}

// TestAWideFolderCostsTheLauncherLittle prepares a deny_read whose folder holds 20,000 other names. While the ruleset
// is built and afterwards the launcher keeps the Snapshot's identity of each inode, 16 bytes, and no name, no path and
// no descriptor of any. It kept a descriptor and about 350 bytes for each, for as long as the run lived: a ledger
// beneath a folder of 69,204 names cost it 24 MB. The numbers are live heap after a collection and descriptor numbers,
// so neither the machine's load nor the collector's timing moves them, and they count every name listed, those of the
// folders above the test's own included. On an overlayfs the names are kept too: a copy-up may renumber a file
// (snapshotLevel.listed).
func TestAWideFolderCostsTheLauncherLittle(t *testing.T) {
	t.Run("ext4", func(t *testing.T) {
		withFSType(t, "ext4")
		wideFolderCosts(t, 24, 40) // an identity, and the room an append leaves while the list grows
	})
	t.Run("overlayfs", func(t *testing.T) {
		withFSType(t, "overlay")
		wideFolderCosts(t, 72, 120)
	})
}

// wideFolderCosts is the test under one file system: at most perName bytes a name kept, and building while it is built.
func wideFolderCosts(t *testing.T, perName, building int64) {
	const n = 20000
	root := tempDir(t)
	lvl := filepath.Join(root, "lvl")
	if err := os.MkdirAll(filepath.Join(lvl, "secret"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := os.WriteFile(filepath.Join(lvl, fmt.Sprintf("sibling-%05d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sc := &measuringSyscalls{landlockSyscalls: &fakeSyscalls{abi: 7}}
	rt := denyTable([]string{filepath.Join(lvl, "secret")})
	fds, before := openFDs(t), liveHeap()
	h, err := New(Options{syscalls: sc}).Prepare(context.Background(), rt, Run{})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	kept := liveHeap() - before
	runtime.KeepAlive(rt)
	if sc.rules < n+1 {
		t.Fatalf("%d rules for %d siblings and their ancestors", sc.rules, n)
	}
	names := int64(sc.rules)
	if bound := names*perName + 128<<10; kept > bound {
		t.Errorf("the prepared Handle keeps %d bytes for %d names (%d each), want at most %d", kept, names, kept/names, bound)
	}
	if peak, bound := sc.heap-before, names*building+512<<10; peak > bound {
		t.Errorf("the build held %d bytes for %d names (%d each), want at most %d", peak, names, peak/names, bound)
	}
	if got, want := openFDs(t)-fds, len(h.fds.open)+1; got != want {
		t.Errorf("%d descriptors open after Prepare, want %d (the entries held and the ruleset)", got, want)
	}
	// The numbers in use are the lowest free ones: what was open, what the plan holds, the ruleset, the listing and the
	// one sibling being ruled.
	if limit := fds + len(h.fds.open) + 16; sc.highest > limit {
		t.Errorf("a rule went in through descriptor %d, want none past %d: the siblings are held together", sc.highest, limit)
	}
	t.Logf("%d names: %d bytes kept, %d at the build's peak, highest descriptor %d", names, kept, sc.heap-before, sc.highest)
}

// TestListDirHandsOverEveryNameOnce: a directory larger than one batch is read to its end, each name once, and the
// callback's error ends the listing.
func TestListDirHandsOverEveryNameOnce(t *testing.T) {
	root := tempDir(t)
	var want []string
	for i := range 3*listBatch + 1 {
		want = append(want, fmt.Sprintf("n%05d", i))
	}
	mkTree(t, root, want...)
	fd, err := unix.Open(root, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	var got []string
	if err := listDir(fd, root, 0, func(name string) error { got = append(got, name); return nil }); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%d names, want the %d of the directory once each", len(got), len(want))
	}
	calls := 0
	if err := listDir(fd, root, 0, func(string) error { calls++; return unix.EIO }); err != unix.EIO || calls != 1 {
		t.Errorf("a refused name: %v after %d calls, want its own error after one", err, calls)
	}
}

// TestSiblingsAnswerTheSnapshotByIdentity: with no descriptor of a sibling held, the Snapshot answers for a name listed
// at launch (granted: not refused) and for one made after it (no rule: refused). It keeps names only at a level whose
// file system may renumber a file: there a listed file under a new inode is a doubt, left to the kernel.
func TestSiblingsAnswerTheSnapshotByIdentity(t *testing.T) {
	for _, renumbers := range []bool{false, true} {
		t.Run(fmt.Sprintf("renumbers=%v", renumbers), func(t *testing.T) {
			withFSType(t, map[bool]string{false: "ext4", true: "overlay"}[renumbers])
			root := tempDir(t)
			mkTree(t, root, "lvl/secret/key", "lvl/pub/note", "lvl/readme", "lvl/replaced")
			lvl := filepath.Join(root, "lvl")
			h := prepareKeeping(t, 7, denyTable([]string{filepath.Join(lvl, "secret")}))
			for _, e := range h.fds.open {
				if e.Kind == kindDenySibling && filepath.Dir(e.Path) == lvl {
					t.Errorf("a sibling is held after its rule: %+v", e)
				}
			}
			listed := h.snapshot.levels[lvl].listed
			if want := []string{"pub", "readme", "replaced"}; renumbers && !slices.Equal(listed, want) || !renumbers && len(listed) != 0 {
				t.Errorf("names kept: %q", listed)
			}
			h.snapshot.renumbers = func(string) bool { return renumbers }
			mkTree(t, root, "lvl/later/note", "lvl/new")
			// A rename, so the old inode is alive while the new one is made and cannot lend it its number.
			if err := os.Rename(filepath.Join(lvl, "new"), filepath.Join(lvl, "replaced")); err != nil {
				t.Fatal(err)
			}
			refuses := h.DenyReadSnapshot()
			for rel, want := range map[string]bool{"readme": false, "pub/note": false, "later/note": true, "replaced": !renumbers} {
				if got := refuses(filepath.Join(lvl, rel)); got != want {
					t.Errorf("Refuses(%s) = %v, want %v", rel, got, want)
				}
			}
		})
	}
}

// TestASiblingThatIsAMountStaysHeld: "/" is above every target, and /proc is another file system mounted in it on every
// Linux. The run holds each such name of "/", so the file system cannot be unmounted under it and mounted again without
// its rules (ADR 0025 (5)), and it holds none of the names on the root file system itself. The mount table says which
// is which, not the code under test.
func TestASiblingThatIsAMountStaysHeld(t *testing.T) {
	withFSType(t, "ext4")
	root := tempDir(t)
	mkTree(t, root, "secret", "beside")
	devs := map[string]string{} // the device of each mount at "/" or a name of it
	table, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(table)), "\n") {
		if f := strings.Fields(line); len(f) > 4 && filepath.Dir(f[4]) == "/" {
			devs[f[4]] = f[2]
		}
	}
	if devs["/proc"] == "" || devs["/proc"] == devs["/"] {
		t.Fatalf("/proc is no mount of its own in %q", devs)
	}
	h, _ := prepare(t, 7, denyTable([]string{filepath.Join(root, "secret")}))
	held := map[string]bool{}
	for _, e := range h.fds.open {
		if e.Kind != kindDenySibling {
			continue
		}
		held[e.Path] = true
		if filepath.Dir(e.Path) == "/" && (devs[e.Path] == "" || devs[e.Path] == devs["/"]) {
			t.Errorf("%s is held and is no other file system mounted in /", e.Path)
		}
		if e.Access&accessReadFile == 0 || h.fds.ownsEntry(&e) != nil {
			t.Errorf("%+v: want a live descriptor and a rule that reads", e)
		}
	}
	if !held["/proc"] {
		t.Error("the run does not hold /proc, a file system mounted beside the folders above the target")
	}
	if held[filepath.Join(root, "beside")] {
		t.Error("the run holds a name on its folder's own file system")
	}
	if h.DenyReadSnapshot()("/proc/self/status") {
		t.Error("the Snapshot refuses a read beneath a held mount the ruleset grants")
	}
}

// TestMountedAtAsksTheMountNotTheDevice: a btrfs subvolume, and a file of an overlayfs with layers on several file
// systems, have a device of their own on the directory's own mount. They are no mounts, and a folder of such files
// costs no descriptors. Where the kernel does not name the mount, another device counts as one.
func TestMountedAtAsksTheMountNotTheDevice(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "file")
	open := func(path string) (int, unix.Stat_t) {
		fd, st, err := openAt(unix.AT_FDCWD, path, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd, st
	}
	dirFD, dirStat := open(root)
	fileFD, fileStat := open(filepath.Join(root, "file"))
	procFD, procStat := open("/proc")
	mount := mountOf(dirFD)
	if mount == 0 {
		t.Fatal("statx names no mount on a kernel with Landlock (5.13 or later)")
	}
	ownDevice := fileStat
	ownDevice.Dev++
	for _, tc := range []struct {
		name  string
		mount uint64
		fd    int
		st    unix.Stat_t
		want  bool
	}{
		{"a file of the directory", mount, fileFD, fileStat, false},
		{"a file with a device of its own on the directory's mount", mount, fileFD, ownDevice, false},
		{"another file system", mount, procFD, procStat, true},
		{"another device, the directory's mount not known", 0, fileFD, ownDevice, true},
		{"another device, the sibling's mount not known", mount, -1, ownDevice, true},
		{"another device, neither mount known", 0, -1, ownDevice, true},
	} {
		d := listedDir{fd: dirFD, path: root, dev: dirStat.Dev, mount: tc.mount}
		if got := d.mountedAt(tc.fd, &tc.st); got != tc.want {
			t.Errorf("%s: mountedAt = %v, want %v", tc.name, got, tc.want)
		}
	}
	// The type is the mount table's word: statfs passes on what a 9p server says of its own disk.
	if got := fsTypeOf(mountOf(procFD)); got != "proc" {
		t.Errorf("fsTypeOf the mount of /proc = %q", got)
	}
	if got := fsTypeOf(0); got != "" {
		t.Errorf("fsTypeOf no mount = %q", got)
	}
}

// TestASiblingWhoseRuleNeedsItsDescriptorStaysHeld: on a file system that makes a new inode when it looks a name up
// again, the run holds the descriptor that keeps the name's inode. On 9p, and on any type not measured, that is every
// sibling; on an overlayfs a file with several links; on the rest none. Each is granted either way.
func TestASiblingWhoseRuleNeedsItsDescriptorStaysHeld(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "lvl/secret/key", "lvl/folder/note", "lvl/one", "lvl/two")
	lvl := filepath.Join(root, "lvl")
	if err := os.Link(filepath.Join(lvl, "two"), filepath.Join(lvl, "folder", "two")); err != nil { // no listed name of its own
		t.Fatal(err)
	}
	all := []string{"folder", "one", "two"}
	for _, tc := range []struct {
		fsType string
		held   []string
	}{
		{"ext4", nil}, {"xfs", nil}, {"btrfs", nil}, {"tmpfs", nil}, {"ramfs", nil}, {"rootfs", nil},
		{"overlay", []string{"two"}},
		{"9p", all}, {"nfs4", all}, {"fuse.sshfs", all}, {"", all},
	} {
		t.Run("type="+tc.fsType, func(t *testing.T) {
			withFSType(t, tc.fsType)
			h, _ := prepare(t, 7, denyTable([]string{filepath.Join(lvl, "secret")}))
			var held []string
			for _, e := range h.fds.open {
				if e.Kind == kindDenySibling && filepath.Dir(e.Path) == lvl {
					held = append(held, filepath.Base(e.Path))
				}
			}
			slices.Sort(held)
			if !slices.Equal(held, tc.held) {
				t.Errorf("held %q, want %q", held, tc.held)
			}
			for _, name := range all {
				if e, ok := h.entry(filepath.Join(lvl, name)); !ok || e.Access&accessReadFile == 0 {
					t.Errorf("%s = %+v, %v; want a rule that reads", name, e, ok)
				}
				if h.DenyReadSnapshot()(filepath.Join(lvl, name)) {
					t.Errorf("the Snapshot refuses %s", name)
				}
			}
		})
	}
}

// TestEachNameOfALinkedFileHasItsOwnRule: an overlayfs without an index, and 9p, make an inode for each name of a file,
// all with one device and inode number. The numbers say the name is held already, and a rule through another name does
// not reach it, so each name beside the target keeps a descriptor and gets a rule. A name of the target itself still
// gets nothing (I11).
func TestEachNameOfALinkedFileHasItsOwnRule(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "lvl/secret", "lvl/two")
	lvl := filepath.Join(root, "lvl")
	for name, of := range map[string]string{"two.again": "two", "two.more": "two", "alias": "secret"} {
		if err := os.Link(filepath.Join(lvl, of), filepath.Join(lvl, name)); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"two", "two.again", "two.more"}
	for _, fsType := range []string{"overlay", "9p"} {
		t.Run(fsType, func(t *testing.T) {
			withFSType(t, fsType)
			h, fake := prepare(t, 7, denyTable([]string{filepath.Join(lvl, "secret")}))
			rules := 0
			for _, c := range fake.paths {
				if filepath.Dir(c.Path) == lvl {
					rules++
				}
				if name := filepath.Base(c.Path); name == "alias" || name == "secret" {
					t.Errorf("a rule on the target's own inode through %q, access %#x", name, c.Access)
				}
			}
			if rules != len(names) {
				t.Errorf("%d rules for the three names of the file", rules)
			}
			held := map[int]bool{}
			for _, name := range names {
				fd, ok := h.PlaneHeld(filepath.Join(lvl, name))
				if !ok {
					t.Errorf("no descriptor held for %s", name)
				}
				held[fd] = true
				if h.DenyReadSnapshot()(filepath.Join(lvl, name)) {
					t.Errorf("the Snapshot refuses %s", name)
				}
			}
			if len(held) != len(names) {
				t.Errorf("the three names are held by %d descriptors", len(held))
			}
			if !h.DenyReadSnapshot()(filepath.Join(lvl, "alias")) {
				t.Error("the Snapshot allows the target's other name, which has no rule")
			}
		})
	}
}

// TestASiblingALaterStageHoldsKeepsBothRules: the run directory (an implicit entry, held for identity alone, R8) beside
// a target is a sibling too. It has the sibling's rule and the later stage's own descriptor; an exec grant there gets a
// second rule on the same inode, which the kernel unions with the first.
func TestASiblingALaterStageHoldsKeepsBothRules(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "lvl/secret/key", "lvl/run/")
	runDir, tool := filepath.Join(root, "lvl", "run"), filepath.Join(root, "lvl", "tool")
	staticELF(t, tool)
	rt := denyTable([]string{filepath.Join(root, "lvl", "secret")})
	rt.Exec = []agent.ExecRule{{Path: tool, Basename: "tool", Source: agent.ExecSourceCommand}}
	fake := &fakeSyscalls{abi: 7}
	h, err := New(Options{syscalls: fake}).Prepare(context.Background(), rt, Run{Dir: runDir})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	for path, want := range map[string]accessFS{runDir: readSet, tool: execAccess} {
		if fd, ok := h.PlaneHeld(path); !ok || fd < 0 {
			t.Errorf("no descriptor held for %s", path)
		}
		if e, ok := h.entry(path); !ok || e.Access != want {
			t.Errorf("%s = %+v, %v; want the rights %#x of its rules together", path, e, ok, want)
		}
		if h.DenyReadSnapshot()(path) {
			t.Errorf("the Snapshot refuses %s, which the ruleset grants", path)
		}
	}
	rules := map[string]int{}
	for _, c := range fake.paths {
		rules[c.Path]++
	}
	if rules[runDir] != 1 || rules[tool] != 2 {
		t.Errorf("%d rules on the run directory and %d on the program, want 1 and 2", rules[runDir], rules[tool])
	}
}
