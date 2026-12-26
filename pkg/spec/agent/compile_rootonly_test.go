// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// rootOnlyCase is one D16 fixture: a tego on an overlay whose layers are spelt as a NixOS test machine's initrd spelt
// them (/sysroot/nix/.ro-store, absent here), and a memory mount at cred (systemd's credentials folder for journald)
// whose root is /, so the absent spelling is guessed beneath it; the facts a test cannot make (root's folders, the
// refusal, the euid, the namespace, the capabilities) are stood in, as measured on NixOS 26.11 (round fourteen):
// /, /run and /run/credentials root 0755, the credentials folder root 0500 on tmpfs.
type rootOnlyCase struct {
	credType string // the credentials row's type; "" is tmpfs
	credMode uint32 // D's mode; 0 is 0500
	credUID  uint32 // D's owner
	groupW   string // an ancestor with group write
	beneath  bool   // another row mounted beneath D
	named    bool   // the options name the unreadable place itself (a fact, not a guess)
	euid     int
	nested   bool
	caps     uint64
	extra    string // added to the contract
	runtime  bool   // the runtime directory's tego folder is over D
	cred     string // D, relative to the fixture root; "" is run/credentials/systemd-journald.service
	// linkAt, fuseAt and fuseRowAt name a folder on the way (relative to the fixture root) that is a link, whose statfs
	// says FUSE, or that a mount row typed fuse.x holds; capsErr has the capabilities unreadable; closedAt names an
	// ancestor of D that only root can search (0700), where the walk's refusal then comes.
	linkAt, fuseAt, fuseRowAt, closedAt string
	capsErr                             bool
	// credGID is D's group (0: the test's own, which the caller is in); gids are more groups of the caller; acl puts a
	// POSIX ACL on D; tier pins the contract's tier.
	credGID uint32
	gids    []uint32
	acl     bool
	tier    string
	// The amendment's cases (another user's whole memory file system, ADR 0174 D16 B): mountAt is the guessing row's point
	// (relative to the fixture root; "" is D itself); uids are more uids of the caller (it holds 1000), agentUID the uid
	// the agent runs as (0 is 1000); aboveUID owns D's parent; twinAt adds a second row of D's file system there.
	mountAt  string
	uids     []uint32
	agentUID int
	aboveUID uint32
	twinAt   string
	writeAt  string // the contract's write entry, relative to the fixture root ("" is the project's out folder)
	// mountRoot is the root of the guessing row ("" is /), beneathType the type of the row beneath D (tmpfs when "").
	mountRoot, beneathType string
}

func (tc rootOnlyCase) compile(t *testing.T) (*RuleTable, []Diagnostic, error) {
	t.Helper()
	f := newFixture(t)
	rel := tc.cred
	if rel == "" {
		rel = "run/credentials/systemd-journald.service"
	}
	cred := filepath.Join(f.root, rel)
	mount := cred
	if tc.mountAt != "" {
		mount = filepath.Join(f.root, tc.mountAt)
	}
	merged := filepath.Join(f.root, "nix", "store")
	out := filepath.Join(f.project, "out")
	for _, d := range []string{filepath.Join(merged, "x-tego"), out, cred, mount} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(merged, "x-tego", "tego")
	f.file(exe, "tego", 0o755)
	lower := "/sysroot/nix/.ro-store"
	if tc.named {
		lower = filepath.Join(cred, "lower") // the options name a place under D: not a guess
	}
	credType := tc.credType
	if credType == "" {
		credType = "tmpfs"
	}
	mountRoot := "/"
	if tc.mountRoot != "" {
		mountRoot = tc.mountRoot
	}
	rows := []string{
		"2 1 0:40 / " + merged + " rw - overlay overlay rw,lowerdir=" + lower + ",upperdir=/sysroot/nix/.rw-store/upper,workdir=/sysroot/nix/.rw-store/work,uuid=on",
		"3 1 0:41 " + mountRoot + " " + mount + " ro,nosuid,nodev,noexec,relatime,nosymfollow - " + credType + " none ro,size=1024k,nr_inodes=1024,mode=700,noswap",
	}
	if tc.beneath {
		typ := "tmpfs"
		if tc.beneathType != "" {
			typ = tc.beneathType
		}
		rows = append(rows, "4 3 0:42 / "+filepath.Join(cred, "sub")+" rw - "+typ+" "+typ+" rw")
	}
	if tc.twinAt != "" {
		twin := filepath.Join(f.root, tc.twinAt)
		if err := os.MkdirAll(twin, 0o755); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, "6 1 0:41 / "+twin+" rw - tmpfs none rw")
	}
	if tc.fuseRowAt != "" {
		// The credentials row is then mounted on the FUSE row, as on a host whose /run were such a mount.
		rows = []string{rows[0], "5 1 0:43 / " + filepath.Join(f.root, tc.fuseRowAt) + " rw - fuse.x x rw", strings.Replace(rows[1], "3 1 ", "3 5 ", 1)}
	}
	closed := ""
	if tc.closedAt != "" {
		closed = filepath.Join(f.root, tc.closedAt)
	}
	prev := [...]any{layerStat, rootOnlyLstat, rootOnlyStatfs, rootOnlyEuid, rootOnlyInitialNS, rootOnlyCreds, rootOnlyACL, rootOnlyAgentUID}
	t.Cleanup(func() {
		layerStat, rootOnlyLstat, rootOnlyStatfs = prev[0].(func(string, *unix.Stat_t) error), prev[1].(func(string, *unix.Stat_t) error), prev[2].(func(string, *unix.Statfs_t) error)
		rootOnlyEuid, rootOnlyInitialNS, rootOnlyCreds = prev[3].(func() int), prev[4].(func() bool), prev[5].(func() (launcherCredsT, error))
		rootOnlyACL, rootOnlyAgentUID = prev[6].(func(string, *unix.Stat_t) error), prev[7].(func() int)
	})
	layerStat = func(p string, st *unix.Stat_t) error {
		if strings.HasPrefix(p, cred+"/") || closed != "" && strings.HasPrefix(p, closed+"/") {
			return unix.EACCES // only root can search cred
		}
		return unix.Stat(p, st)
	}
	rootOnlyLstat = func(p string, st *unix.Stat_t) error {
		if strings.HasPrefix(p, cred+"/") || closed != "" && strings.HasPrefix(p, closed+"/") {
			return unix.EACCES
		}
		if err := unix.Lstat(p, st); err != nil {
			return err
		}
		if isAncestorOrSelf(p, cred) {
			st.Uid, st.Mode = 0, st.Mode&^0o022
			if tc.aboveUID != 0 && p == filepath.Dir(cred) {
				st.Uid = tc.aboveUID
			}
			if tc.groupW != "" && p == filepath.Join(f.root, tc.groupW) {
				st.Mode |= 0o020
			}
			if tc.linkAt != "" && p == filepath.Join(f.root, tc.linkAt) {
				st.Mode = unix.S_IFLNK | 0o755 // not 0777, so only the link check can refuse it
			}
			if p == closed {
				st.Mode = unix.S_IFDIR | 0o700
			}
		}
		if p == cred {
			mode := tc.credMode
			if mode == 0 {
				mode = 0o500
			}
			st.Uid, st.Mode = tc.credUID, unix.S_IFDIR|mode
			if tc.credGID != 0 {
				st.Gid = tc.credGID
			}
		}
		return nil
	}
	rootOnlyStatfs = func(p string, s *unix.Statfs_t) error {
		s.Type = unix.TMPFS_MAGIC
		if tc.fuseAt != "" && p == filepath.Join(f.root, tc.fuseAt) {
			s.Type = unix.FUSE_SUPER_MAGIC
		}
		return nil
	}
	rootOnlyEuid = func() int { return tc.euid }
	rootOnlyInitialNS = func() bool { return !tc.nested }
	rootOnlyCreds = func() (launcherCredsT, error) {
		if tc.capsErr {
			return launcherCredsT{}, errors.New("unreadable")
		}
		return launcherCredsT{caps: tc.caps, gids: append([]uint32{uint32(os.Getgid())}, tc.gids...), uids: append([]uint32{1000}, tc.uids...)}, nil //nolint:gosec // a test's own gid
	}
	rootOnlyACL = func(p string, _ *unix.Stat_t) error {
		if tc.acl && p == cred {
			return errors.New("an access-control list is set on " + p)
		}
		return nil
	}
	rootOnlyAgentUID = func() int {
		if tc.agentUID != 0 {
			return tc.agentUID
		}
		return 1000
	}
	opts := []CompileOption{WithOwnBinaries(exe), fakeMountInfo(f, rows...)}
	if tc.runtime {
		opts = append(opts, WithRuntimeDir(filepath.Dir(filepath.Dir(cred))))
	}
	extra := tc.extraFor(cred)
	if tc.tier != "" {
		extra += "tier: " + tc.tier + "\n"
	}
	write := out
	if tc.writeAt != "" {
		write = filepath.Join(f.root, tc.writeAt)
	}
	return Compile(f.load(writeSection(write)+extra), f.machine, f.opts(opts...)...)
}

// extraFor is the case's extra contract text, with CRED standing for D.
func (tc rootOnlyCase) extraFor(cred string) string {
	return strings.ReplaceAll(tc.extra, "CRED", cred)
}

// TestGuessUnderRootOnlyMemoryMountIsAbsent is ADR 0174 D16 on the measured NixOS test machine's table: the guessed
// place inside journald's credentials tmpfs (root 0500) is taken as absent, the run compiles, rules check prints the
// note naming the place, the folder and the mount, and the table lists it for the start line.
func TestGuessUnderRootOnlyMemoryMountIsAbsent(t *testing.T) {
	for _, typ := range []string{"tmpfs", "ramfs"} {
		rt, ds, err := rootOnlyCase{credType: typ, euid: 1000}.compile(t)
		if err != nil {
			t.Fatalf("%s: refused: %v\n%s", typ, err, render(ds))
		}
		if len(rt.RootOnlyPlaces) == 0 || !strings.HasSuffix(rt.RootOnlyPlaces[0].Path, "systemd-journald.service/sysroot/nix/.ro-store") ||
			!strings.HasSuffix(rt.RootOnlyPlaces[0].Dir, "systemd-journald.service") || rt.RootOnlyPlaces[0].Mode != 0o500 || rt.RootOnlyPlaces[0].FSType != typ {
			t.Errorf("%s: places %+v", typ, rt.RootOnlyPlaces)
		}
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.Code == CodeOwnRootOnly && d.Informational() && strings.Contains(d.Message, "only root can search") && strings.Contains(d.Message, typ+" mounted at")
		}) {
			t.Errorf("%s: no note:\n%s", typ, render(ds))
		}
	}
}

// TestGuessUnderRootOnlyRefusals: every condition of ADR 0174 D16 that fails keeps today's refusal, naming the place
// that cannot be examined.
func TestGuessUnderRootOnlyRefusals(t *testing.T) {
	for name, tc := range map[string]rootOnlyCase{
		"B: the row is ext4 (udisks)":                {credType: "ext4", euid: 1000},
		"B: the row is fuse.x":                       {credType: "fuse.x", euid: 1000},
		"B: a row mounted beneath D":                 {beneath: true, euid: 1000},
		"D: D owned by the caller":                   {credUID: 1000, euid: 1000},
		"D: D 0510, its group may search":            {credMode: 0o510, euid: 1000},
		"D: D 0755 refused anyway (an LSM)":          {credMode: 0o755, euid: 1000},
		"C: an ancestor with group write":            {groupW: "run", euid: 1000},
		"A: a layer the options name":                {named: true, euid: 1000},
		"D: compile runs as root":                    {euid: 0},
		"E: a nested user namespace":                 {nested: true, euid: 1000},
		"F: setuid: true":                            {euid: 1000, extra: "setuid: true\n"},
		"F: CAP_DAC_READ_SEARCH permitted":           {euid: 1000, caps: 1 << 2},
		"F: CAP_DAC_OVERRIDE permitted":              {euid: 1000, caps: 1 << 1},
		"F: CAP_FOWNER permitted":                    {euid: 1000, caps: 1 << 3},
		"F: CAP_SYS_ADMIN permitted":                 {euid: 1000, caps: 1 << 21},
		"F: capabilities cannot be read":             {euid: 1000, capsErr: true},
		"C: a link on the way":                       {euid: 1000, linkAt: "run"},
		"C: a folder on the way on FUSE":             {euid: 1000, fuseAt: "run"},
		"C: a folder held by a fuse.x row":           {euid: 1000, fuseRowAt: "run"},
		"G: a write entry over D":                    {euid: 1000, cred: "project/out/credentials/journald"},
		"G: an ask entry inside D":                   {euid: 1000, extra: "  ask: [\"CRED/x\"]\n"},
		"G: the runtime directory's grant is over D": {euid: 1000, cred: "rt/tego/credentials", runtime: true},
	} {
		t.Run(name, func(t *testing.T) {
			_, ds, err := tc.compile(t)
			if err == nil || !hasR10Unseen(ds) {
				t.Fatalf("compiled:\n%s", render(ds))
			}
		})
	}
}

func hasR10Unseen(ds []Diagnostic) bool {
	return slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodeContradiction && strings.Contains(d.Message, "cannot be examined (permission denied)")
	})
}

// TestGuessUnderAClosedAncestor: when an ancestor of the credentials folder is the one only root can search, the walk's
// refusal comes there, and the place is recorded under that ancestor, not under the folder it never reached.
func TestGuessUnderAClosedAncestor(t *testing.T) {
	rt, ds, err := rootOnlyCase{euid: 1000, closedAt: "run/credentials"}.compile(t)
	if err != nil {
		t.Fatalf("refused: %v\n%s", err, render(ds))
	}
	if len(rt.RootOnlyPlaces) == 0 || !strings.HasSuffix(rt.RootOnlyPlaces[0].Dir, "/run/credentials") || rt.RootOnlyPlaces[0].Mode != 0o700 {
		t.Errorf("places %+v, want the folder only root can search, /run/credentials 0700", rt.RootOnlyPlaces)
	}
}

// TestGuessUnderAGroupFolderTheCallerIsNotIn is ADR 0174 D16's extension (2), measured as /run/keys (ramfs, root:keys
// 0750): D's group may search it, and the caller is not in that group, at the first tier: taken as absent, with the gid in
// the record. Refused when the caller is in the group, when D carries an ACL, and at a root tier.
func TestGuessUnderAGroupFolderTheCallerIsNotIn(t *testing.T) {
	const keys = 996
	rt, ds, err := rootOnlyCase{credType: "ramfs", credMode: 0o750, credGID: keys, euid: 1000, tier: "landlock", cred: "run/keys"}.compile(t)
	if err != nil {
		t.Fatalf("refused: %v\n%s", err, render(ds))
	}
	// One guess per layer spelling (lowerdir, upperdir, workdir), each under /run/keys.
	if len(rt.RootOnlyPlaces) == 0 {
		t.Fatal("no place")
	}
	for _, p := range rt.RootOnlyPlaces {
		if !strings.HasSuffix(p.Dir, "/run/keys") || p.GID == nil || *p.GID != keys || p.Mode != 0o750 {
			t.Errorf("place %s mode %#o gid %v", p.Dir, p.Mode, p.GID)
		}
	}
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodeOwnRootOnly && strings.Contains(d.Message, "this user is not in that group")
	}) {
		t.Errorf("no note naming the group:\n%s", render(ds))
	}
	for name, tc := range map[string]rootOnlyCase{
		"the caller is in the group": {credType: "ramfs", credMode: 0o750, credGID: keys, gids: []uint32{keys}, euid: 1000, tier: "landlock", cred: "run/keys"},
		"an ACL on the folder":       {credType: "ramfs", credMode: 0o750, credGID: keys, acl: true, euid: 1000, tier: "landlock", cred: "run/keys"},
		"an ACL on a 0500 folder":    {acl: true, euid: 1000},
		"a root tier":                {credType: "ramfs", credMode: 0o750, credGID: keys, euid: 1000, tier: "cgroup", cred: "run/keys"},
	} {
		if _, ds, err := tc.compile(t); err == nil || !hasR10Unseen(ds) {
			t.Errorf("%s: compiled:\n%s", name, render(ds))
		}
	}
}

// TestRootOnlyModeExplains is condition D as a table: the folder's owner, its other and group search bits, the
// caller's groups, an ACL, and the tier.
func TestRootOnlyModeExplains(t *testing.T) {
	st := func(uid, gid, mode uint32) *unix.Stat_t {
		return &unix.Stat_t{Uid: uid, Gid: gid, Mode: unix.S_IFDIR | mode}
	}
	me := launcherCredsT{gids: []uint32{100, 1000}}
	for _, tc := range []struct {
		name string
		st   *unix.Stat_t
		acl  error
		t1   bool
		gid  int64
		ok   bool
	}{
		{"0500 root", st(0, 0, 0o500), nil, true, -1, true},
		{"0700 root", st(0, 0, 0o700), nil, false, -1, true},
		{"0750 root:keys, not in keys, tier 1", st(0, 996, 0o750), nil, true, 996, true},
		{"0750 root:users, in users", st(0, 100, 0o750), nil, true, -1, false},
		{"0750 at a root tier", st(0, 996, 0o750), nil, false, -1, false},
		{"0751 others may search", st(0, 996, 0o751), nil, true, -1, false},
		{"0755", st(0, 0, 0o755), nil, true, -1, false},
		{"owned by the caller", st(1000, 1000, 0o500), nil, true, -1, false},
		{"an ACL", st(0, 0, 0o500), errors.New("it carries a POSIX ACL"), true, -1, false},
	} {
		gid, why := rootOnlyModeExplains(tc.st, me, tc.acl, tc.t1)
		if (why == "") != tc.ok || tc.ok && gid != tc.gid {
			t.Errorf("%s: gid %d, why %q", tc.name, gid, why)
		}
	}
}

// TestRootOnlyRowType is condition B's type test as a table.
func TestRootOnlyRowType(t *testing.T) {
	for typ, want := range map[string]bool{"tmpfs": true, "ramfs": true, "ext4": false, "hugetlbfs": false, "devtmpfs": false, "fuse.x": false, "overlay": false, "tracefs": false} {
		if rootOnlyRowType(typ) != want {
			t.Errorf("%s: want %v", typ, want)
		}
	}
}

// TestParseLauncherCreds reads the capability sets and every group from a status file, and refuses one that lacks them.
func TestParseLauncherCreds(t *testing.T) {
	c, err := parseLauncherCreds("Name:\ttego\nUid:\t1000\t1000\t1001\t1000\nGid:\t100\t100\t100\t100\nGroups:\t27 996 \nCapPrm:\t0000000000000000\nCapEff:\t0000000000000004\nCapAmb:\t0000000000000000\n")
	if err != nil || c.caps != 4 || !slices.Contains(c.gids, 996) || !slices.Contains(c.gids, 100) || !slices.Equal(c.uids, []uint32{1000, 1000, 1001, 1000}) {
		t.Errorf("%+v, %v", c, err)
	}
	if _, err := parseLauncherCreds("CapPrm:\t0\nCapEff:\t0\n"); err == nil {
		t.Error("a status with no CapAmb and no Gid was read")
	}
	if _, err := parseLauncherCreds("Gid:\t100\t100\t100\t100\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n"); err == nil {
		t.Error("a status with no Uid was read")
	}
}

// TestParseLauncherCredsShape holds the Uid and Gid lines to the kernel's shape: once each, four decimal numbers.
// Anything else is an error, since a short list would skip the test against the launcher's uids.
func TestParseLauncherCredsShape(t *testing.T) {
	tail := "Groups:\t27\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n"
	const uid, gid = "Uid:\t1000\t1000\t1000\t1000\n", "Gid:\t100\t100\t100\t100\n"
	for _, tc := range []struct{ name, status string }{
		{"empty Uid line", "Uid:\t\n" + gid + tail},
		{"three Uid values", "Uid:\t1000\t1000\t1000\n" + gid + tail},
		{"five Uid values", "Uid:\t1000\t1000\t1000\t1000\t1000\n" + gid + tail},
		{"three Gid values", uid + "Gid:\t100\t100\t100\n" + tail},
		{"five Gid values", uid + "Gid:\t100\t100\t100\t100\t100\n" + tail},
		{"a Uid that is not a number", "Uid:\t1000\tx\t1000\t1000\n" + gid + tail},
		{"a Gid that is not a number", uid + "Gid:\t100\t100\t-1\t100\n" + tail},
		{"no Uid line", gid + tail},
		{"no Gid line", uid + tail},
		{"a repeated Uid line", uid + uid + gid + tail},
		{"a repeated Gid line", uid + gid + gid + tail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if c, err := parseLauncherCreds(tc.status); err == nil {
				t.Errorf("read as %+v", c)
			}
		})
	}
	if _, err := parseLauncherCreds(uid + gid + tail); err != nil {
		t.Errorf("a well-formed status was refused: %v", err)
	}
}

// TestRootOnlyOwnerNeedsTheRowItself: another user's folder is taken only when the row that holds it is the guessing row,
// by mount id; a second row with the same point text does not do.
func TestRootOnlyOwnerNeedsTheRowItself(t *testing.T) {
	st := &unix.Stat_t{Uid: 1001, Mode: unix.S_IFDIR | 0o700}
	creds := launcherCredsT{uids: []uint32{1000}}
	guess := mount{id: "3", point: "/run/user/1001", root: "/", fstype: "tmpfs"}
	if why := rootOnlyOwnerExplains(st, creds, 1000, nil, "/run/user/1001", guess, guess); why != "" {
		t.Errorf("the guessing row itself was refused: %s", why)
	}
	other := guess
	other.id = "7"
	if why := rootOnlyOwnerExplains(st, creds, 1000, nil, "/run/user/1001", guess, other); why == "" {
		t.Error("a second row of the same point text was taken as the guessing row")
	}
}

// TestKernelInterfaceTypesMakeNoGuess is the extension's (1) on the default NixOS test machine's 26 rows whose root is /
// (round sixteen, ev16/19): with nothing unmounted, the run compiles; no guess is made through tracefs, debugfs, bpf,
// pstore, proc, sysfs, cgroup2, securityfs, configfs, fusectl, mqueue or devpts, and the note names them; the guesses
// under the two credentials folders (tmpfs 0500) and /run/keys (ramfs 0750, root:keys) are listed; tmpfs, ramfs,
// hugetlbfs and devtmpfs rows are guessed through as before.
func TestKernelInterfaceTypesMakeNoGuess(t *testing.T) {
	rt, ds, err := stockTestMachine{}.compile(t)
	if err != nil {
		t.Fatalf("refused: %v\n%s", err, render(ds))
	}
	var got []string
	for _, p := range rt.RootOnlyPlaces {
		if d := p.Dir[strings.Index(p.Dir, "/run/"):]; !slices.Contains(got, d) {
			got = append(got, d)
		}
	}
	slices.Sort(got)
	if want := []string{"/run/credentials/getty@tty1.service", "/run/credentials/systemd-journald.service", "/run/keys"}; !slices.Equal(got, want) {
		t.Errorf("places %v, want %v", got, want)
	}
	note := ""
	for _, d := range ds {
		if d.Code == CodeOwnRootOnly && strings.Contains(d.Message, "were not made") {
			note = d.Message
		}
	}
	for _, ty := range []string{"tracefs", "debugfs", "bpf", "pstore", "proc", "sysfs", "cgroup2", "securityfs", "configfs", "fusectl", "mqueue", "devpts"} {
		if !strings.Contains(note, "("+ty+")") {
			t.Errorf("the note does not name %s: %q", ty, note)
		}
	}
	for _, ty := range []string{"tmpfs", "ramfs", "hugetlbfs", "devtmpfs"} {
		if strings.Contains(note, "("+ty+")") {
			t.Errorf("a %s row was skipped: %q", ty, note)
		}
	}
}

// TestRootOnlyTwinRow is condition I: a second mount of /run/keys's ramfs at a folder a write entry covers (a bind into
// the project's write folder) keeps the refusal; a twin no entry reaches does not.
func TestRootOnlyTwinRow(t *testing.T) {
	if _, ds, err := (stockTestMachine{twinIn: "project/out/k"}).compile(t); err == nil || !strings.Contains(render(ds), "shows the same file system as") {
		t.Errorf("a bind of /run/keys into the write folder compiled:\n%s", render(ds))
	}
	if _, ds, err := (stockTestMachine{twinIn: "srv/k"}).compile(t); err != nil {
		t.Errorf("a twin no entry reaches refused: %v\n%s", err, render(ds))
	}
}

// TestRootOnlyTwinRowInAUserProject: the project is the caller's own, as a real one is, and a bind of /run/keys sits in its
// write folder. The guess through the bind's row stops the walk at the project, which is no folder root owns, and the
// refusal then named that ("is not owned by root"), though the cause is the bind: another mount shows /run/keys's file
// system and a write entry reaches it.
func TestRootOnlyTwinRowInAUserProject(t *testing.T) {
	_, ds, err := (stockTestMachine{twinIn: "project/out/k", userProject: true}).compile(t)
	if err == nil {
		t.Fatalf("a bind of /run/keys into the write folder compiled:\n%s", render(ds))
	}
	text := render(ds)
	if !strings.Contains(text, "shows the same file system as") || !strings.Contains(text, "reaches it") || strings.Contains(text, "is not owned by root") {
		t.Errorf("the refusal does not name the bind as the cause:\n%s", text)
	}
}

// TestRootOnlyTwinRowKeepsAnotherWalkFault: when the walk stops for a reason that is real by itself (the project folder is
// writable by its group), the refusal names it and the bind both, so fixing the bind alone does not meet it again.
func TestRootOnlyTwinRowKeepsAnotherWalkFault(t *testing.T) {
	_, ds, err := (stockTestMachine{twinIn: "project/out/k", projectGroupW: true}).compile(t)
	text := render(ds)
	if err == nil || !strings.Contains(text, "is writable by its group or others; also ") || !strings.Contains(text, "shows the same file system as") {
		t.Errorf("the refusal does not name the walk's own fault and the bind:\n%s", text)
	}
}

// TestKernelTypeWriteEntryRefused: a write entry on a kernel interface mount is refused by R10's kernel-type rule, so no
// grant reaches the rows the extension makes no guess through.
func TestKernelTypeWriteEntryRefused(t *testing.T) {
	if _, ds, err := (stockTestMachine{write: "sys/fs/bpf"}).compile(t); err == nil || !strings.Contains(render(ds), "kernel control filesystem") {
		t.Errorf("a write entry on bpf compiled:\n%s", render(ds))
	}
}

// stockTestMachine is round sixteen's default test machine (ev16/19): the store an overlay whose layers are spelt as the
// first stage saw them, and the 26 rows whose root is /, each at its place under the fixture root, with the owners and
// modes measured; the guesses beneath folders only root (or keys) can search answer EACCES. twinIn adds a second mount of
// /run/keys's ramfs at that place; write sets the write entry (relative to the fixture root).
type stockTestMachine struct {
	twinIn, write string
	// userProject makes the project folder and everything in it the caller's (uid 1000), as a real project is, and the
	// twin mount show /run/keys's folder (root:keys 0750), as a bind of it does.
	userProject bool
	// projectGroupW makes the project folder root's but writable by its group: the walk then stops for that, not for the owner.
	projectGroupW bool
}

func (sm stockTestMachine) compile(t *testing.T) (*RuleTable, []Diagnostic, error) {
	t.Helper()
	f := newFixture(t)
	type row struct {
		point, typ string
		mode, gid  uint32
	}
	rows := []row{{"dev", "devtmpfs", 0o755, 0}, {"dev/hugepages", "hugetlbfs", 0o755, 0}, {"dev/mqueue", "mqueue", 0o1777, 0},
		{"dev/pts", "devpts", 0o755, 0}, {"dev/shm", "tmpfs", 0o1777, 0}, {"nix/.ro-store", "virtiofs", 0o1775, 0},
		{"nix/.rw-store", "tmpfs", 0o755, 0}, {"proc", "proc", 0o555, 0}, {"run", "tmpfs", 0o755, 0},
		{"run/credentials/getty@tty1.service", "tmpfs", 0o500, 0}, {"run/credentials/systemd-journald.service", "tmpfs", 0o500, 0},
		{"run/keys", "ramfs", 0o750, 996}, {"run/wrappers", "tmpfs", 0o755, 0}, {"sys", "sysfs", 0o555, 0},
		{"sys/fs/bpf", "bpf", 0o1700, 0}, {"sys/fs/cgroup", "cgroup2", 0o555, 0}, {"sys/fs/fuse/connections", "fusectl", 0o755, 0},
		{"sys/fs/pstore", "pstore", 0o750, 0}, {"sys/kernel/config", "configfs", 0o755, 0}, {"sys/kernel/debug", "debugfs", 0o700, 0},
		{"sys/kernel/security", "securityfs", 0o755, 0}, {"sys/kernel/tracing", "tracefs", 0o700, 0}}
	merged := filepath.Join(f.root, "nix", "store")
	out := filepath.Join(f.project, "out")
	for _, d := range []string{filepath.Join(merged, "x-tego"), out} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(merged, "x-tego", "tego")
	f.file(exe, "tego", 0o755)
	lines := []string{"2 1 0:34 / " + merged + " rw - overlay overlay rw,lowerdir=/sysroot/nix/.ro-store,upperdir=/sysroot/nix/.rw-store/upper,workdir=/sysroot/nix/.rw-store/work,uuid=on"}
	closed := map[string]row{}
	for i, r := range rows {
		p := filepath.Join(f.root, r.point)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		dev := "0:" + strconv.Itoa(40+i)
		parent := "1" // the nearest row above it, as the kernel's table gives each mount's parent
		for j := i - 1; j >= 0; j-- {
			if strings.HasPrefix(r.point, rows[j].point+"/") {
				parent = strconv.Itoa(10 + j)
				break
			}
		}
		lines = append(lines, strconv.Itoa(10+i)+" "+parent+" "+dev+" / "+p+" rw - "+r.typ+" none rw")
		if r.mode&0o001 == 0 {
			closed[p] = r
		}
		if sm.twinIn != "" && r.point == "run/keys" {
			tw := filepath.Join(f.root, sm.twinIn)
			if err := os.MkdirAll(tw, 0o755); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, "99 1 "+dev+" / "+tw+" rw - ramfs none rw")
			if sm.userProject || sm.projectGroupW {
				closed[tw] = r
			}
		}
	}
	under := func(p string) (row, string, bool) {
		for d, r := range closed {
			if strings.HasPrefix(p, d+"/") {
				return r, d, true
			}
		}
		return row{}, "", false
	}
	prev := [...]any{layerStat, rootOnlyLstat, rootOnlyStatfs, rootOnlyEuid, rootOnlyInitialNS, rootOnlyCreds, rootOnlyACL, rootOnlyAgentUID}
	t.Cleanup(func() {
		layerStat, rootOnlyLstat, rootOnlyStatfs = prev[0].(func(string, *unix.Stat_t) error), prev[1].(func(string, *unix.Stat_t) error), prev[2].(func(string, *unix.Statfs_t) error)
		rootOnlyEuid, rootOnlyInitialNS, rootOnlyCreds = prev[3].(func() int), prev[4].(func() bool), prev[5].(func() (launcherCredsT, error))
		rootOnlyACL, rootOnlyAgentUID = prev[6].(func(string, *unix.Stat_t) error), prev[7].(func() int)
	})
	layerStat = func(p string, st *unix.Stat_t) error {
		if _, _, ok := under(p); ok {
			return unix.EACCES
		}
		return unix.Stat(p, st)
	}
	rootOnlyLstat = func(p string, st *unix.Stat_t) error {
		if _, _, ok := under(p); ok {
			return unix.EACCES
		}
		if err := unix.Lstat(p, st); err != nil {
			return err
		}
		if isAncestorOrSelf(p, f.root) || strings.HasPrefix(p, f.root+"/") {
			st.Uid, st.Mode = 0, st.Mode&^0o022
		}
		if sm.projectGroupW && p == f.project {
			st.Mode |= 0o020
		}
		if sm.userProject && (p == f.project || strings.HasPrefix(p, f.project+"/")) {
			st.Uid = 1000
		}
		if r, ok := closed[p]; ok {
			st.Mode, st.Gid = unix.S_IFDIR|r.mode, r.gid
		}
		return nil
	}
	rootOnlyStatfs = func(_ string, s *unix.Statfs_t) error { s.Type = unix.TMPFS_MAGIC; return nil }
	rootOnlyEuid = func() int { return 1000 }
	rootOnlyInitialNS = func() bool { return true }
	rootOnlyCreds = func() (launcherCredsT, error) { return launcherCredsT{gids: []uint32{100}, uids: []uint32{1000}}, nil }
	rootOnlyACL = func(string, *unix.Stat_t) error { return nil }
	rootOnlyAgentUID = func() int { return 1000 }
	write := out
	if sm.write != "" {
		write = filepath.Join(f.root, sm.write)
	}
	return Compile(f.load(writeSection(write)+"tier: landlock\n"), f.machine, f.opts(WithOwnBinaries(exe), fakeMountInfo(f, lines...))...)
}

// TestRootOnlyRefusalsNameTheirCause (round eighteen): the refusal for an ACL on the folder and for another mount of the
// same file system each name their cause in a clause, not only "cannot be examined (permission denied)".
func TestRootOnlyRefusalsNameTheirCause(t *testing.T) {
	if _, ds, _ := (rootOnlyCase{acl: true, euid: 1000}).compile(t); !strings.Contains(render(ds), "an access-control list is set on") {
		t.Errorf("an ACL:\n%s", render(ds))
	}
	if _, ds, _ := (stockTestMachine{twinIn: "project/out/k"}).compile(t); !strings.Contains(render(ds), "shows the same file system as") ||
		!strings.Contains(render(ds), "reaches it") {
		t.Errorf("a twin mount:\n%s", render(ds))
	}
}

// anotherUsersRuntimeCase is the NixOS test machine with a writable store and a second user logged in: the guessed place
// falls in /run/user/1001, a tmpfs of its own under root's /, /run and /run/user, owned by that user, mode 0700.
func anotherUsersRuntimeCase(edit ...func(*rootOnlyCase)) rootOnlyCase {
	tc := rootOnlyCase{euid: 1000, cred: "run/user/1001", credUID: 1001, credMode: 0o700}
	for _, e := range edit {
		e(&tc)
	}
	return tc
}

// TestGuessUnderAnotherUsersRuntimeFolder is ADR 0174 D16's amendment (B): the guessed place in another user's whole
// memory file system is taken as absent, the run compiles, the note names the uid, and the table lists the place with its
// owner. Every condition of B that fails keeps the refusal.
func TestGuessUnderAnotherUsersRuntimeFolder(t *testing.T) {
	for _, typ := range []string{"tmpfs", "ramfs"} {
		rt, ds, err := anotherUsersRuntimeCase(func(c *rootOnlyCase) { c.credType = typ }).compile(t)
		if err != nil {
			t.Fatalf("%s: refused: %v\n%s", typ, err, render(ds))
		}
		if len(rt.RootOnlyPlaces) == 0 {
			t.Fatalf("%s: no place listed", typ)
		}
		for _, p := range rt.RootOnlyPlaces {
			if !strings.HasSuffix(p.Dir, "/run/user/1001") || p.Mode != 0o700 || p.FSType != typ || p.OwnerUID == nil || *p.OwnerUID != 1001 || p.GID != nil {
				t.Errorf("%s: place %+v, want the folder /run/user/1001, 0700, owner 1001, no gid", typ, p)
			}
		}
		if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.Code == CodeOwnRootOnly && d.Informational() && strings.Contains(d.Message, "another user's runtime folder") && strings.Contains(d.Message, "uid 1001")
		}) {
			t.Errorf("%s: no note naming the other user:\n%s", typ, render(ds))
		}
	}
	// A root-owned folder is D16 as it was: no owner is listed.
	rt, ds, err := anotherUsersRuntimeCase(func(c *rootOnlyCase) { c.credUID = 0 }).compile(t)
	if err != nil || len(rt.RootOnlyPlaces) == 0 || rt.RootOnlyPlaces[0].OwnerUID != nil {
		t.Errorf("a root-owned 0700 folder: %v, places %+v\n%s", err, rt, render(ds))
	}
	for name, edit := range map[string]func(*rootOnlyCase){
		"B2: the owner is the caller":                                    func(c *rootOnlyCase) { c.uids = []uint32{1001} },
		"B2: the owner is a saved uid of the caller":                     func(c *rootOnlyCase) { c.uids = []uint32{1002, 1001} },
		"B2: the owner is the uid the agent runs as":                     func(c *rootOnlyCase) { c.agentUID = 1001 },
		"B2: the owner is the no-owner sentinel":                         func(c *rootOnlyCase) { c.credUID = 0xffffffff },
		"B2: the group may search it (0750)":                             func(c *rootOnlyCase) { c.credMode = 0o750 },
		"B2: others may search it (0701)":                                func(c *rootOnlyCase) { c.credMode = 0o701 },
		"B2: the group may read it (0740)":                               func(c *rootOnlyCase) { c.credMode = 0o740 },
		"B2: others may read it (0704)":                                  func(c *rootOnlyCase) { c.credMode = 0o704 },
		"B2: an ACL on it":                                               func(c *rootOnlyCase) { c.acl = true },
		"B1: a row of a kernel type mounted beneath it":                  func(c *rootOnlyCase) { c.beneath, c.beneathType = true, "proc" },
		"B1: a FUSE row mounted beneath it":                              func(c *rootOnlyCase) { c.beneath, c.beneathType = true, "fuse.portal" },
		"B1: the row shows only a part of its file system":               func(c *rootOnlyCase) { c.mountRoot = "/sysroot" },
		"B1: not the row's own mount point":                              func(c *rootOnlyCase) { c.mountAt, c.cred = "run", "run/sysroot" },
		"B1: the row is ext4":                                            func(c *rootOnlyCase) { c.credType = "ext4" },
		"B1: the row is fuse.x":                                          func(c *rootOnlyCase) { c.credType = "fuse.x" },
		"B3: the folder above it is the user's":                          func(c *rootOnlyCase) { c.aboveUID = 1001 },
		"B4 F: setuid: true":                                             func(c *rootOnlyCase) { c.extra = "setuid: true\n" },
		"B4 F: CAP_DAC_OVERRIDE permitted":                               func(c *rootOnlyCase) { c.caps = 1 << 1 },
		"B4 D: compile runs as root":                                     func(c *rootOnlyCase) { c.euid = 0 },
		"B4 E: a nested user namespace":                                  func(c *rootOnlyCase) { c.nested = true },
		"B4 G: a write entry over it":                                    func(c *rootOnlyCase) { c.writeAt = "run" },
		"B4 G: an ask entry inside it":                                   func(c *rootOnlyCase) { c.extra = "  ask: [\"CRED/x\"]\n" },
		"B4 I: a second row of its file system reached by a write entry": func(c *rootOnlyCase) { c.twinAt = "project/out/k" },
	} {
		t.Run(name, func(t *testing.T) {
			_, ds, err := anotherUsersRuntimeCase(edit).compile(t)
			if err == nil || !hasR10Unseen(ds) {
				t.Fatalf("compiled:\n%s", render(ds))
			}
		})
	}
}

// TestAnotherUsersFolderKeepsItsTwinRows: another mount of the folder's file system that no entry reaches does not refuse
// the run, and the table keeps its point (and a copy of the table through JSON keeps it), so a later check of a grant
// stays off it as it stays off the folder; a root-owned folder's item carries none.
func TestAnotherUsersFolderKeepsItsTwinRows(t *testing.T) {
	rt, ds, err := anotherUsersRuntimeCase(func(c *rootOnlyCase) { c.twinAt = "srv/k" }).compile(t)
	if err != nil || len(rt.RootOnlyPlaces) == 0 {
		t.Fatalf("a twin no entry reaches refused: %v\n%s", err, render(ds))
	}
	p := rt.RootOnlyPlaces[0]
	if len(p.Twins) != 1 || !strings.HasSuffix(p.Twins[0], "/srv/k") {
		t.Fatalf("twins %v", p.Twins)
	}
	b, err := json.Marshal(rt.RootOnlyPlaces)
	if err != nil {
		t.Fatal(err)
	}
	var back []RootOnlyPlace
	if err := json.Unmarshal(b, &back); err != nil || !slices.Equal(back[0].Twins, p.Twins) || back[0].OwnerUID == nil || *back[0].OwnerUID != 1001 {
		t.Errorf("after a JSON round trip: %+v, %v", back, err)
	}
	if reached := (&RuleTable{RootOnlyPlaces: back, FS: []FSRule{{Path: p.Twins[0] + "/x", Resolved: p.Twins[0] + "/x", Kind: FSWrite}}}); reached.AnotherUsersFolderAt(p.Twins[0]+"/x") == "" {
		t.Error("a write entry in the twin row is not seen as reaching the folder")
	}
	rt, _, err = (rootOnlyCase{euid: 1000, twinAt: "srv/k"}).compile(t)
	if err != nil || len(rt.RootOnlyPlaces) == 0 || len(rt.RootOnlyPlaces[0].Twins) != 0 {
		t.Errorf("a root-owned folder's item: %v %+v", err, rt)
	}
}

// TestGuessUnderAnotherUsersRuntimeFolderRefusalsSayWhy: each refusal of B names its own cause, and for a place in a user's
// runtime folder what that is and what to do.
func TestGuessUnderAnotherUsersRuntimeFolderRefusalsSayWhy(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*rootOnlyCase)
		want string
	}{
		"the owner is the caller":                  {func(c *rootOnlyCase) { c.uids = []uint32{1001} }, "a uid this launch holds"},
		"the owner is the agent":                   {func(c *rootOnlyCase) { c.agentUID = 1001 }, "the uid the agent runs as"},
		"a group bit":                              {func(c *rootOnlyCase) { c.credMode = 0o750 }, "its group or others may reach it"},
		"a folder of the user's in a shared tmpfs": {func(c *rootOnlyCase) { c.mountAt, c.cred = "run", "run/sysroot" }, "not the top of its memory file system"},
	} {
		_, ds, err := anotherUsersRuntimeCase(c.edit).compile(t)
		if err == nil || !strings.Contains(render(ds), c.want) {
			t.Errorf("%s: want %q in:\n%s", name, c.want, render(ds))
		}
	}
	// A write entry over the folder says to narrow the entry, not to change the machine.
	_, ds, err := anotherUsersRuntimeCase(func(c *rootOnlyCase) { c.writeAt = "run" }).compile(t)
	if err == nil || !strings.Contains(render(ds), "another user's runtime folder") || !strings.Contains(render(ds), "narrow") {
		t.Errorf("a write entry over the folder:\n%s", render(ds))
	}
}

// TestRootOnlyWalkAnotherOwner: the walk accepts a folder owned by a user other than root for D alone, the last folder it
// can examine before the one that answers EACCES, and never for "/" or for a folder it goes on beneath or ends at.
func TestRootOnlyWalkAnotherOwner(t *testing.T) {
	type node struct {
		uid  uint32
		deny bool
	}
	run := func(nodes map[string]node, path string) (string, string) {
		prevL, prevS := rootOnlyLstat, rootOnlyStatfs
		t.Cleanup(func() { rootOnlyLstat, rootOnlyStatfs = prevL, prevS })
		rootOnlyLstat = func(p string, st *unix.Stat_t) error {
			n, ok := nodes[p]
			switch {
			case !ok:
				return unix.ENOENT
			case n.deny:
				return unix.EACCES
			}
			st.Uid, st.Mode = n.uid, unix.S_IFDIR|0o700
			return nil
		}
		rootOnlyStatfs = func(_ string, s *unix.Statfs_t) error { s.Type = unix.TMPFS_MAGIC; return nil }
		mt, err := readMountSnapshot(strings.NewReader("1 0 0:1 / / rw - tmpfs none rw\n"), "mountinfo", false)
		if err != nil {
			t.Fatal(err)
		}
		dir, _, why := rootOnlyWalk(mt, path)
		return dir, why
	}
	if dir, why := run(map[string]node{"/": {}, "/a": {}, "/a/b": {uid: 1001}, "/a/b/c": {deny: true}}, "/a/b/c/d"); dir != "/a/b" || why != "" {
		t.Errorf("D owned by another user: %q, %q", dir, why)
	}
	for name, tc := range map[string]struct {
		nodes map[string]node
		path  string
	}{
		"a folder above D":                    {map[string]node{"/": {}, "/a": {uid: 1001}, "/a/b": {uid: 1001}, "/a/b/c": {deny: true}}, "/a/b/c/d"},
		"the root folder as D":                {map[string]node{"/": {uid: 1001}, "/a": {deny: true}}, "/a/b"},
		"the place itself":                    {map[string]node{"/": {}, "/a": {uid: 1001}}, "/a"},
		"D that is the last folder walked to": {map[string]node{"/": {}, "/a": {}, "/a/b": {uid: 1001}}, "/a/b"},
	} {
		if dir, why := run(tc.nodes, tc.path); dir != "" || !strings.Contains(why, "is not owned by root") {
			t.Errorf("%s: %q, %q, want a refusal naming the owner", name, dir, why)
		}
	}
}

// TestAnotherUsersRuntimeFolderIsNamed: a guessed place in /run/user/<uid> that Tego cannot take as out of reach (here the
// folder is open to its group, 0750) is refused with the clause for the cause and then words that say what the folder is,
// what Tego needs of it and what to do (set virtualisation.writableStore = false, or end the other session); the same
// refusal for any other folder says nothing of it.
func TestAnotherUsersRuntimeFolderIsNamed(t *testing.T) {
	rt, ds, err := anotherUsersRuntimeCase(func(c *rootOnlyCase) { c.credMode = 0o750 }).compile(t)
	if err == nil || rt != nil || !hasR10Unseen(ds) {
		t.Fatalf("compiled:\n%s", render(ds))
	}
	out := render(ds)
	for _, want := range []string{"another user's runtime folder (/run/user/1001)", "which Tego cannot look into", "whole memory file system, mode 0700",
		"virtualisation.writableStore = false;", "turn off its linger"} {
		if !strings.Contains(out, want) {
			t.Errorf("the refusal lacks %q:\n%s", want, out)
		}
	}
	_, ds, _ = rootOnlyCase{euid: 1000, credUID: 1001, credMode: 0o750}.compile(t)
	if strings.Contains(render(ds), "another user's runtime folder") {
		t.Errorf("a folder that is no user's runtime folder is named as one:\n%s", render(ds))
	}
}
