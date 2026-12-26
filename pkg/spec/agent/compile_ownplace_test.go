// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// ownPlaceRefusal is the error of a compile a folder or file of this user's refused, which names place and gives its
// owner back what it took away (fix: "chmod u+rx <place>" for a folder, "chmod u+r <place>" for a file); nil when there
// is none.
func ownPlaceRefusal(ds []Diagnostic, place, fix string) *Diagnostic {
	for i := range ds {
		d := &ds[i]
		if d.IsError() && d.Code == CodeUnenforced && strings.Contains(d.Message, strconv.Quote(place)) &&
			strings.Contains(d.Message, "not compiled") && strings.Contains(d.Fix, fix+" "+place) && !strings.Contains(d.Fix, "compile again") {
			return d
		}
	}
	return nil
}

// TestOwnPlaceListedOrReadRefuses: a folder of the user's own that its owner may not list, and a file of its own that
// its owner may not read, hide from compile what a rule is made of, and only the owner can give the read back: the
// compile is refused, naming the place, the same way at every compile until then. The .env scan's listing of a folder
// at mode 000, and at 0100, which may be searched (a .env file in it opens by its name); the deny_write search's
// listing of a folder at 0300 above a repository; and a git config at mode 000 that names a hooks path.
func TestOwnPlaceListedOrReadRefuses(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root lists and reads a place whatever its mode")
	}
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	envBeneath := func(mode os.FileMode) func(t *testing.T, f *fixture) (string, string) {
		return func(t *testing.T, f *fixture) (string, string) {
			services := filepath.Join(f.project, "services")
			mkdir(t, filepath.Join(services, "api"))
			f.file(filepath.Join(services, "api", ".env"), "SECRET=1\n", 0o600)
			chmodFor(t, services, mode, 0o755)
			return services, "chmod u+rx"
		}
	}
	for _, c := range []struct {
		name     string
		contract string
		// plant makes the tree and takes the owner's read away from the place the refusal must name, with the fix
		// that gives it back.
		plant func(t *testing.T, f *fixture) (place, fix string)
	}{
		{"the .env scan's folder at mode 000", head, envBeneath(0)},
		{"the .env scan's folder at mode 0100", head, envBeneath(0o100)},
		{"the deny_write search's folder at mode 0300", head + "fs:\n  write: [\"src/\"]\n", func(t *testing.T, f *fixture) (string, string) {
			team := filepath.Join(f.project, "src", "team")
			gitRepo(t, f, filepath.Join(team, "real"))
			chmodFor(t, team, 0o300, 0o755)
			return team, "chmod u+rx"
		}},
		{"a git config at mode 000", head + "fs:\n  write: [\"src/\"]\n", func(t *testing.T, f *fixture) (string, string) {
			src := filepath.Join(f.project, "src")
			gitRepo(t, f, src)
			mkdir(t, filepath.Join(src, ".husky", "_"))
			config := filepath.Join(src, ".git", "config")
			f.file(config, "[core]\n\thooksPath = .husky/_\n", 0o644)
			chmodFor(t, config, 0, 0o644)
			return config, "chmod u+r"
		}},
		{"a folder's config at mode 000, which the deny_write search asks", head + "fs:\n  write: [\"src/\"]\n", func(t *testing.T, f *fixture) (string, string) {
			config := filepath.Join(f.project, "src", "team", "config")
			mkdir(t, filepath.Dir(config))
			f.file(config, "[core]\n\trepositoryformatversion = 0\n", 0o644)
			chmodFor(t, config, 0, 0o644)
			return config, "chmod u+r"
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			place, fix := c.plant(t, f)
			rt, ds, err := Compile(f.load(c.contract), f.machine, f.opts()...)
			if err == nil || rt != nil || ownPlaceRefusal(ds, place, fix) == nil {
				t.Fatalf("a place of this user's its owner may not read, %s, compiled (table %v, error %v), or was refused "+
					"without naming it and %q:\n%s", place, rt != nil, err, fix, render(ds))
			}
		})
	}
}

// TestOwnFileLeasedRefuses: a git config of the user's own that a process holds a lease on is read by no compile while
// the lease lasts, and a process of the agent's can hold one past its run: the compile is refused, and compiling again
// once it has let go reads the file.
func TestOwnFileLeasedRefuses(t *testing.T) {
	f := newFixture(t)
	src := filepath.Join(f.project, "src")
	gitRepo(t, f, src)
	mkdir(t, filepath.Join(src, ".husky"))
	config := filepath.Join(src, ".git", "config")
	f.file(config, "[core]\n\thooksPath = .husky\n", 0o644)
	if !leaseOn(t, config) {
		t.SkipNow()
	}
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"src/\"]\n"), f.machine, f.opts()...)
	if err == nil || rt != nil || !refusedNaming(ds, config, "compile again") {
		t.Fatalf("a config of this user's a lease is held on compiled (table %v, error %v), or was refused without "+
			"naming it and saying to compile again:\n%s", rt != nil, err, render(ds))
	}
}

// refusedNaming reports whether ds holds an error of an unenforced compile that names path and whose fix holds fix.
func refusedNaming(ds []Diagnostic, path, fix string) bool {
	for _, d := range ds {
		if d.IsError() && d.Code == CodeUnenforced && strings.Contains(d.Message, strconv.Quote(path)) &&
			strings.Contains(d.Message, "not compiled") && strings.Contains(d.Fix, fix) {
			return true
		}
	}
	return false
}

// TestAdoptedAgentsFolders: the agent's uid is the one the compile names (WithOwnerUID, tego adopt --uid), not the
// invoking user's: a folder of the invoking user's that the adopted agent may not search is another account's to that
// agent, which it can neither search nor make searchable, so its walk keeps its answer and the compile goes on.
func TestAdoptedAgentsFolders(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches a folder whatever its mode")
	}
	f := newFixture(t)
	docker := filepath.Join(f.home, ".docker")
	mkdir(t, docker)
	config := filepath.Join(docker, "config.json")
	f.file(config, "{}", 0o600)
	chmodFor(t, docker, 0, 0o755)
	since := accessSince
	t.Cleanup(func() { accessSince = since })
	accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} } // the folder is older than the compile
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"), f.machine, f.opts(WithOwnerUID(os.Getuid()+1))...)
	if err != nil || findFS(rt, FSDenyRead, config) == nil {
		t.Fatalf("a folder of the invoking user's refused the adopted agent's compile, or left %s without a row: %v\n%s", config, err, render(ds))
	}
}

// TestLinkedSearchOwnFolderRefuses: the search beneath an fs.deny_write folder for files with another hard link lists
// every folder there; one of the user's own that its owner may not list refuses the compile, naming it, as the other
// scans' listings do. Another account's keeps the search's warning that it could not list the folder whole. The
// folder lies outside the project and deeper beneath the write entry than the deny_write search for repositories
// descends, so no other scan lists it.
func TestLinkedSearchOwnFolderRefuses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists a folder whatever its mode")
	}
	f := newFixture(t)
	deploy := filepath.Join(f.home, "out", "1", "2", "3", "4", "5", "6", "deploy")
	sub := filepath.Join(deploy, "sub")
	mkdir(t, sub)
	f.file(filepath.Join(deploy, "a"), "x", 0o644)
	chmodFor(t, sub, 0, 0o755)
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"~/out/\"]\n  deny_write: [\"~/out/1/2/3/4/5/6/deploy/\"]\n"
	rt, ds, err := Compile(f.load(contract), f.machine, f.opts(WithTiers(backend.TierCgroup))...)
	if err == nil || rt != nil || lockedRefusal(ds, sub) == nil {
		t.Fatalf("a folder of this user's that its owner may not list, beneath an fs.deny_write folder, compiled (table %v, "+
			"error %v), or was refused without naming it:\n%s", rt != nil, err, render(ds))
	}
	asAnotherAccount(t)
	_, ds = f.compile(f.load(contract), WithTiers(backend.TierCgroup))
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return strings.Contains(d.Message, "another hard link") && strings.Contains(d.Message, "could not list whole, "+sub)
	}) {
		t.Errorf("another account's folder beneath it keeps the search's warning:\n%s", render(ds))
	}
}

// TestLinkedSearchOwnFolderUnlookedRefuses: a folder of the user's own at mode 0400 lists, but the files in it cannot
// be looked at, so the search for files with another hard link beneath an fs.deny_write folder cannot tell whether one
// of them has another name: the compile is refused, naming the folder, as for a folder the search cannot list. Another
// account's folder cuts the search there, with its warning.
func TestLinkedSearchOwnFolderUnlookedRefuses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root looks at a file whatever its folder's mode")
	}
	f := newFixture(t)
	deploy := filepath.Join(f.home, "out", "1", "2", "3", "4", "5", "6", "deploy")
	sub := filepath.Join(deploy, "sub")
	mkdir(t, sub)
	f.file(filepath.Join(sub, "key"), "x", 0o644)
	if err := os.Link(filepath.Join(sub, "key"), filepath.Join(f.home, "out", "key-elsewhere")); err != nil {
		t.Fatal(err)
	}
	chmodFor(t, sub, 0o400, 0o755)
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"~/out/\"]\n  deny_write: [\"~/out/1/2/3/4/5/6/deploy/\"]\n"
	rt, ds, err := Compile(f.load(contract), f.machine, f.opts(WithTiers(backend.TierCgroup))...)
	if err == nil || rt != nil || lockedRefusal(ds, sub) == nil {
		t.Fatalf("a folder of this user's whose files its owner may not look at, beneath an fs.deny_write folder, compiled "+
			"(table %v, error %v), or was refused without naming it:\n%s", rt != nil, err, render(ds))
	}
	asAnotherAccount(t)
	_, ds = f.compile(f.load(contract), WithTiers(backend.TierCgroup))
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return strings.Contains(d.Message, "another hard link") && strings.Contains(d.Message, "a file it could not look at, "+filepath.Join(sub, "key"))
	}) {
		t.Errorf("another account's folder beneath it cuts the search with its warning:\n%s", render(ds))
	}
}

// TestLinkedSearchFileLookFailedRefuses: the search beneath an fs.deny_write folder for files with another hard link
// looks at each file it lists; a look the machine fails (EIO) cannot say whether the file has another name, so the
// compile is refused, naming the file, with the advice to compile again.
func TestLinkedSearchFileLookFailedRefuses(t *testing.T) {
	f := newFixture(t)
	deploy := filepath.Join(f.home, "out", "1", "2", "3", "4", "5", "6", "deploy")
	mkdir(t, deploy)
	key := filepath.Join(deploy, "key")
	f.file(key, "x", 0o644)
	lstat := linkSearchLstat
	t.Cleanup(func() { linkSearchLstat = lstat })
	linkSearchLstat = func(at *os.Root, name string) (os.FileInfo, error) {
		if name == "key" {
			return nil, &os.PathError{Op: "lstat", Path: name, Err: unix.EIO}
		}
		return lstat(at, name)
	}
	const contract = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"~/out/\"]\n  deny_write: [\"~/out/1/2/3/4/5/6/deploy/\"]\n"
	rt, ds, err := Compile(f.load(contract), f.machine, f.opts(WithTiers(backend.TierCgroup))...)
	if err == nil || rt != nil || probeRefusal(ds, key, "compile again") == nil {
		t.Fatalf("a file beneath an fs.deny_write folder that the machine failed to look at compiled (table %v, error %v), "+
			"or was refused without naming it:\n%s", rt != nil, err, render(ds))
	}
}

// TestOverflowOwnerRefuses: on a FUSE or network file system the owner compile reads is the one the mount shows, and
// where it cannot map the server's (NFSv4 whose idmap domains differ) it shows the overflow uid while the server still
// checks the real owner, who may be the agent: such a place cannot be told from another account's, so a refusal it
// makes refuses the compile, naming the layout. Another real uid there, and the overflow uid on a local file system (a
// user namespace's unmapped owner, which the agent cannot change), keep the answer.
func TestOverflowOwnerRefuses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists a folder whatever its mode")
	}
	for _, c := range []struct {
		name             string
		overflow         int
		network, refused bool
	}{
		{"the overflow uid on a network file system", os.Getuid(), true, true},
		{"another real uid on a network file system", os.Getuid() + 2, true, false},
		{"the overflow uid on a local disk", os.Getuid(), false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			services := filepath.Join(f.project, "services")
			mkdir(t, filepath.Join(services, "api"))
			f.file(filepath.Join(services, "api", ".env"), "SECRET=1\n", 0o600)
			chmodFor(t, services, 0, 0o755)
			asAnotherAccount(t)
			unmapped, statfs, since := accessUnmappedUIDs, accessStatfs, accessSince
			t.Cleanup(func() { accessUnmappedUIDs, accessStatfs, accessSince = unmapped, statfs, since })
			accessUnmappedUIDs = func() []int64 { return []int64{int64(c.overflow)} }
			accessStatfs = func(_ string, s *unix.Statfs_t) error {
				s.Type = unix.EXT4_SUPER_MAGIC
				if c.network {
					s.Type = unix.NFS_SUPER_MAGIC
				}
				return nil
			}
			accessSince = func() unix.Timespec { return unix.Timespec{Sec: 1 << 40} } // the folder is older than the compile
			rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"), f.machine, f.opts()...)
			switch {
			case c.refused && (err == nil || rt != nil || probeRefusal(ds, services, "overflow uid", "uid mapping") == nil):
				t.Fatalf("a folder whose owner the mount shows as the overflow uid compiled (table %v, error %v), or was refused "+
					"without naming it and the mount's uid mapping:\n%s", rt != nil, err, render(ds))
			case !c.refused && err != nil:
				t.Fatalf("another account's folder refused the compile: %v\n%s", err, render(ds))
			}
		})
	}
}

// TestUnmappedOwnersRefuse: each uid a FUSE or network mount shows for an owner it cannot map counts as unmapped there:
// the overflow uid this machine shows, 65534, 4294967294 (an NFS client's for an owner its server did not name) and the
// passwd uid of nobody (NFSv4 idmapd's Nobody-User). A folder whose owner the mount shows as one of them refuses the
// compile, naming it; another real uid there keeps the answer.
func TestUnmappedOwnersRefuse(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists a folder whatever its mode")
	}
	overflow := int64(65534)
	if b, err := os.ReadFile("/proc/sys/fs/overflowuid"); err == nil {
		if uid, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			overflow = uid
		}
	}
	type owner struct {
		name    string
		uid     int64
		refused bool
	}
	owners := []owner{{"the overflow uid", overflow, true}, {"65534", 65534, true}, {"4294967294", 4294967294, true},
		{"another real uid", int64(os.Getuid()) + 2, false}}
	if u, err := config.LookupPasswdName("nobody"); err == nil {
		uid, err := strconv.ParseInt(u.Uid, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		owners = append(owners, owner{"nobody's passwd uid", uid, true})
	}
	for _, c := range owners {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			services := filepath.Join(f.project, "services")
			mkdir(t, filepath.Join(services, "api"))
			f.file(filepath.Join(services, "api", ".env"), "SECRET=1\n", 0o600)
			chmodFor(t, services, 0, 0o755)
			asAnotherAccount(t)
			statfs, lstat := accessStatfs, sysLstat
			t.Cleanup(func() { accessStatfs, sysLstat = statfs, lstat })
			accessStatfs = func(_ string, s *unix.Statfs_t) error {
				s.Type = unix.NFS_SUPER_MAGIC
				return nil
			}
			sysLstat = func(p string, st *unix.Stat_t) error { // the owner the mount shows
				if err := lstat(p, st); err != nil {
					return err
				}
				if p == services {
					st.Uid = uint32(c.uid)
				}
				return nil
			}
			rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"), f.machine, f.opts()...)
			switch {
			case c.refused && (err == nil || rt != nil || probeRefusal(ds, services, "overflow uid", "uid mapping") == nil):
				t.Fatalf("a folder whose owner the mount shows as uid %d compiled (table %v, error %v), or was refused without "+
					"naming it and the mount's uid mapping:\n%s", c.uid, rt != nil, err, render(ds))
			case !c.refused && err != nil:
				t.Fatalf("another account's folder refused the compile: %v\n%s", err, render(ds))
			}
		})
	}
}

// TestAnotherAccountsFolderTheAgentMayPassRefusesARootTier: a compile that runs as another uid than the agent's (root
// at a root tier) is judged as another account by a server with root_squash, so a folder of another account's whose
// other bits give what the walk asked (0705), or whose group bits do and whose group is one of the agent's (0750), refuses
// root and may let the agent in: compile cannot see what the agent may reach there, and is refused, naming the folder,
// and says it belongs to another account, not how to open it to every account. Where neither gives it (0700), where the
// group is not one of the agent's (a user-private-group home at 0750), and at tier landlock, where the walk runs as the
// agent, the refusal is the agent's too and keeps its answer. Groups that cannot be read count as the agent's.
func TestAnotherAccountsFolderTheAgentMayPassRefusesARootTier(t *testing.T) {
	type groups int
	const (
		agentsGroup  groups = iota // the folder's group is one of the agent's
		otherGroup                 // it is not
		groupsUnread               // the agent's groups cannot be read
	)
	for _, c := range []struct {
		name          string
		mode          os.FileMode
		groups        groups
		root, refused bool
	}{
		{"its group, one of the agent's, may list and search it", 0o750, agentsGroup, true, true},
		{"its group, not one of the agent's, may list and search it", 0o750, otherGroup, true, false},
		{"its group may, and the agent's groups cannot be read", 0o750, groupsUnread, true, true},
		{"others may list and search it", 0o705, otherGroup, true, true},
		{"neither group nor others may", 0o700, agentsGroup, true, false},
		{"tier landlock", 0o750, agentsGroup, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			services := filepath.Join(f.project, "services")
			mkdir(t, filepath.Join(services, "api"))
			f.file(filepath.Join(services, "api", ".env"), "SECRET=1\n", 0o600)
			chmodFor(t, services, c.mode, 0o755)
			var st unix.Stat_t
			if err := unix.Lstat(services, &st); err != nil {
				t.Fatal(err)
			}
			read := accessAgentGroups
			t.Cleanup(func() { accessAgentGroups = read })
			accessAgentGroups = func(int) ([]int64, bool) {
				switch c.groups {
				case agentsGroup:
					return []int64{int64(st.Gid) + 7, int64(st.Gid)}, true
				case otherGroup:
					return []int64{int64(st.Gid) + 7}, true
				case groupsUnread:
				}
				return nil, false
			}
			open := sysOpenDir
			t.Cleanup(func() { sysOpenDir = open })
			sysOpenDir = func(name string, flag int, perm os.FileMode) (*os.File, error) { // the server's answer to the listing
				if name == services {
					return nil, &os.PathError{Op: "open", Path: name, Err: unix.EACCES}
				}
				return open(name, flag, perm)
			}
			asAnotherAccount(t)
			if c.root {
				euid := accessEuid
				t.Cleanup(func() { accessEuid = euid })
				accessEuid = func() int { return os.Getuid() + 2 }
			}
			rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"), f.machine, f.opts()...)
			var refusal *Diagnostic
			for i := range ds {
				if d := &ds[i]; d.IsError() && d.Code == CodeUnenforced && strings.Contains(d.Message, strconv.Quote(services)) &&
					strings.Contains(d.Message, "not compiled") && strings.Contains(d.Fix, services+" belongs to another account: ask its owner") {
					refusal = d
				}
			}
			switch d := refusal; {
			case c.refused && (err == nil || rt != nil || d == nil):
				t.Fatalf("another account's folder at %#o refused a root tier's walk, and it compiled (table %v, error %v), or "+
					"was refused without naming it and saying whose it is:\n%s", c.mode, rt != nil, err, render(ds))
			case c.refused && (!strings.Contains(d.Message, "another account's") || strings.Contains(d.Message, "of the agent's")):
				t.Errorf("the refusal must say whose folder it is: %s", d.Message)
			case c.refused && strings.Contains(d.Fix, "chmod"):
				t.Errorf("the fix must not tell the person to change another account's folder's mode: %s", d.Fix)
			case !c.refused && err != nil:
				t.Fatalf("another account's folder at %#o refused the compile: %v\n%s", c.mode, err, render(ds))
			case !c.refused && !strings.Contains(render(ds), services+" (could not open: permission denied; another account's folder"):
				t.Fatalf("the listing's refusal of another account's folder at %#o was not met and kept:\n%s", c.mode, render(ds))
			}
		})
	}
}

// chmodFor sets path's mode for the rest of the test, and restore after it.
func chmodFor(t *testing.T, path string, mode, restore os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, restore) })
}
