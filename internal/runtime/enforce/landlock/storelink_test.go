// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// storeFixture points the exemption at a store of the test's own (root/nix/store) and stands in the machine's
// answers about a held loader: the host has no Nix store, no mount the test can make and no root-owned file. Every
// answer defaults to the one an installed NixOS with an optimised store gives (owner root, on the store's ext4 mount,
// the initial user namespace); edit adjusts them per case. The path, the link count and the mode are the real file's.
func storeFixture(t *testing.T, root string, edit func(*agent.StoreLinkFacts)) string {
	t.Helper()
	store := filepath.Join(root, "nix", "store")
	if err := os.MkdirAll(store, 0o755); err != nil {
		t.Fatal(err)
	}
	prevStore, prevFacts, prevPoint := nixStore, storeLinkFacts, mountPoint
	t.Cleanup(func() { nixStore, storeLinkFacts, mountPoint = prevStore, prevFacts, prevPoint })
	nixStore = store
	mountPoint = func(id uint64) string {
		if id == 77 {
			return store
		}
		return ""
	}
	storeLinkFacts = func(fd int, st *unix.Stat_t) agent.StoreLinkFacts {
		f := agent.StoreLinkFacts{UID: 0, Mode: st.Mode, StoreMount: true, Magic: unix.EXT4_SUPER_MAGIC, FSName: "ext4", InitialNS: true,
			ProtectedHardlinks: "1", MountID: 77}
		if edit != nil {
			edit(&f)
		}
		return f
	}
	return store
}

// storeLoader makes a loader in the store with a second name there (what nix-store --optimise leaves: the file and
// its .links entry), mode 0555, and a dynamic binary naming it.
func storeLoader(t *testing.T, store, bin string) string {
	t.Helper()
	dir := filepath.Join(store, "fnbham638axrrfpkmkhrmkhs50d76cyh-glibc-2.44-79", "lib")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ld := filepath.Join(dir, "ld-linux-x86-64.so.2")
	if err := os.WriteFile(ld, []byte("loader"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(store, ".links"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, ld, filepath.Join(store, ".links", "0abc"))
	if err := os.Chmod(ld, 0o555); err != nil {
		t.Fatal(err)
	}
	dynamicELF(t, bin, ld)
	return ld
}

// TestStoreLoaderExemption is ADR 0174 D5 at the loader: on an optimised store every loader has two names, and a run
// with an enforced deny_read directory (~/.ssh, or ~/.tego for a fresh user) failed closed at every tier. A store
// loader is held when every condition holds, and the run records it; each condition that fails refuses as before,
// naming the condition.
func TestStoreLoaderExemption(t *testing.T) {
	cases := []struct {
		name string
		edit func(*agent.StoreLinkFacts)
		mode uint32 // 0: the loader keeps 0555
		// denyInStore puts the deny_read directory inside the store instead of beside it.
		denyInStore bool
		want        string // "" held; else a piece of the refusal
	}{
		{name: "optimised store loader is held"},
		{name: "not world-readable", mode: 0o550, want: "not readable by every user"},
		{name: "not owned by root", edit: func(f *agent.StoreLinkFacts) { f.UID = 1000 }, want: "not owned by root (uid 1000)"},
		{name: "group-writable", mode: 0o575, want: "group or other write bit"},
		{name: "set-id bit", mode: 0o4555, want: "set-id bit"},
		{name: "store on overlay (a live ISO)", edit: func(f *agent.StoreLinkFacts) { f.Magic, f.FSName = unix.OVERLAYFS_SUPER_MAGIC, "overlay" }, want: "the store's file system is overlay"},
		{name: "store on FUSE", edit: func(f *agent.StoreLinkFacts) { f.Magic, f.FSName = unix.FUSE_SUPER_MAGIC, "fuse" }, want: "the store's file system is fuse"},
		{name: "another mount inside the store", edit: func(f *agent.StoreLinkFacts) { f.StoreMount = false }, want: "not on the mount of"},
		{name: "seen from a nested user namespace", edit: func(f *agent.StoreLinkFacts) { f.InitialNS = false }, want: "initial user namespace"},
		{name: "protected folder inside the store", denyInStore: true, want: "a protected folder inside the store"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := tempDir(t)
			mkTree(t, root, "home/.ssh/id_ed25519", "bin/")
			store := storeFixture(t, root, tc.edit)
			bin := filepath.Join(root, "bin", "bash")
			ld := storeLoader(t, store, bin)
			if tc.mode != 0 {
				if err := unix.Chmod(ld, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			denied := filepath.Join(root, "home", ".ssh")
			if tc.denyInStore {
				denied = filepath.Join(store, "x-home-manager-files", ".aws")
				mkTree(t, root, strings.TrimPrefix(denied, root+"/")+"/credentials")
			}
			rt := &agent.RuleTable{Contract: contractWith(true, true), FS: []agent.FSRule{fsRule(agent.FSDenyRead, denied)},
				Exec: []agent.ExecRule{execRule(bin, agent.ExecSourceAllow)}}
			if tc.want != "" {
				err := prepareErr(t, 7, rt, nil)
				if !errors.Is(err, ErrLoaderRefused) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error %v, want %v naming %q", err, ErrLoaderRefused, tc.want)
				}
				if strings.Contains(err.Error(), "dedicated single-link loader") {
					t.Errorf("a store loader's refusal advises a single-link loader, which NixOS cannot give: %v", err)
				}
				return
			}
			h, _ := prepare(t, 7, rt)
			got := h.LinkExemptions()
			if len(got) != 1 {
				t.Fatalf("link exemptions %+v, want one for the loader", got)
			}
			e := got[0]
			var st unix.Stat_t
			if err := unix.Stat(ld, &st); err != nil {
				t.Fatal(err)
			}
			if e.Site != agent.LinkSiteLoader || e.Path != ld || e.Dev != st.Dev || e.Ino != st.Ino || e.Nlink != 2 ||
				e.UID != 0 || e.Mode != 0o555 || e.Mount != store || e.FSType != "ext4" || e.ProtectedHardlinks != "1" {
				t.Errorf("exemption %+v, want loader %s dev %d ino %d nlink 2 uid 0 mode 0555 on %s ext4, sysctl 1", e, ld, st.Dev, st.Ino, store)
			}
		})
	}
}

// TestStoreLoaderSharedStoreHeld is ADR 0174 D5's amendment at the loader: a NixOS test machine's store (an overlay of
// the host's, or the host's own as 9p or virtiofs) holds a loader with two names when the host's store is optimised;
// it is held when the mount table types the store overlay, 9p or virtiofs and no deny_read folder lies on that file
// system, and the record names the mount table's type. A plain FUSE store and a deny_read folder on the store's file
// system are refused, naming the condition.
func TestStoreLoaderSharedStoreHeld(t *testing.T) {
	cases := []struct {
		name, typ string
		magic     int64
		sameDev   bool // the deny_read folder's device is the loader's
		want      string
	}{
		{name: "overlay (writableStore default)", typ: "overlay", magic: unix.OVERLAYFS_SUPER_MAGIC},
		{name: "virtiofs (writableStore = false)", typ: "virtiofs", magic: unix.FUSE_SUPER_MAGIC},
		{name: "9p", typ: "9p", magic: unix.V9FS_MAGIC},
		{name: "plain FUSE", typ: "fuse", magic: unix.FUSE_SUPER_MAGIC, want: "nor a store a virtual machine is given"},
		{name: "a user's fuse.virtiofs", typ: "fuse.virtiofs", magic: unix.FUSE_SUPER_MAGIC, want: "nor a store a virtual machine is given"},
		{name: "deny_read folder on the store's file system", typ: "virtiofs", magic: unix.FUSE_SUPER_MAGIC, sameDev: true, want: "lies on the store's virtiofs file system"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := tempDir(t)
			mkTree(t, root, "home/.ssh/id_ed25519", "bin/")
			store := storeFixture(t, root, func(f *agent.StoreLinkFacts) {
				// The store's row is 0:34, as round sixteen measured the overlay's; the loader FILE's st_dev (0:36 there)
				// is never compared.
				f.Magic, f.FSName, f.MountType, f.MountDev = tc.magic, agent.FSName(tc.magic), tc.typ, "0:34"
			})
			prev := deniedMountDev
			t.Cleanup(func() { deniedMountDev = prev })
			deniedMountDev = func(int) (string, bool) {
				if tc.sameDev {
					return "0:34", true // a deny folder on the overlay itself
				}
				return "0:26", true // /run/keys's ramfs, beside the store
			}
			bin := filepath.Join(root, "bin", "bash")
			ld := storeLoader(t, store, bin)
			rt := &agent.RuleTable{Contract: contractWith(true, true), FS: []agent.FSRule{fsRule(agent.FSDenyRead, filepath.Join(root, "home", ".ssh"))},
				Exec: []agent.ExecRule{execRule(bin, agent.ExecSourceAllow)}}
			if tc.want != "" {
				err := prepareErr(t, 7, rt, nil)
				if !errors.Is(err, ErrLoaderRefused) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("error %v, want %v naming %q", err, ErrLoaderRefused, tc.want)
				}
				return
			}
			h, _ := prepare(t, 7, rt)
			got := h.LinkExemptions()
			if len(got) != 1 || got[0].Path != ld || got[0].FSType != tc.typ || got[0].Nlink != 2 {
				t.Fatalf("link exemptions %+v, want the loader %s on %s", got, ld, tc.typ)
			}
		})
	}
}

// TestStoreLoaderOutsideStore: a multiply linked loader outside the store is refused as before, with the old advice:
// the exemption is the store's only.
func TestStoreLoaderOutsideStore(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "home/.ssh/id_ed25519", "lib/ld.so", "bin/")
	storeFixture(t, root, nil)
	ld := filepath.Join(root, "lib", "ld.so")
	link(t, ld, filepath.Join(root, "lib", "ld-second.so"))
	bin := filepath.Join(root, "bin", "tool")
	dynamicELF(t, bin, ld)
	rt := &agent.RuleTable{Contract: contractWith(true, true), FS: []agent.FSRule{fsRule(agent.FSDenyRead, filepath.Join(root, "home", ".ssh"))},
		Exec: []agent.ExecRule{execRule(bin, agent.ExecSourceAllow)}}
	err := prepareErr(t, 7, rt, nil)
	if !errors.Is(err, ErrLoaderRefused) || !strings.Contains(err.Error(), "dedicated single-link loader") {
		t.Fatalf("error %v, want %v with the single-link advice", err, ErrLoaderRefused)
	}
}

// TestStoreLoaderDeniedFileInode: the inode check against a deny_read FILE runs before the exemption, so a store
// loader that is the denied file's own inode is refused even when every store condition holds.
func TestStoreLoaderDeniedFileInode(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "home/.ssh/", "bin/")
	store := storeFixture(t, root, nil)
	bin := filepath.Join(root, "bin", "bash")
	ld := storeLoader(t, store, bin)
	rt := &agent.RuleTable{Contract: contractWith(true, true),
		FS:   []agent.FSRule{fsRule(agent.FSDenyRead, filepath.Join(root, "home", ".ssh")), fsRule(agent.FSDenyRead, filepath.Join(store, ".links", "0abc"))},
		Exec: []agent.ExecRule{execRule(bin, agent.ExecSourceAllow)}}
	err := prepareErr(t, 7, rt, nil)
	if !errors.Is(err, ErrLoaderRefused) || !strings.Contains(err.Error(), "is the inode of deny_read") {
		t.Fatalf("loader %s that is a deny_read file's inode: error %v, want the inode refusal", ld, err)
	}
}

// TestReadStoreLinkFacts reads the facts of a real file through the production reader: its owner and mode, its mount
// compared with the store's (here a directory on the same mount, then a path that does not exist), its file system.
func TestReadStoreLinkFacts(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "store/f")
	f := filepath.Join(root, "store", "f")
	fd, err := unix.Open(f, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	prev := nixStore
	t.Cleanup(func() { nixStore = prev })
	nixStore = filepath.Join(root, "store")
	got := readStoreLinkFacts(fd, &st)
	var sfs unix.Statfs_t
	if err := unix.Statfs(f, &sfs); err != nil {
		t.Fatal(err)
	}
	if got.UID != st.Uid || got.Mode != st.Mode || !got.StoreMount || got.Magic != int64(sfs.Type) || got.FSName != agent.FSName(int64(sfs.Type)) {
		t.Errorf("facts %+v, want uid %d mode %#o on the store's mount, magic %#x", got, st.Uid, st.Mode, sfs.Type)
	}
	if p := heldPath(fd); p != f {
		t.Errorf("HeldPath = %q, want %q", p, f)
	}
	nixStore = filepath.Join(root, "absent")
	if readStoreLinkFacts(fd, &st).StoreMount {
		t.Error("a store that does not exist is the held file's mount")
	}
	// The real mount point the record names: the mount holding the file, an ancestor of it.
	if p := mountPoint(got.MountID); p == "" || !(p == "/" || strings.HasPrefix(f, p+"/")) {
		t.Errorf("mountPoint(%d) = %q, want the mount holding %s", got.MountID, p, f)
	}
}

// TestStoreLoaderReviewCases are the code review's D5 cases: a deny_read folder that is a link into the store (as
// home-manager makes ~/.aws) refuses, placed by its held descriptor; a store path of the loader that is a link out of
// the store is judged where it lands (outside) and refused with the old advice; a folder above the loader that others
// cannot search makes its store name unreadable to them, and refuses.
func TestStoreLoaderReviewCases(t *testing.T) {
	t.Run("deny_read folder linked into the store", func(t *testing.T) {
		root := tempDir(t)
		mkTree(t, root, "home/", "bin/")
		store := storeFixture(t, root, nil)
		bin := filepath.Join(root, "bin", "bash")
		storeLoader(t, store, bin)
		aws := filepath.Join(store, "1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a-hm-files", ".aws")
		mkTree(t, root, strings.TrimPrefix(aws, root+"/")+"/credentials")
		link := filepath.Join(root, "home", ".aws")
		if err := os.Symlink(aws, link); err != nil {
			t.Fatal(err)
		}
		rt := &agent.RuleTable{Contract: contractWith(true, true), FS: []agent.FSRule{fsRule(agent.FSDenyRead, link)},
			Exec: []agent.ExecRule{execRule(bin, agent.ExecSourceAllow)}}
		if err := prepareErr(t, 7, rt, nil); !errors.Is(err, ErrLoaderRefused) || !strings.Contains(err.Error(), "a protected folder inside the store") {
			t.Fatalf("error %v, want the protected-folder refusal", err)
		}
	})
	t.Run("loader linked out of the store", func(t *testing.T) {
		root := tempDir(t)
		mkTree(t, root, "home/.ssh/id", "lib/ld.so", "bin/")
		store := storeFixture(t, root, nil)
		ld := filepath.Join(root, "lib", "ld.so")
		link(t, ld, filepath.Join(root, "lib", "ld-twin.so"))
		in := filepath.Join(store, "fnbham638axrrfpkmkhrmkhs50d76cyh-glibc-2.44-79", "lib")
		if err := os.MkdirAll(in, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ld, filepath.Join(in, "ld-linux-x86-64.so.2")); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(root, "bin", "tool")
		dynamicELF(t, bin, filepath.Join(in, "ld-linux-x86-64.so.2"))
		rt := &agent.RuleTable{Contract: contractWith(true, true), FS: []agent.FSRule{fsRule(agent.FSDenyRead, filepath.Join(root, "home", ".ssh"))},
			Exec: []agent.ExecRule{execRule(bin, agent.ExecSourceAllow)}}
		if err := prepareErr(t, 7, rt, nil); !errors.Is(err, ErrLoaderRefused) || !strings.Contains(err.Error(), "dedicated single-link loader") {
			t.Fatalf("error %v, want the refusal of a loader outside the store", err)
		}
	})
	t.Run("a folder above the loader others cannot search", func(t *testing.T) {
		root := tempDir(t)
		mkTree(t, root, "home/.ssh/id", "bin/")
		store := storeFixture(t, root, nil)
		bin := filepath.Join(root, "bin", "bash")
		ld := storeLoader(t, store, bin)
		build := filepath.Dir(filepath.Dir(ld))
		if err := os.Chmod(build, 0o750); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(build, 0o755) })
		rt := &agent.RuleTable{Contract: contractWith(true, true), FS: []agent.FSRule{fsRule(agent.FSDenyRead, filepath.Join(root, "home", ".ssh"))},
			Exec: []agent.ExecRule{execRule(bin, agent.ExecSourceAllow)}}
		if err := prepareErr(t, 7, rt, nil); !errors.Is(err, ErrLoaderRefused) || !strings.Contains(err.Error(), "not searchable by every user") {
			t.Fatalf("error %v, want the unsearchable-folder refusal", err)
		}
	})
}
