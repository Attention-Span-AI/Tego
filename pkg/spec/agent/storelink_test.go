// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestNixStoreMountLine reads the store's mount as an installed NixOS 26.11 shows it (measured in December 2026): a
// read-only bind of the root's ext4, its own mount entry, the root's device. The table names it ext4; statfs's magic
// is the one ext2, ext3 and ext4 share, which `stat -f` prints as ext2/ext3: D5 decides by the magic, which names it
// ext4 and accepts it.
func TestNixStoreMountLine(t *testing.T) {
	mt, err := ParseMountTableStrict([]byte("1 0 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n" +
		"28 1 253:1 /nix/store /nix/store ro,nosuid,nodev,relatime shared:2 - ext4 /dev/vda1 rw\n"))
	if err != nil {
		t.Fatal(err)
	}
	if fs, ok := mt.FSType("/nix/store/x-glibc/lib/ld-linux-x86-64.so.2"); !ok || fs != "ext4" {
		t.Errorf("FSType = %q %v, want ext4", fs, ok)
	}
	if id, ok := mt.MountID("/nix/store/x"); !ok || id != 28 {
		t.Errorf("MountID = %d %v, want the store's own entry 28", id, ok)
	}
	if LocalDiskFS(unix.EXT4_SUPER_MAGIC) != "ext4" || LocalDiskFS(0xef53) != "ext4" {
		t.Error("the ext magic is not accepted as a local disk")
	}
	for _, m := range []int64{unix.OVERLAYFS_SUPER_MAGIC, unix.FUSE_SUPER_MAGIC, unix.NFS_SUPER_MAGIC, unix.TMPFS_MAGIC} {
		if LocalDiskFS(m) != "" {
			t.Errorf("magic %#x (%s) accepted as a local disk", m, FSName(m))
		}
	}
}

// TestStoreLoaderRefusal is the decision alone, condition by condition (ADR 0174 D5).
func TestStoreLoaderRefusal(t *testing.T) {
	ok := StoreLinkFacts{UID: 0, Mode: unix.S_IFREG | 0o444, StoreMount: true, Magic: unix.EXT4_SUPER_MAGIC, FSName: "ext4", InitialNS: true}
	p := "/nix/store/.links/0abc"
	if why := StoreLoaderRefusal(NixStore, p, ok, []string{"/home/u/.ssh"}); why != "" {
		t.Fatalf("a .links file with every condition: %s", why)
	}
	for name, tc := range map[string]struct {
		path   string
		edit   func(*StoreLinkFacts)
		denied []string
		want   string
	}{
		"outside the store":          {path: "/var/tmp/k", want: "not in /nix/store"},
		"the store directory itself": {path: "/nix/store", want: "not in /nix/store"},
		"deny_read inside the store": {path: p, denied: []string{"/nix/store/.links"}, want: "inside /nix/store"},
		"deny_read is the store":     {path: p, denied: []string{"/nix/store"}, want: "inside /nix/store"},
		"another mount":              {path: p, edit: func(f *StoreLinkFacts) { f.StoreMount = false }, want: "not on the mount"},
		"nfs":                        {path: p, edit: func(f *StoreLinkFacts) { f.Magic, f.FSName = unix.NFS_SUPER_MAGIC, "nfs" }, want: "nfs, not a local disk"},
		"world-unreadable":           {path: p, edit: func(f *StoreLinkFacts) { f.Mode = unix.S_IFREG | 0o440 }, want: "not readable by every user"},
		"user-owned":                 {path: p, edit: func(f *StoreLinkFacts) { f.UID = 1000 }, want: "not owned by root"},
		"nested namespace":           {path: p, edit: func(f *StoreLinkFacts) { f.InitialNS = false }, want: "initial user namespace"},
	} {
		f := ok
		if tc.edit != nil {
			tc.edit(&f)
		}
		if why := StoreLoaderRefusal(NixStore, tc.path, f, tc.denied); why == "" || !strings.Contains(why, tc.want) {
			t.Errorf("%s: %q, want a refusal naming %q", name, why, tc.want)
		}
	}
}

// TestAgentMayBeRootAdoption: an adopted process has no no_new_privs (ADR 0055), so a setuid program it starts gains
// that program's ids: an adoption's table may be root's whatever uid its agent runs as, and a plain table of the same
// uid may not. The compile and its table answer from the table's agent, never from the user who started tego.
func TestAgentMayBeRootAdoption(t *testing.T) {
	rootsPlacesAreNotTheAgents(t)
	f := newFixture(t)
	other := os.Getuid() + 1
	for _, c := range []struct {
		name string
		opts []CompileOption
		want bool
	}{
		{"an adoption of another uid", []CompileOption{WithOwnerUID(other), WithAdoption()}, true},
		{"a plain table of that uid", []CompileOption{WithOwnerUID(other)}, false},
		{"a plain table of uid 0", []CompileOption{WithOwnerUID(0)}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			contract := f.load("version: 0\nname: t\ncommand: [\"python\"]\n")
			rt, ds := f.compile(contract, c.opts...)
			if got := rt.AgentMayBeRoot(); got != c.want {
				t.Errorf("the table answers %v, want %v:\n%s", got, c.want, render(ds))
			}
			// The compile's own answer, from the same options as the compile's.
			k := &compiler{c: contract}
			for _, opt := range f.opts(c.opts...) {
				opt(&k.o)
			}
			k.acc = newAccess(&k.o)
			if got := k.agentMayBeRoot(); got != c.want {
				t.Errorf("the compile answers %v, want %v", got, c.want)
			}
		})
	}
}

// TestStoreLinkFactsWithoutMountID: a statx reply that does not carry the mount id (a kernel before 5.8, or a file
// system that does not give it) cannot place the file on the store's mount, and the exemption fails closed.
func TestStoreLinkFactsWithoutMountID(t *testing.T) {
	var st unix.Stat_t
	f := StoreLinkFactsOf(&st, func(*unix.Statfs_t) error { return nil }, func(_ int, sx *unix.Statx_t) error {
		sx.Mask, sx.Mnt_id = 0, 42
		return nil
	}, "/")
	if f.StoreMount {
		t.Fatal("a statx reply with no mount id placed the file on the store's mount")
	}
	if why := StoreLoaderRefusal(NixStore, "/nix/store/x/lib/ld.so", f, nil); !strings.Contains(why, "not on the mount") {
		t.Errorf("refusal %q", why)
	}
}

// TestStoreLoaderSharedStore is ADR 0174 D5's amendment: a NixOS test machine's store is an overlay of the host's
// (the default) or the host's store itself as 9p or virtiofs (virtualisation.writableStore = false), and on an
// optimised host its loader has two names, so every run ended 125 (round fourteen). Such a loader is held when the
// mount table types the store overlay, 9p or virtiofs, the file system's magic agrees, and no deny_read directory lies
// on that file system; a plain FUSE mount, whatever its subtype, stays refused, and every other condition is unchanged.
func TestStoreLoaderSharedStore(t *testing.T) {
	p := "/nix/store/fnbham638axrrfpkmkhrmkhs50d76cyh-glibc-2.44-79/lib/ld-linux-x86-64.so.2"
	held := map[string]int64{"overlay": unix.OVERLAYFS_SUPER_MAGIC, "9p": unix.V9FS_MAGIC, "virtiofs": unix.FUSE_SUPER_MAGIC}
	for typ, magic := range held {
		f := StoreLinkFacts{UID: 0, Mode: unix.S_IFREG | 0o555, StoreMount: true, Magic: magic, FSName: FSName(magic), InitialNS: true, MountType: typ}
		if why := StoreLoaderRefusal(NixStore, p, f, []string{"/run/keys"}); why != "" {
			t.Errorf("%s: refused: %s", typ, why)
		}
		g := f
		g.DeniedOnFS = "/nix/.ro-store/keys"
		if why := StoreLoaderRefusal(NixStore, p, g, []string{g.DeniedOnFS}); !strings.Contains(why, "lies on the store's "+typ+" file system") {
			t.Errorf("%s with a deny_read folder on it: %q", typ, why)
		}
		for name, edit := range map[string]func(*StoreLinkFacts){
			"another mount":    func(f *StoreLinkFacts) { f.StoreMount = false },
			"user-owned":       func(f *StoreLinkFacts) { f.UID = 1000 },
			"nested namespace": func(f *StoreLinkFacts) { f.InitialNS = false },
			"set-id":           func(f *StoreLinkFacts) { f.Mode |= unix.S_ISUID },
			"group write":      func(f *StoreLinkFacts) { f.Mode |= 0o020 },
			"not world-read":   func(f *StoreLinkFacts) { f.Mode = unix.S_IFREG | 0o550 },
		} {
			g := f
			edit(&g)
			if StoreLoaderRefusal(NixStore, p, g, nil) == "" {
				t.Errorf("%s, %s: held", typ, name)
			}
		}
		if why := StoreLoaderRefusal(NixStore, p, f, []string{"/nix/store/x-secrets"}); !strings.Contains(why, "inside /nix/store") {
			t.Errorf("%s with a deny_read folder inside the store: %q", typ, why)
		}
	}
	for name, f := range map[string]StoreLinkFacts{
		"plain fuse":              {MountType: "fuse", Magic: unix.FUSE_SUPER_MAGIC, FSName: "fuse"},
		"a user's fuse.virtiofs":  {MountType: "fuse.virtiofs", Magic: unix.FUSE_SUPER_MAGIC, FSName: "fuse"},
		"fuse.sshfs":              {MountType: "fuse.sshfs", Magic: unix.FUSE_SUPER_MAGIC, FSName: "fuse"},
		"virtiofs typed, overlay": {MountType: "virtiofs", Magic: unix.OVERLAYFS_SUPER_MAGIC, FSName: "overlay"},
		"9p typed, fuse magic":    {MountType: "9p", Magic: unix.FUSE_SUPER_MAGIC, FSName: "fuse"},
		"nfs":                     {MountType: "nfs4", Magic: unix.NFS_SUPER_MAGIC, FSName: "nfs"},
		"no mount row":            {Magic: unix.FUSE_SUPER_MAGIC, FSName: "fuse"},
	} {
		f.UID, f.Mode, f.StoreMount, f.InitialNS = 0, unix.S_IFREG|0o555, true, true
		if why := StoreLoaderRefusal(NixStore, p, f, nil); why == "" {
			t.Errorf("%s: held", name)
		}
	}
}

// TestDeniedOnStoreFS: a deny_read folder on the loader's file system is named, by MOUNT: round sixteen measured, in a
// NixOS test machine with the default store, the glibc loader file at st_dev 0:36 while /nix/store, its folders and the
// overlay's row show 0:34; a deny folder on that overlay shows 0:34 and must be found. A folder on the device of a mount
// holding an overlay layer is named too; a layer that cannot be examined adds nothing; a folder whose mount cannot be read
// counts as on it.
func TestDeniedOnStoreFS(t *testing.T) {
	rows := map[string]string{"/run/keys": "0:26", "/home/u/.ssh": "253:1", "/nix/.rw-store": "0:31", "/nix/.rw-store/k": "0:31",
		"/nix/store/x-home-manager/k": "0:34", "/home/u/proj": "253:1"}
	mountDevOf := func(p string) (string, bool) { d, ok := rows[p]; return d, ok }
	const overlay = "0:34" // the overlay's row; the loader FILE's st_dev is 0:36 and is never asked
	if got := DeniedOnStoreFS(overlay, []string{"/sysroot/nix/.ro-store"}, []string{"/run/keys", "/home/u/.ssh"}, mountDevOf); got != "" {
		t.Errorf("folders on other mounts: %q", got)
	}
	if got := DeniedOnStoreFS(overlay, nil, []string{"/run/keys", "/nix/store/x-home-manager/k"}, mountDevOf); got != "/nix/store/x-home-manager/k" {
		t.Errorf("a folder on the overlay itself (0:34, the loader file 0:36): %q", got)
	}
	if got := DeniedOnStoreFS(overlay, []string{"/nix/.rw-store"}, []string{"/run/keys", "/nix/.rw-store/k"}, mountDevOf); got != "/nix/.rw-store/k" {
		t.Errorf("a folder on a layer's mount: %q", got)
	}
	if got := DeniedOnStoreFS(overlay, nil, []string{"/gone"}, mountDevOf); got != "/gone" {
		t.Errorf("a folder whose mount cannot be read: %q", got)
	}
	if got := DeniedOnStoreFS("", nil, []string{"/run/keys"}, mountDevOf); got != "/run/keys" {
		t.Errorf("an unknown store mount: %q", got)
	}
}
