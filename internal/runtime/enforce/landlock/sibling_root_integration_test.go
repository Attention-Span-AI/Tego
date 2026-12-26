// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package landlock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestRootASiblingKeepsItsRuleForTheRun is mountedAt and mustHold on the real kernel: what the contract lets a run read
// beside a deny_read target stays readable for the whole run, on the two layouts where the rule alone would not last.
// On an overlayfs without an index a lower file with several links has an inode for each name and gets a new one once
// the name's directory entry is dropped; and a file system mounted beside the target loses its rules when it is unmounted, so the run keeps it busy.
func TestRootASiblingKeepsItsRuleForTheRun(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to mount file systems and drop the kernel's caches")
	}
	mount := func(t *testing.T, source, target, fsType, data string) {
		t.Helper()
		if err := unix.Mount(source, target, fsType, 0, data); err != nil {
			if errors.Is(err, unix.ENODEV) {
				t.Skipf("no %s in this kernel: %v", fsType, err)
			}
			t.Fatalf("mount %s: %v", fsType, err)
		}
		t.Cleanup(func() { _ = unix.Unmount(target, unix.MNT_DETACH) })
	}
	// reads asserts that the run's domain, entered now, opens every path, and that the record's snapshot agrees.
	reads := func(t *testing.T, h *Handle, paths ...string) {
		t.Helper()
		list := filepath.Join(t.TempDir(), "paths")
		if err := os.WriteFile(list, []byte(strings.Join(paths, "\n")), 0o600); err != nil {
			t.Fatal(err)
		}
		fd, _ := h.LandlockRuleset()
		r := runHelper(t, "snapshot", fd, helperPaths+"="+list)
		if c, ok := r.Checks["apply"]; ok {
			t.Fatalf("apply: %+v", c)
		}
		for _, p := range paths {
			if c := r.Checks[p]; !c.OK {
				t.Errorf("the run may not read %s, which its contract allows: %q", p, c.Err)
			}
			if h.DenyReadSnapshot()(p) {
				t.Errorf("the record would call a read of %s refused", p)
			}
		}
	}

	t.Run("overlay", func(t *testing.T) {
		root := tempDir(t)
		mkTree(t, root, "merged/")
		layers := filepath.Join(root, "layers")
		mkTree(t, layers, "/")
		mount(t, "tmpfs", layers, "tmpfs", "")
		mkTree(t, layers, "lower/secret/key", "lower/folder/note", "lower/one", "lower/two", "lower/far", "upper/", "work/")
		// Both names of two lie beside the target; far's other name does not.
		for name, of := range map[string]string{"two.again": "two", "folder/far": "far"} {
			if err := os.Link(filepath.Join(layers, "lower", of), filepath.Join(layers, "lower", name)); err != nil {
				t.Fatal(err)
			}
		}
		merged := filepath.Join(root, "merged")
		mount(t, "overlay", merged, "overlay", "index=off,lowerdir="+layers+"/lower,upperdir="+layers+"/upper,workdir="+layers+"/work")
		h := realPrepare(t, denyTable([]string{filepath.Join(merged, "secret")}))
		if err := os.WriteFile("/proc/sys/vm/drop_caches", []byte("2"), 0o200); err != nil {
			t.Fatal(err)
		}
		reads(t, h, filepath.Join(merged, "one"), filepath.Join(merged, "two"), filepath.Join(merged, "two.again"),
			filepath.Join(merged, "far"), filepath.Join(merged, "folder/far"), filepath.Join(merged, "folder/note"))
	})

	t.Run("mount", func(t *testing.T) {
		root := tempDir(t)
		mkTree(t, root, "secret", "disk/")
		disk := filepath.Join(root, "disk")
		mount(t, "tmpfs", disk, "tmpfs", "")
		mkTree(t, disk, "note")
		h := realPrepare(t, denyTable([]string{filepath.Join(root, "secret")}))
		if err := unix.Unmount(disk, 0); !errors.Is(err, unix.EBUSY) {
			t.Fatalf("unmount beside the target while the run is prepared: %v, want EBUSY", err)
		}
		reads(t, h, filepath.Join(disk, "note"))
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		if err := unix.Unmount(disk, 0); err != nil {
			t.Errorf("unmount once the run let go: %v", err)
		}
	})
}
