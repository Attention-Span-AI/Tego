// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// shellNaming is a minimal 64-bit ELF whose PT_INTERP names interp.
func shellNaming(interp string) []byte {
	le := binary.LittleEndian
	b := make([]byte, 64+56)
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = 2, 1, 1
	le.PutUint16(b[16:], 2)
	le.PutUint16(b[18:], 0x3e)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[32:], 64)
	le.PutUint16(b[52:], 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 1)
	le.PutUint32(b[64:], 3)
	le.PutUint64(b[64+8:], uint64(len(b)))
	le.PutUint64(b[64+32:], uint64(len(interp)+1))
	return append(append(b, interp...), 0)
}

// storeMachine lays out a store with a loader of links names and a shell naming it, and stands in the facts of a
// root-owned file on the store's ext4 mount, which a test cannot make; edit adjusts them. It returns the loader.
func storeMachine(t *testing.T, links int, edit func(*agent.StoreLinkFacts)) string {
	t.Helper()
	root := t.TempDir()
	store := filepath.Join(root, "nix", "store")
	lib := filepath.Join(store, "fnbham638axrrfpkmkhrmkhs50d76cyh-glibc-2.44-79", "lib")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	ld := filepath.Join(lib, "ld-linux-x86-64.so.2")
	if err := os.WriteFile(ld, []byte("loader"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(store, ".links"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < links; i++ {
		if err := os.Link(ld, filepath.Join(store, ".links", "l"+string(rune('a'+i)))); err != nil {
			t.Skipf("hardlink unsupported here: %v", err)
		}
	}
	sh := filepath.Join(root, "sh")
	if err := os.WriteFile(sh, shellNaming(ld), 0o755); err != nil {
		t.Fatal(err)
	}
	mi := filepath.Join(root, "mountinfo")
	// The line an installed NixOS 26.11 shows: a read-only bind of the root's ext4 at /nix/store.
	table := "1 0 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n" +
		"28 1 253:1 /nix/store " + store + " ro,nosuid,nodev,relatime shared:2 - ext4 /dev/vda1 rw\n"
	if err := os.WriteFile(mi, []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	prevStore, prevShells, prevFacts, prevMI := doctorNixStore, doctorNixShells, doctorStoreFacts, doctorMountInfo
	t.Cleanup(func() {
		doctorNixStore, doctorNixShells, doctorStoreFacts, doctorMountInfo = prevStore, prevShells, prevFacts, prevMI
	})
	doctorNixStore, doctorNixShells, doctorMountInfo = store, []string{filepath.Join(root, "absent-sh"), sh}, mi
	doctorStoreFacts = func(p, _ string) (agent.StoreLinkFacts, unix.Stat_t, error) {
		var st unix.Stat_t
		if err := unix.Stat(p, &st); err != nil {
			return agent.StoreLinkFacts{}, st, err
		}
		// ext2, ext3 and ext4 share statfs's magic; stat -f prints it as ext2/ext3 on NixOS's store.
		f := agent.StoreLinkFacts{UID: 0, Mode: st.Mode, StoreMount: true, Magic: unix.EXT4_SUPER_MAGIC, FSName: "ext4", InitialNS: true, ProtectedHardlinks: "1"}
		if edit != nil {
			edit(&f)
		}
		return f, st, nil
	}
	return ld
}

func landlockOK() *probeState {
	r := Result{ID: CheckLandlock, OK: true, Detail: "ABI 7"}
	return &probeState{results: []Result{r}, byID: map[CheckID]Result{CheckLandlock: r}}
}

// TestDoctorNixStore is ADR 0174 D5 in doctor: on an optimised store it says so and whether a run's loader is held
// there (so "Ready" is true), failing the tier-1 row with a fix where the conditions do not hold; a store that is
// not optimised, and a machine with none, keep the row as it was.
func TestDoctorNixStore(t *testing.T) {
	t.Run("optimised, conditions hold", func(t *testing.T) {
		ld := storeMachine(t, 2, nil)
		st := landlockOK()
		st.checkNixStore()
		r := st.byID[CheckLandlock]
		if !r.OK || !strings.Contains(r.Detail, "Nix store optimised (its loader "+ld+" has 2 names)") ||
			!strings.Contains(r.Detail, "(ext4)") || !strings.Contains(r.Detail, "fs.protected_hardlinks=1") || st.results[0] != r {
			t.Errorf("row %+v", r)
		}
	})
	t.Run("optimised, started in a nested user namespace", func(t *testing.T) {
		storeMachine(t, 2, func(f *agent.StoreLinkFacts) { f.InitialNS = false })
		st := landlockOK()
		st.checkNixStore()
		r := st.byID[CheckLandlock]
		if r.OK || !strings.Contains(r.Detail, "initial user namespace") || !strings.Contains(r.Detail, "exits 125") || r.Fix != nixStoreFix {
			t.Errorf("row %+v, want it failed naming the namespace", r)
		}
	})
	t.Run("optimised, a live ISO's overlay store", func(t *testing.T) {
		storeMachine(t, 2, func(f *agent.StoreLinkFacts) { f.Magic, f.FSName = unix.OVERLAYFS_SUPER_MAGIC, "overlay" })
		st := landlockOK()
		st.checkNixStore()
		if r := st.byID[CheckLandlock]; r.OK || !strings.Contains(r.Detail, "overlay") {
			t.Errorf("row %+v, want it failed naming overlay", r)
		}
	})
	t.Run("not optimised", func(t *testing.T) {
		storeMachine(t, 1, nil)
		st := landlockOK()
		st.checkNixStore()
		if r := st.byID[CheckLandlock]; !r.OK || !strings.Contains(r.Detail, "Nix store not optimised") {
			t.Errorf("row %+v", r)
		}
	})
	t.Run("no store", func(t *testing.T) {
		prev := doctorNixStore
		t.Cleanup(func() { doctorNixStore = prev })
		doctorNixStore = filepath.Join(t.TempDir(), "absent")
		st := landlockOK()
		st.checkNixStore()
		if r := st.byID[CheckLandlock]; !r.OK || r.Detail != "ABI 7" {
			t.Errorf("row %+v, want it untouched", r)
		}
	})
}
