// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestDenyReadSnapshotRefusesWhatTheListingDidNotGrant is the snapshot on a real tree: after Prepare, a directory
// and a file made beside the target (at an enumerated ancestor) are refused, and a file in that directory too; a new
// file inside a sibling that was listed, a sibling renamed (its rule follows the inode), a write entry moved into a new
// directory, a directory (READ_DIR is the ancestor's), the target's own paths (the decision core's) and a path that does
// not exist are not. A sibling directory replaced by a new one is refused under its old name, and a listed file
// replaced by a new inode is too, on a file system that does not renumber files (ADR 0010's overlayfs doubt aside).
func TestDenyReadSnapshotRefusesWhatTheListingDidNotGrant(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "secret/key", "old/g.txt", "moved/m.txt", "replaced/r.txt", "readme", "work/w.txt", "gone/", "gone.txt")
	rt := denyTable([]string{filepath.Join(root, "secret")})
	rt.FS = append(rt.FS, fsRule(agent.FSWrite, filepath.Join(root, "work")))
	h := prepareKeeping(t, 7, rt)
	refuses := h.DenyReadSnapshot()
	if refuses == nil {
		t.Fatal("a run with an enforced deny_read keeps no snapshot")
	}
	// Listed names that go away, as another test's do in the shared folder above root: the file system gives their
	// inode numbers to the next files made unless the ruleset keeps the inodes.
	for _, name := range []string{"gone", "gone.txt"} {
		if err := os.Remove(filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	mkTree(t, root, "late/f.txt", "late/sub/", "late.txt", "old/late.txt", "box/")
	for _, mv := range [][2]string{{"moved", "renamed"}, {"work", "box/work"}, {"replaced", "replaced.old"}} {
		if err := os.Rename(filepath.Join(root, mv[0]), filepath.Join(root, mv[1])); err != nil {
			t.Fatal(err)
		}
	}
	mkTree(t, root, "replaced/r.txt")
	if err := os.Remove(filepath.Join(root, "readme")); err != nil {
		t.Fatal(err)
	}
	mkTree(t, root, "readme")
	overlay := false
	var fs unix.Statfs_t
	if unix.Statfs(root, &fs) == nil && fs.Type == unix.OVERLAYFS_SUPER_MAGIC {
		overlay = true
	}
	for rel, want := range map[string]bool{
		"late/f.txt":          true,
		"late.txt":            true,
		"replaced/r.txt":      true,
		"readme":              !overlay,
		"old/late.txt":        false,
		"old/g.txt":           false,
		"renamed/m.txt":       false,
		"replaced.old/r.txt":  false,
		"box/work/w.txt":      false,
		"late":                false,
		"late/sub":            false,
		"secret/key":          false,
		"secret":              false,
		"late/missing.txt":    false,
		"nothing-here/at-all": false,
	} {
		if got := refuses(filepath.Join(root, rel)); got != want {
			t.Errorf("Refuses(%s) = %v, want %v", rel, got, want)
		}
	}
	for _, p := range []string{root, "/", "/proc/self/status", "relative/path", ""} {
		if refuses(p) {
			t.Errorf("Refuses(%q) = true, want false", p)
		}
	}
}

// TestDenyReadSnapshotIsNilWithNothingEnumerated: with no deny_read, or one the ruleset leaves unenforced beneath a
// write entry (R4), no ancestor is listed and the handle keeps no snapshot, so the supervisor refuses nothing more.
func TestDenyReadSnapshotIsNilWithNothingEnumerated(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "w/secret/key")
	if h, _ := prepare(t, 7, denyTable(nil, filepath.Join(root, "w"))); h.DenyReadSnapshot() != nil {
		t.Error("a run with nothing denied keeps a snapshot")
	}
	rt := denyTable([]string{filepath.Join(root, "w", "secret")}, filepath.Join(root, "w"))
	rt.FS[1].Unenforced = true
	if h, _ := prepare(t, 7, rt); h.DenyReadSnapshot() != nil {
		t.Error("a run whose only deny_read is unenforced keeps a snapshot")
	}
}

// TestDenyReadFrozenNamesEveryListedAncestor: the directories a run's deny_read enumeration listed once at launch are
// what run_start.deny_read_frozen and the run's note name (GAPS A12), so a refusal of a name made there later can be
// read off the record. They are every ancestor of each enforced target, "/" included, each once and sorted; a target
// beneath a write entry (R4) lists nothing, and the compile-time prediction (decide.FrozenLevels) names the same set.
func TestDenyReadFrozenNamesEveryListedAncestor(t *testing.T) {
	root := tempDir(t)
	mkTree(t, root, "a/secret/key", "b/key", "w/inner/key")
	rt := denyTable([]string{filepath.Join(root, "a", "secret"), filepath.Join(root, "b", "key"), filepath.Join(root, "w", "inner")},
		filepath.Join(root, "w"))
	rt.FS[3].Unenforced = true // compile's answer for the target beneath the write entry (I5)
	h, _ := prepare(t, 7, rt)
	var want []string
	for cur := root; ; cur = filepath.Dir(cur) {
		want = append(want, cur)
		if cur == "/" {
			break
		}
	}
	want = append(want, filepath.Join(root, "a"), filepath.Join(root, "b"))
	slices.Sort(want)
	got := h.DenyReadFrozen()
	if !slices.Equal(got, want) {
		t.Errorf("DenyReadFrozen() = %q, want %q", got, want)
	}
	if pred := decide.FrozenLevels(rt); !slices.Equal(pred, want) {
		t.Errorf("decide.FrozenLevels = %q, want what Prepare listed, %q", pred, want)
	}
	got[0] = "changed"
	if h.DenyReadFrozen()[0] == "changed" {
		t.Error("DenyReadFrozen hands out the snapshot's own slice")
	}
	if h, _ := prepare(t, 7, denyTable(nil, filepath.Join(root, "w"))); h.DenyReadFrozen() != nil {
		t.Errorf("a run with nothing denied names %q", h.DenyReadFrozen())
	}
}
