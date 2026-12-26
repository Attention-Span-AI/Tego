// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestThePlaneHoldsNamesOnTheWay is ADR 0177 at the plane's own check, on real layouts: the rows CompilePlane keys for
// the names the built-in deny_write set holds load (PlaneHoldable), each held name has its protected row named by its
// target's rule, and the plane refuses what would carry a name off while the folders' other names stay the write
// entries'. The shapes:
//   - through: ~/.config/systemd is a link to dots/sd/x, sd a real folder, x a link to dots/units where the unit folder
//     is, fs.write over ~/.config and dots; sd, which holds x, lies on neither of the target's chains;
//   - rowless: ~/.config is not granted, ~/.config/systemd is a link into the granted w, whose x is a link out of every
//     grant: the target has no row of its own (CompilePlane failed on it).
func TestThePlaneHoldsNamesOnTheWay(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		dirs, files []string
		links       map[string]string
		write       string
		held        []string // the names held, each refused a removal or a rename
		renamed     []string // folders whose rename is refused
		free        []string // writes the plane allows
	}{
		"through": {dirs: []string{".config", "dots/sd", "dots/units/user"}, files: []string{"dots/units/user/a.service"},
			links: map[string]string{".config/systemd": "dots/sd/x", "dots/sd/x": "dots/units"},
			write: "[\"./home/.config/\", \"./home/dots/\"]", held: []string{".config/systemd", "dots/sd/x"},
			renamed: []string{"dots/sd", "dots/units", "dots/units/user"}, free: []string{"dots/notes", "dots/sd/y", ".config/other"}},
		"rowless": {dirs: []string{".config", "w", "out/user"}, links: map[string]string{".config/systemd": "w/x", "w/x": "out"},
			write: "[\"./home/w/\"]", held: []string{"w/x"}, free: []string{"w/y"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			h := func(rel string) string { return filepath.Join(root, "home", rel) }
			for _, d := range tc.dirs {
				if err := os.MkdirAll(h(d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, f := range tc.files {
				if err := os.WriteFile(h(f), []byte("x\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for link, target := range tc.links {
				if err := os.Symlink(h(target), h(link)); err != nil {
					t.Fatal(err)
				}
			}
			rt := compileProject(t, root, "fs:\n  write: "+tc.write+"\n")
			target := h(".config/systemd/user")
			if !slices.ContainsFunc(rt.DenyWrite, func(r agent.FSRule) bool { return r.Path == target }) {
				t.Fatalf("no built-in row for the systemd folder: %+v", rt.DenyWrite)
			}
			rows, err := decide.CompilePlane(rt)
			if err != nil {
				t.Fatalf("CompilePlane: %v", err)
			}
			if err := PlaneHoldable(rows); err != nil {
				t.Errorf("PlaneHoldable = %v, want held", err)
			}
			want := "fs.deny_write[" + target + "]"
			for _, n := range tc.held {
				p := h(n)
				i := slices.IndexFunc(rows.Protected, func(r decide.PlaneListenRow) bool {
					return r.Parent == filepath.Dir(p) && r.Name == filepath.Base(p)
				})
				if i < 0 {
					t.Errorf("no protected row for %s: %+v", p, rows.Protected)
					continue
				}
				if got := rows.RowName(rt, rows.Protected[i].Rule&0x1fff, decide.PlaneModify, 0); got != want {
					t.Errorf("the protected row for %s names %q, want %q", p, got, want)
				}
				if _, ok := rows.HeldAt(p); !ok {
					t.Errorf("HeldAt(%s) holds nothing", p)
				}
			}
			for _, d := range tc.renamed {
				if v := rows.Decide(h(d), decide.PlaneRename); v.Allow {
					t.Errorf("a rename of %s: %+v, want refused", h(d), v)
				}
			}
			for _, f := range tc.free {
				if v := rows.Decide(h(f), decide.PlaneModify); !v.Allow {
					t.Errorf("a write at %s: %+v, want allowed", h(f), v)
				}
				if _, ok := rows.HeldAt(h(f)); ok {
					t.Errorf("HeldAt(%s) holds a free name", h(f))
				}
			}
		})
	}
}
