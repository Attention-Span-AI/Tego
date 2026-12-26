// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// gitRepoAt makes a repository at dir with config as its .git/config.
func gitRepoAt(t *testing.T, dir, config string) {
	t.Helper()
	for _, d := range []string{".git/objects", ".git/refs", ".git/hooks"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{".git/HEAD": "ref: refs/heads/main\n", ".git/config": config} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// deepHooks makes a repository w/q whose relative core.hooksPath is lnk/d/.../d/hooks, 70 names deep, with w/q/lnk a
// link to w/q/real and the folders made beneath it; with planted, the repositories spendTheWalkShare makes beside it
// first.
func deepHooks(t *testing.T, w string, planted bool) {
	t.Helper()
	if planted {
		spendTheWalkShare(t, w)
	}
	deep := strings.Repeat("d/", 70) + "hooks"
	if err := os.MkdirAll(filepath.Join(w, "q", "real", deep), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w, "q", "real"), filepath.Join(w, "q", "lnk")); err != nil {
		t.Fatal(err)
	}
	gitRepoAt(t, filepath.Join(w, "q"), "[core]\n\thooksPath = lnk/"+deep+"\n")
}

// spendTheWalkShare makes 60 repositories beneath w, before q is made: what git reads in them (commondir and
// config.worktree, not there) spends the names the walks' repositories have, 104, so a repository the search takes up
// after them (places as near are taken in the order they were made) holds none.
func spendTheWalkShare(t *testing.T, w string) {
	t.Helper()
	for i := range 60 {
		gitRepoAt(t, filepath.Join(w, fmt.Sprintf("p%02d", i)), "[core]\n")
	}
}

// layLinkedFile makes the file dir/name beneath root and the link at link leading to dir, with link's folder.
func layLinkedFile(t *testing.T, root, link, dir, name string) {
	t.Helper()
	for _, d := range []string{dir, filepath.Dir(link)} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, dir, name), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, dir), filepath.Join(root, link)); err != nil {
		t.Fatal(err)
	}
}

// baselineDenyWrite is the machine config of a user layer in root whose baseline holds each of paths, relative to root,
// in fs.deny_write.
func baselineDenyWrite(t *testing.T, root string, paths []string) *config.Machine {
	t.Helper()
	quoted := make([]string, len(paths))
	for i, p := range paths {
		quoted[i] = strconv.Quote(filepath.Join(root, p))
	}
	if err := os.Chmod(root, 0o700); err != nil { // a layer's folder writable by others is not trusted
		t.Fatal(err)
	}
	layer := filepath.Join(root, "baseline.yaml")
	if err := os.WriteFile(layer, []byte("baseline:\n  fs:\n    deny_write: ["+strings.Join(quoted, ", ")+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, ds, err := config.LoadSources(config.Sources{User: layer}, filepath.Join(root, "home"), os.Getuid(), config.TrustAbort)
	if err != nil {
		t.Fatalf("machine: %v %v", err, ds)
	}
	return m
}

// TestThePlaneKeysEachSpellingOnce: the plane keys each spelling of a deny_write row spelled through a link once, built
// in, declared or the machine baseline's, whether or not the set holds that link by name, and compile --test's bpflsm
// column answers from the same rows. A write where the row lands is refused, and the link keeps its own row, which
// refuses its rename.
func TestThePlaneKeysEachSpellingOnce(t *testing.T) {
	t.Parallel()
	deepRefused := "w/q/real/" + strings.Repeat("d/", 70) + "hooks/pre-commit"
	for name, tc := range map[string]struct {
		lay      func(t *testing.T, root string)
		contract string
		refused  string // a write there is refused by the rows
		link     string // the link the spelling passes through, keyed at its own inode, whose rename is refused
		held     bool   // the set holds the link by its name (agent.FSRule.Names)
		baseline []string
	}{
		"walk share spent": {lay: func(t *testing.T, root string) {
			w := filepath.Join(root, "w")
			if err := os.MkdirAll(filepath.Join(w, "real", "hooks"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(w, "real"), filepath.Join(w, "lnk")); err != nil {
				t.Fatal(err)
			}
			spendTheWalkShare(t, w)
			gitRepoAt(t, filepath.Join(w, "q"), "[core]\n\thooksPath = "+filepath.Join(w, "lnk", "hooks")+"\n")
		}, contract: "fs:\n  write: [\"./w/\"]\n", refused: "w/real/hooks/pre-commit", link: "w/lnk"},
		"a long link name": {lay: func(t *testing.T, root string) {
			w := filepath.Join(root, "w")
			long := strings.Repeat("l", 108)
			if err := os.MkdirAll(filepath.Join(w, "real", "hooks"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(w, "real"), filepath.Join(w, long)); err != nil {
				t.Fatal(err)
			}
			gitRepoAt(t, filepath.Join(w, "q"), "[core]\n\thooksPath = "+filepath.Join(w, long, "hooks")+"\n")
		}, contract: "fs:\n  write: [\"./w/\"]\n", refused: "w/real/hooks/pre-commit", link: "w/" + strings.Repeat("l", 108)},
		"a deep hooksPath": {lay: func(t *testing.T, root string) { deepHooks(t, filepath.Join(root, "w"), false) },
			contract: "fs:\n  write: [\"./w/\"]\n", refused: deepRefused, link: "w/q/lnk", held: true},
		"a deep hooksPath, walk share spent": {lay: func(t *testing.T, root string) { deepHooks(t, filepath.Join(root, "w"), true) },
			contract: "fs:\n  write: [\"./w/\"]\n", refused: deepRefused, link: "w/q/lnk"},
		"declared": {lay: func(t *testing.T, root string) {
			h := filepath.Join(root, "home")
			for _, d := range []string{".config", "dots/app"} {
				if err := os.MkdirAll(filepath.Join(h, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(h, "dots/app/settings.toml"), []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(h, "dots/app"), filepath.Join(h, ".config/app")); err != nil {
				t.Fatal(err)
			}
		}, contract: "fs:\n  write: [\"./home/.config/\", \"./home/dots/\"]\n  deny_write: [\"./home/.config/app/settings.toml\"]\n",
			refused: "home/dots/app/settings.toml", link: "home/.config/app"},
		"baseline, out of every entry": {lay: func(t *testing.T, root string) {
			layLinkedFile(t, root, "home/w/lnk", "etc/app", "conf")
		}, contract: "fs:\n  write: [\"./home/w/\"]\n", baseline: []string{"home/w/lnk/conf"}, refused: "etc/app/conf", link: "home/w/lnk"},
		"baseline, beneath a declared entry": {lay: func(t *testing.T, root string) {
			layLinkedFile(t, root, "home/cfg/app", "home/dots/app", "conf")
		}, contract: "tier: cgroup\nfs:\n  write: [\"./home/cfg/\", \"./home/dots/\"]\n  deny_write: [\"./home/dots/app/\"]\n",
			baseline: []string{"home/cfg/app/conf"}, refused: "home/dots/app/conf", link: "home/cfg/app"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			tc.lay(t, root)
			m, extra := config.Builtin(), []agent.CompileOption(nil)
			if tc.baseline != nil {
				// A baseline's coverage is established from the mount table.
				m, extra = baselineDenyWrite(t, root, tc.baseline), []agent.CompileOption{agent.WithMountInfo("/proc/self/mountinfo")}
			}
			rt := compileProjectOn(t, root, tc.contract, m, extra...)
			link := filepath.Join(root, tc.link)
			held := false
			for _, r := range rt.DenyWrite {
				held = held || slices.ContainsFunc(r.Names, func(n agent.HeldName) bool { return n.Path == link })
			}
			if held != tc.held {
				t.Errorf("the set holds %s by its name: %v, want %v", tc.link, held, tc.held)
			}
			rows, err := decide.CompilePlane(rt)
			if err != nil {
				t.Fatalf("CompilePlane: %v", err)
			}
			if err := PlaneHoldable(rows); err != nil {
				t.Errorf("PlaneHoldable = %v, want held", err)
			}
			if err := decide.NewPlaneEvaluator(rt).Err(); err != nil {
				t.Errorf("compile --test's bpflsm column: %v", err)
			}
			if v := rows.Decide(filepath.Join(root, tc.refused), decide.PlaneModify); v.Allow {
				t.Errorf("a write at %s: %+v, want refused", tc.refused, v)
			}
			if _, ok := slices.BinarySearch(rows.NoFollow, link); !ok {
				t.Errorf("the link %s is not keyed at its own inode: %v", tc.link, rows.NoFollow)
			}
			if v := rows.Decide(link, decide.PlaneRename); v.Allow {
				t.Errorf("a rename of the link %s: %+v, want refused", tc.link, v)
			}
		})
	}
}
