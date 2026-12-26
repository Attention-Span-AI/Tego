// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// layDotfilesHome lays out f's home as a dotfiles setup: ~/.config/systemd and ~/.config/git are links into ~/dots, which
// no write entry of the tests grants; ~/.config/environment.d and ~/.config/fish are not there; ~/.profile leads into
// ~/dots2 through the link ~/dots2/sub, and ~/.zshenv to ~/dots2/zshenv, which is not there yet. It returns the contract
// line that writes ~/.config, ~/.local and ~/dots2 and the project folder out/, which is a repository with no
// config.worktree, .claude or .mcp.json.
func layDotfilesHome(t *testing.T, f *fixture) string {
	t.Helper()
	h := func(rel string) string { return filepath.Join(f.home, rel) }
	for _, d := range []string{h(".config"), h(".local/share"), h("dots/systemd/user"), h("dots/git"), h("dots2/real"),
		filepath.Join(f.project, "out", ".git", "hooks"), filepath.Join(f.project, "out", ".git", "objects"),
		filepath.Join(f.project, "out", ".git", "refs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, body := range map[string]string{h("dots/git/config"): "[user]\n", h("dots2/real/profile"): "x\n",
		filepath.Join(f.project, "out", ".git", "HEAD"): "ref: refs/heads/main\n", filepath.Join(f.project, "out", ".git", "config"): "[core]\n"} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{h(".config/systemd"): "../dots/systemd", h(".config/git"): "../dots/git",
		h(".profile"): "dots2/sub/profile", h("dots2/sub"): "real", h(".zshenv"): "dots2/zshenv"} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	return fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q, %q, %q, \"./out/\"]\n",
		h(".config"), h(".local"), h("dots2"))
}

// heldRow is the built-in row at path, and whether there is one.
func heldRow(rt *RuleTable, path string) (FSRule, bool) {
	i := slices.IndexFunc(rt.DenyWrite, func(r FSRule) bool { return r.BuiltinRule == "" && r.Path == path })
	if i < 0 {
		return FSRule{}, false
	}
	return rt.DenyWrite[i], true
}

// TestTheSetHoldsTheNamesOnTheWay is ADR 0177's compile half: a symlink on the way to a target of the built-in deny_write
// set, in a folder a write entry covers, and a target that is not there yet, are held by name (FSRule.Names), whatever
// the target is: a systemd unit folder or git config behind a dotfiles link, environment.d and fish config not made yet,
// a link inside the writable folder a shell file leads into, a link's target not made yet, the harness settings at a
// repository's root and a git directory's config.worktree. The table's own predicate refuses removing, renaming or
// making each name, and making anything beneath a name not there, and leaves the folder's other names alone. A shell
// startup name at a write entry's root that is not there is no place, and neither is a harness folder not there at the
// root of a write entry that is no repository.
func TestTheSetHoldsTheNamesOnTheWay(t *testing.T) {
	f := newFixture(t)
	rt, ds := f.compile(f.load(layDotfilesHome(t, f)))
	h := func(rel string) string { return filepath.Join(f.home, rel) }
	out := filepath.Join(f.project, "out")
	for _, c := range []struct {
		row     string
		names   []HeldName
		missing bool
	}{
		{h(".config/systemd/user"), []HeldName{{Path: h(".config/systemd")}}, false},
		{h(".config/git/config"), []HeldName{{Path: h(".config/git")}}, false},
		{h(".config/environment.d"), []HeldName{{Path: h(".config/environment.d"), Missing: true}}, true},
		{h(".config/fish/config.fish"), []HeldName{{Path: h(".config/fish"), Missing: true}}, true},
		{h(".profile"), []HeldName{{Path: h("dots2/sub")}}, false},
		{h(".zshenv"), []HeldName{{Path: h("dots2/zshenv"), Missing: true}}, true},
		{filepath.Join(out, ".claude"), []HeldName{{Path: filepath.Join(out, ".claude"), Missing: true}}, true},
		{filepath.Join(out, ".mcp.json"), []HeldName{{Path: filepath.Join(out, ".mcp.json"), Missing: true}}, true},
		{filepath.Join(out, ".git", "config.worktree"), []HeldName{{Path: filepath.Join(out, ".git", "config.worktree"), Missing: true}}, true},
	} {
		r, ok := heldRow(rt, c.row)
		if !ok {
			t.Errorf("no built-in row at %s\nrows %v\n%s", c.row, denyWritePaths(rt), render(ds))
			continue
		}
		if !slices.Equal(r.Names, c.names) || r.Missing != c.missing || !r.BuiltIn || !r.Unenforced {
			t.Errorf("%s: names %+v missing %v, want %+v %v (%+v)", c.row, r.Names, r.Missing, c.names, c.missing, r)
		}
	}
	if _, ok := heldRow(rt, filepath.Join(out, ".bashrc")); ok {
		t.Errorf("a shell startup name not there at a write entry's root became a target: %v", missingPaths(rt))
	}
	if _, ok := heldRow(rt, h(".config/.claude")); ok {
		t.Errorf("a harness folder not there at the root of a write entry that is no repository became a target: %v", missingPaths(rt))
	}
	for _, c := range []struct {
		what string
		p    string
		make bool
		want bool
	}{
		{"remove the link on the way", h(".config/systemd"), false, true},
		{"make the link's name anew", h(".config/systemd"), true, true},
		{"remove the link inside the writable folder", h("dots2/sub"), false, true},
		{"make environment.d", h(".config/environment.d"), true, true},
		{"write beneath environment.d", h(".config/environment.d/a.conf"), false, true},
		{"make fish's folder", h(".config/fish"), true, true},
		{"make the link's target", h("dots2/zshenv"), true, true},
		{"make .claude", filepath.Join(out, ".claude"), true, true},
		{"write in .claude", filepath.Join(out, ".claude", "settings.json"), false, true},
		{"make a folder beside the names", h(".config/other-app"), true, false},
		{"write a file beside the names", h("dots2/notes"), false, false},
		{"write a project file", filepath.Join(out, "main.go"), false, false},
	} {
		var ok bool
		if c.make {
			_, ok = rt.DenyWriteNameTarget(c.p)
		} else {
			_, ok = rt.DenyWriteTarget(c.p, false)
		}
		if ok != c.want {
			t.Errorf("%s (%s): held %v, want %v", c.what, c.p, ok, c.want)
		}
	}
	if _, ok := rt.DenyWriteTarget(h(".config"), true); !ok {
		t.Errorf("a rename of the folder holding a held name is not refused")
	}
	// What a person reads: the link on the way in the target's own warning; of the places not there, nothing by default
	// (run_start's best_effort carries the cell), which TestPlacesNotThereUnderAssuranceKernel holds against.
	text := render(ds)
	if !strings.Contains(text, "the link "+h(".config/systemd")+" on the way is held as well") {
		t.Errorf("the systemd target's warning does not name the link on its way:\n%s", text)
	}
	if strings.Contains(text, "reaches places not there yet") {
		t.Errorf("fs.assurance best-effort: compile names the places not there yet:\n%s", text)
	}
	if got := rt.BestEffortCellsAt(backend.TierLandlock, ""); !slices.Contains(got, BestEffortDenyWrite) {
		t.Errorf("run_start's best_effort at tier landlock %v lacks %s", got, BestEffortDenyWrite)
	}
}

// TestNamingAPlaceInFSWriteLiftsItsName: a write entry at a place not there yet grants it on purpose, as for every
// target: the place and its name leave the set (the run makes the entry's folder), and the rest stay.
func TestNamingAPlaceInFSWriteLiftsItsName(t *testing.T) {
	f := newFixture(t)
	config := filepath.Join(f.home, ".config")
	if err := os.MkdirAll(config, 0o755); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(config, "environment.d")
	rt, ds := f.compile(f.load(fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q, %q]\n", config, env)))
	if r, ok := heldRow(rt, env); ok {
		t.Errorf("environment.d, named in fs.write, is still held: %+v", r)
	}
	if _, ok := rt.DenyWriteNameTarget(env); ok {
		t.Errorf("making environment.d, named in fs.write, is refused")
	}
	if _, ok := heldRow(rt, filepath.Join(config, "systemd", "user")); !ok {
		t.Errorf("the other places are no longer held: %v\n%s", denyWritePaths(rt), render(ds))
	}
}

// TestPlacesNotThereUnderAssuranceKernel: under fs.assurance: kernel pinned to tier landlock, which has no kernel decision
// plane, a write entry over places not there yet is a compile error, once per entry, as every target there is (ADR 0041 D1
// (a)); pinned to tier bpflsm, which holds every name in the kernel, compile says nothing of them.
func TestPlacesNotThereUnderAssuranceKernel(t *testing.T) {
	f := newFixture(t)
	config := filepath.Join(f.home, ".config")
	if err := os.MkdirAll(config, 0o755); err != nil {
		t.Fatal(err)
	}
	contract := fmt.Sprintf("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%q]\n  assurance: kernel\n", config)
	_, ds, _ := f.compileErr(f.load(contract))
	var errs int
	for _, d := range ds {
		if strings.Contains(d.Message, "reaches places not there yet") {
			if d.Severity != SeverityError || !strings.Contains(d.Message, "every run of this contract is refused") {
				t.Errorf("fs.assurance: kernel at tier landlock: %+v, want an error", d)
			}
			errs++
		}
	}
	if errs != 1 {
		t.Errorf("%d findings of places not there, want one for the one entry:\n%s", errs, render(ds))
	}
	pinned := strings.Replace(contract, "tier: landlock", "tier: bpflsm", 1)
	rt, ds, err := f.compileErr(f.load(pinned), WithTiers(backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM))
	if err != nil {
		t.Fatalf("pinned to bpflsm: %v\n%s", err, render(ds))
	}
	if _, ok := heldRow(rt, filepath.Join(config, "environment.d")); !ok {
		t.Errorf("pinned to bpflsm, environment.d is not held: %v", denyWritePaths(rt))
	}
	for _, d := range ds {
		if strings.Contains(d.Message, "reaches places not there yet") {
			t.Errorf("a table held at tier bpflsm is told of places the kernel holds: %+v", d)
		}
	}
}

// TestHeldNamesHaveABudget: past the fixed targets' share of names (maxHeldFixed), a target that needs a name is not
// held, and compile says so at the entry, as a warning, and as an error under fs.assurance: kernel, since no tier would
// hold it.
func TestHeldNamesHaveABudget(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var entries []string
	// Each folder is a repository with none of the nine harness and editor names made, no config.worktree, no commondir
	// and no HEAD at its root: twenty of them ask for 240 names, one a target.
	for i := range 20 {
		d := filepath.Join(f.project, "w", fmt.Sprint(i))
		gitRepo(t, f, d)
		entries = append(entries, fmt.Sprintf("%q", d))
	}
	contract := "version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [" + strings.Join(entries, ", ") + "]\n"
	rt, ds := f.compile(f.load(contract))
	held := 0
	for _, r := range rt.DenyWrite {
		held += len(r.Names)
	}
	if held != maxHeldFixed {
		t.Errorf("%d names held, want the fixed targets' share, %d", held, maxHeldFixed)
	}
	over := 0
	for _, d := range ds {
		if strings.Contains(d.Message, "are not held by every name") {
			over++
			if d.Severity != SeverityWarning {
				t.Errorf("past the budget: %+v, want a warning", d)
			}
		}
	}
	if over == 0 {
		t.Errorf("past the budget compile says nothing:\n%s", render(ds))
	}
	_, ds, _ = f.compileErr(f.load(contract + "  assurance: kernel\n"))
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return strings.Contains(d.Message, "are not held by every name") && d.Severity == SeverityError
	}) {
		t.Errorf("past the budget under fs.assurance: kernel: no error\n%s", render(ds))
	}
}
