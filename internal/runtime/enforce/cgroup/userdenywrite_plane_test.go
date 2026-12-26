// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestPlaneHoldsDenyWriteEntriesThatAreOneFile: two deny_write entries on two hard links of one file, and two on their way
// through two hard links of one symlink, are one row to the kernel, so the plane holds the table; with reads of one of
// the names refused the two rows answer differently, and it does not. Entries not there yet leave the table held too.
func TestPlaneHoldsDenyWriteEntriesThatAreOneFile(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out")
	if err := os.MkdirAll(filepath.Join(out, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(out, "l1")); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{"a": "b", "l1": "l2"} {
		if err := os.Link(filepath.Join(out, from), filepath.Join(out, to)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("real/later", filepath.Join(out, "gone")); err != nil { // an entry that leads to nothing yet
		t.Fatal(err)
	}
	const fs = "fs:\n  write: [\"./out/\"]\n  deny_write: [\"./out/a\", \"./out/b\", \"./out/l1/x\", \"./out/l2/y\", \"./out/new\", \"./out/gone\"]\n"
	rt := compileProject(t, root, fs)
	rows, err := decide.CompilePlane(rt)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"l1", "l2", "gone"} {
		if !slices.Contains(rows.NoFollow, filepath.Join(out, name)) {
			t.Fatalf("NoFollow %v, want the link %s keyed at its own inode", rows.NoFollow, name)
		}
	}
	if err := PlaneHoldable(rows); err != nil {
		t.Errorf("PlaneHoldable = %v, want held", err)
	}
	rows, err = decide.CompilePlane(compileProject(t, root, fs+"  deny_read: [\"./out/b\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := PlaneHoldable(rows); !errors.Is(err, ErrPlaneSharedInode) {
		t.Errorf("PlaneHoldable with reads of one name refused = %v, want ErrPlaneSharedInode", err)
	}
}

// compileProject compiles contract, the body of a version 0 contract, in the project root as tego run does, with its
// state beneath root.
func compileProject(t *testing.T, root, contract string) *agent.RuleTable {
	t.Helper()
	return compileProjectOn(t, root, contract, config.Builtin())
}

// compileProjectOn is compileProject on the machine config m, with extra after its own options.
func compileProjectOn(t *testing.T, root, contract string, m *config.Machine, extra ...agent.CompileOption) *agent.RuleTable {
	t.Helper()
	for _, d := range []string{"home", "ledger"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, "agent.yaml")
	data := []byte("version: 0\nname: t\ncommand: [\"/bin/true\"]\n" + contract)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	c, ds, err := agent.LoadBytes(path, data, nil)
	if err != nil {
		t.Fatalf("load: %v %v", err, ds)
	}
	m.LedgerRoot.Value = filepath.Join(root, "ledger")
	opts := []agent.CompileOption{agent.WithCwd(root), agent.WithHome(filepath.Join(root, "home")), agent.WithMountInfo(""), agent.Offline()}
	rt, ds, err := agent.Compile(c, m, append(opts, extra...)...)
	if err != nil {
		t.Fatalf("compile: %v %v", err, ds)
	}
	return rt
}

// TestPlaneHoldsLinkedFilesOfDenyWrite at the plane's own check: a table whose deny_write
// directory holds two names of one file, or a file that is another keyed row's file under another name, is one the
// plane holds (PlaneHoldable), where both names were keyed and the table ran on the fanotify listener at tier cgroup
// and was refused at tier bpflsm. The shapes: two hooks linked to each other beneath .git/hooks with no fs.deny_write
// at all (R20 alone); a file beneath an fs.deny_write directory linked to an fs.deny_write file entry; two names of one
// file beneath the directory entry, one of them with a third name outside it, which the plane keys once.
func TestPlaneHoldsLinkedFilesOfDenyWrite(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "repo")
	deploy, hooks := filepath.Join(repo, "deploy"), filepath.Join(repo, ".git", "hooks")
	for _, d := range []string{deploy, hooks, filepath.Join(repo, ".git", "objects"), filepath.Join(repo, ".git", "refs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, body := range map[string]string{
		filepath.Join(repo, ".git", "HEAD"): "ref: refs/heads/main\n", filepath.Join(repo, ".git", "config"): "[core]\n",
		filepath.Join(hooks, "pre-commit"): "#!/bin/sh\n", filepath.Join(repo, "conf.yml"): "x", filepath.Join(deploy, "a"): "x",
		filepath.Join(deploy, "x"): "x",
	} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for alias, src := range map[string]string{
		filepath.Join(hooks, "pre-push"): filepath.Join(hooks, "pre-commit"),
		filepath.Join(deploy, "conf"):    filepath.Join(repo, "conf.yml"),
		filepath.Join(deploy, "b"):       filepath.Join(deploy, "a"),
		filepath.Join(deploy, "x2"):      filepath.Join(deploy, "x"), filepath.Join(repo, "x-alias"): filepath.Join(deploy, "x"),
	} {
		if err := os.Link(src, alias); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		contract string
		linked   []string
		refused  []string // a write at each is refused by the rows' walk
	}{
		"r20-alone": {contract: "fs:\n  write: [\"./repo/\"]\n", refused: []string{filepath.Join(hooks, "pre-push")}},
		"deny-write": {contract: "fs:\n  write: [\"./repo/\"]\n  deny_write: [\"./repo/conf.yml\", \"./repo/deploy/\"]\n",
			linked: []string{filepath.Join(deploy, "x")}, refused: []string{filepath.Join(hooks, "pre-push"), filepath.Join(deploy, "b"),
				filepath.Join(deploy, "conf"), filepath.Join(deploy, "x")}},
	} {
		rt := compileProject(t, root, tc.contract)
		if !slices.Equal(rt.DenyWriteLinked, tc.linked) {
			t.Errorf("%s: DenyWriteLinked %v, want %v", name, rt.DenyWriteLinked, tc.linked)
		}
		rows, err := decide.CompilePlane(rt)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := PlaneHoldable(rows); err != nil {
			t.Errorf("%s: PlaneHoldable = %v, want held", name, err)
		}
		for _, p := range tc.refused {
			if v := rows.Decide(p, decide.PlaneModify); v.Allow {
				t.Errorf("%s: a write at %s: %+v, want refused", name, p, v)
			}
		}
	}
}
