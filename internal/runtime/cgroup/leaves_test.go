// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// A launched run's scope gets two leaves, agent and deputy, made with it and opened like it (ADR 0161).
func TestCreateMakesTwoLeaves(t *testing.T) {
	fs := newTestFS(t)
	c, err := fs.Create("retriever", "r-leaf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.Agent == nil || c.Deputy == nil {
		t.Fatalf("leaves: agent %v deputy %v", c.Agent, c.Deputy)
	}
	for name, leaf := range map[string]*Cgroup{"agent": c.Agent, "deputy": c.Deputy} {
		want := filepath.Join(c.Path, name)
		if leaf.Path != want {
			t.Errorf("%s leaf path %s want %s", name, leaf.Path, want)
		}
		var st unix.Stat_t
		if err := unix.Stat(want, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			t.Fatalf("%s is not a directory: %v", want, err)
		}
		if leaf.ID != st.Ino || leaf.ID == c.ID {
			t.Errorf("%s leaf id %d: want its own inode %d, not the scope's %d", name, leaf.ID, st.Ino, c.ID)
		}
		if leaf.dir == nil {
			t.Errorf("%s leaf has no directory descriptor", name)
		}
	}
	if got := c.AgentTree(); got.Path != c.Agent.Path || got.ID != c.Agent.ID {
		t.Errorf("AgentTree = %s, want the agent leaf %s", got.Path, c.Agent.Path)
	}
	if ids := c.LeafIDs(); len(ids) != 2 || ids[0] != c.Agent.ID || ids[1] != c.Deputy.ID {
		t.Errorf("LeafIDs = %v, want the agent's then the deputy's", ids)
	}
	// The scope delegates no controller to its leaves, so a process may sit in a leaf (cgroup-v2.rst, "No Internal
	// Process Constraint"); making the leaves must not have written the scope's subtree_control.
	if _, err := os.Stat(filepath.Join(c.Path, fileSubtreeCtl)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the scope's %s was written: %v", fileSubtreeCtl, err)
	}
}

// An adopted scope (ADR 0055) stays one flat cgroup: no leaves, and the agent's tree is the scope.
func TestCreateScopeHasNoLeaves(t *testing.T) {
	fs := newTestFS(t)
	c, err := fs.CreateScope("retriever", "r-flat", "adopt-r-flat.scope")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.Agent != nil || c.Deputy != nil {
		t.Fatalf("an adopted scope got leaves: %v %v", c.Agent, c.Deputy)
	}
	if got := c.AgentTree(); got.Path != c.Path || got.ID != c.ID {
		t.Errorf("AgentTree = %s, want the scope %s", got.Path, c.Path)
	}
	if ids := c.LeafIDs(); len(ids) != 0 {
		t.Errorf("LeafIDs = %v, want none", ids)
	}
	entries, err := os.ReadDir(c.Path)
	if err != nil || len(entries) != 0 {
		t.Errorf("the adopted scope holds %v, %v", entries, err)
	}
}

// Remove takes the leaves with the scope and Close closes their descriptors; a second Close is a no-op.
func TestRemoveTakesTheLeaves(t *testing.T) {
	fs := newTestFS(t)
	c, err := fs.Create("retriever", "r-gone")
	if err != nil {
		t.Fatal(err)
	}
	agent, deputy := *c.Agent, *c.Deputy
	if err := fs.Remove(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{c.Path, agent.Path, deputy.Path} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still exists after Remove: %v", p, err)
		}
	}
	for name, leaf := range map[string]Cgroup{"agent": agent, "deputy": deputy} {
		if err := leaf.dir.Borrow(func(int) error { return nil }); !errors.Is(err, sys.ErrClosed) {
			t.Errorf("the %s leaf's descriptor is still open after Remove: %v", name, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Errorf("a second Close: %v", err)
	}
}

// A leaf that cannot be made leaves nothing behind: the first leaf is removed again with its descriptor closed.
func TestMakeLeavesFailureUndoesTheFirst(t *testing.T) {
	fs := newTestFS(t)
	scope := filepath.Join(fs.Root(), "scope")
	if err := os.Mkdir(scope, 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := fs.open(scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	// A file where the deputy leaf goes: its mkdir fails after the agent leaf was made.
	if err := os.WriteFile(filepath.Join(scope, "deputy"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	err = fs.makeLeaves(&c)
	if !errors.Is(err, unix.EEXIST) {
		t.Fatalf("makeLeaves = %v, want EEXIST", err)
	}
	if c.Agent != nil || c.Deputy != nil {
		t.Errorf("a failed makeLeaves left leaves in the value: %v %v", c.Agent, c.Deputy)
	}
	if _, err := os.Stat(filepath.Join(scope, "agent")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the agent leaf was left behind: %v", err)
	}
}

// A scope found again by its path has its leaves filled in when both directories are there, and is left whole when
// they are not (an adoption's scope, or one made before the leaves).
func TestWithLeavesByPath(t *testing.T) {
	fs := newTestFS(t)
	made, err := fs.Create("retriever", "r-found")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = made.Close() })
	found := Cgroup{Path: made.Path}.WithLeaves()
	if found.Agent == nil || found.Deputy == nil || found.AgentTree().Path != made.Agent.Path {
		t.Fatalf("leaves of %s: agent %v deputy %v", made.Path, found.Agent, found.Deputy)
	}
	flat, err := fs.CreateScope("retriever", "r-flat2", "adopt-r-flat2.scope")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = flat.Close() })
	if got := (Cgroup{Path: flat.Path}).WithLeaves(); got.Agent != nil || got.AgentTree().Path != flat.Path {
		t.Errorf("a flat scope got leaves: %v", got.Agent)
	}
	if got := (Cgroup{}).WithLeaves(); got.Agent != nil {
		t.Errorf("an empty value got leaves")
	}
	// Only one of the two directories: not a split scope.
	if err := os.Remove(filepath.Join(made.Path, "deputy")); err != nil {
		t.Fatal(err)
	}
	if got := (Cgroup{Path: made.Path}).WithLeaves(); got.Agent != nil {
		t.Errorf("a scope with one leaf directory got leaves")
	}
}

// A scope found again by its path (the sweep, tego stop, tego gc) is removed with its leaves, though the Cgroup holds no
// descriptor of either.
func TestRemoveByPathTakesTheLeaves(t *testing.T) {
	fs := newTestFS(t)
	made, err := fs.Create("retriever", "r-bypath")
	if err != nil {
		t.Fatal(err)
	}
	path, agent, deputy := made.Path, made.Agent.Path, made.Deputy.Path
	if err := made.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fs.Remove(context.Background(), Cgroup{Path: path}.WithLeaves()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, agent, deputy} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived: %v", p, err)
		}
	}
}
