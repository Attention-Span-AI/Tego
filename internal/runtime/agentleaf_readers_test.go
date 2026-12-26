// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
)

// leafTree is a launched run's scope in a temporary directory, with the leaves the product makes, and a cgroup.events
// file in each that says whether it is populated: the open deputy keeps the scope and its own leaf populated for as
// long as the run lasts, the agent's leaf says what the agent has left.
type leafTree struct {
	cg cgroup.Cgroup
}

func newLeafTree(t *testing.T, scopePopulated, agentPopulated, deputyPopulated bool) *leafTree {
	t.Helper()
	fs, err := cgroup.NewAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cg, err := fs.Create("retriever", "r-leaf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cg.Close() })
	lt := &leafTree{cg: cg}
	lt.set(t, cg.Path, scopePopulated)
	lt.set(t, cg.Agent.Path, agentPopulated)
	lt.set(t, cg.Deputy.Path, deputyPopulated)
	return lt
}

func (lt *leafTree) set(t *testing.T, dir string, populated bool) {
	t.Helper()
	v := "populated 0\nfrozen 0\n"
	if populated {
		v = "populated 1\nfrozen 0\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte(v), 0o644); err != nil {
		t.Fatal(err)
	}
}

// With the open deputy in its own leaf, the run is gone when the agent's leaf is empty, whatever the scope and the
// deputy's leaf say.
func TestRunGoneReadsTheAgentLeaf(t *testing.T) {
	r := &runner{log: slog.New(slog.DiscardHandler)}
	lt := newLeafTree(t, true, false, true)
	r.cg = lt.cg
	if !r.runGone() {
		t.Error("the agent's leaf is empty and only the deputy is left: the run is gone")
	}
	lt.set(t, lt.cg.Agent.Path, true)
	if r.runGone() {
		t.Error("the agent's leaf is populated: the run is not gone")
	}
	if (&runner{}).runGone() {
		t.Error("a run with no cgroup to read is not known to be gone")
	}
	if err := os.Remove(filepath.Join(lt.cg.Agent.Path, "cgroup.events")); err != nil {
		t.Fatal(err)
	}
	if r.runGone() {
		t.Error("an agent leaf whose cgroup.events cannot be read is not known to be gone")
	}
}

// waitRecorder is a cgroup manager that records the cgroups it is asked to wait on.
type waitRecorder struct {
	*fakeCgroups
	waits []string
}

func (w *waitRecorder) WaitEmpty(_ context.Context, c cgroup.Cgroup) error {
	w.waits = append(w.waits, c.Path)
	return nil
}

// The wait for the agent's descendants after the agent's main process exited reads the agent's leaf: the scope is never
// empty while the open deputy lives, and the deputy is no process of the agent.
func TestEndWithMainWaitsOnTheAgentLeaf(t *testing.T) {
	lt := newLeafTree(t, true, false, true)
	w := &waitRecorder{fakeCgroups: &fakeCgroups{}}
	r := &runner{log: slog.New(slog.DiscardHandler), cg: lt.cg, cgm: w, stopGrace: time.Second}
	if r.endWithMain(context.Background()) {
		t.Fatal("endWithMain killed a tree that was empty")
	}
	if len(w.waits) != 1 || w.waits[0] != lt.cg.Agent.Path {
		t.Errorf("waited on %v, want the agent leaf %s", w.waits, lt.cg.Agent.Path)
	}
	if w.killed != 0 {
		t.Errorf("the scope was killed %d times", w.killed)
	}
}

func TestAwaitAgentEmptyWaitsOnTheAgentLeaf(t *testing.T) {
	lt := newLeafTree(t, true, false, true)
	w := &waitRecorder{fakeCgroups: &fakeCgroups{}}
	r := &runner{log: slog.New(slog.DiscardHandler), cg: lt.cg, cgm: w}
	r.awaitAgentEmpty(context.Background()) // no deputy: nothing to wait for
	if len(w.waits) != 0 {
		t.Fatalf("waited with no deputy: %v", w.waits)
	}
	f := newDeputyPlaceFixture(t, true)
	r.deputy = f.r.deputy
	r.awaitAgentEmpty(context.Background())
	if len(w.waits) != 1 || w.waits[0] != lt.cg.Agent.Path {
		t.Errorf("waited on %v, want the agent leaf %s", w.waits, lt.cg.Agent.Path)
	}
}

// What the run_end detail names is read from the agent's tree: every process in it, each by pid and name, the
// processes of the cgroups beneath it counted, and none from outside it.
func TestTreeProcessesNamesTheWholeTree(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	self := strconv.Itoa(os.Getpid())
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(self+"\n999999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "cgroup.procs"), []byte("999998\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, found := treeProcesses(dir)
	if !found || !strings.HasPrefix(got, "3 processes: "+self+" ") || !strings.Contains(got, "999999 ?") || !strings.Contains(got, "999998 ?") {
		t.Errorf("treeProcesses = %q, %v", got, found)
	}
	if got, found := treeProcesses(t.TempDir()); found || got != "" {
		t.Errorf("an empty tree is %q, %v", got, found)
	}
}

// What the sources are told of the run names the agent's leaf and both leaves' ids, besides the scope.
func TestRunRefNamesTheAgentLeaf(t *testing.T) {
	lt := newLeafTree(t, true, true, true)
	r := &runner{log: slog.New(slog.DiscardHandler), cg: lt.cg}
	ref := r.ref()
	if ref.CgroupID != lt.cg.ID || ref.CgroupPath != lt.cg.Path {
		t.Errorf("the scope is %d %s, want %d %s", ref.CgroupID, ref.CgroupPath, lt.cg.ID, lt.cg.Path)
	}
	if ref.AgentCgroupID != lt.cg.Agent.ID || ref.AgentCgroupPath != lt.cg.Agent.Path {
		t.Errorf("the agent's leaf is %d %s, want %d %s", ref.AgentCgroupID, ref.AgentCgroupPath, lt.cg.Agent.ID, lt.cg.Agent.Path)
	}
	if len(ref.LeafCgroupIDs) != 2 || ref.LeafCgroupIDs[0] != lt.cg.Agent.ID || ref.LeafCgroupIDs[1] != lt.cg.Deputy.ID {
		t.Errorf("leaf ids %v", ref.LeafCgroupIDs)
	}
	flat := &runner{log: slog.New(slog.DiscardHandler), cg: cgroup.Cgroup{Path: "/x/adopt-1.scope", ID: 9}}
	if got := flat.ref(); got.AgentCgroupID != 9 || got.AgentCgroupPath != "/x/adopt-1.scope" || len(got.LeafCgroupIDs) != 0 {
		t.Errorf("a flat scope's agent root is the scope itself with no leaf ids, got %+v", got)
	}
}

// errWaiter is a cgroup manager whose wait fails.
type errWaiter struct{ *fakeCgroups }

func (errWaiter) WaitEmpty(context.Context, cgroup.Cgroup) error {
	return errors.New("cgroup.events unreadable")
}

// A wait for the agent's leaf that fails for a reason of its own is logged, not dropped; one that ends with the run's
// context is not news.
func TestAwaitAgentEmptySaysAFailedWait(t *testing.T) {
	lt := newLeafTree(t, true, false, true)
	var logged strings.Builder
	r := &runner{log: slog.New(slog.NewTextHandler(&logged, nil)), cg: lt.cg, cgm: errWaiter{&fakeCgroups{}}}
	r.deputy = newDeputyPlaceFixture(t, true).r.deputy
	r.awaitAgentEmpty(context.Background())
	if !strings.Contains(logged.String(), "cgroup.events unreadable") {
		t.Errorf("the failed wait was not logged: %q", logged.String())
	}
	logged.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.awaitAgentEmpty(ctx)
	if logged.Len() != 0 {
		t.Errorf("a wait ended by the run's context was logged: %q", logged.String())
	}
}
