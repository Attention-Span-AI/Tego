// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// moveFixture is a scope with its leaves, a cgroup.procs file in each (a plain directory has none), and a fake proc
// tree whose tasks name the cgroup lines given. The write to the deputy leaf's cgroup.procs lands in that file, so a
// read back sees it, as the kernel's listing would.
type moveFixture struct {
	c   Cgroup
	pid string
}

func newMoveFixture(t *testing.T, taskLines map[string]string) *moveFixture {
	t.Helper()
	fs := newTestFS(t)
	c, err := fs.Create("retriever", "r-move")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	for _, leaf := range []*Cgroup{c.Agent, c.Deputy} {
		if err := os.WriteFile(filepath.Join(leaf.Path, fileProcs), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = t.TempDir()
	t.Cleanup(func() { procRoot = old })
	const pid = "4242"
	for tid, line := range taskLines {
		dir := filepath.Join(procRoot, pid, "task", tid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &moveFixture{c: c, pid: pid}
}

// scopeLine is what a task's /proc cgroup line shows for leaf of the fixture's scope.
func (f *moveFixture) scopeLine(leaf string) string {
	return "/user.slice/" + filepath.Base(f.c.Path) + "/" + leaf
}

func TestMoveToDeputy(t *testing.T) {
	f := newMoveFixture(t, nil)
	// The tasks are written here, once the scope's name is known: three threads, all in the deputy leaf.
	for _, tid := range []string{"4242", "4243", "4244"} {
		dir := filepath.Join(procRoot, f.pid, "task", tid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+f.scopeLine("deputy")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := MoveToDeputy(f.c, 4242); err != nil {
		t.Fatalf("MoveToDeputy: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(f.c.Deputy.Path, fileProcs))
	if err != nil || strings.TrimSpace(string(got)) != f.pid {
		t.Fatalf("the deputy leaf's cgroup.procs holds %q, %v; want the pid written there", got, err)
	}
	if got, _ := os.ReadFile(filepath.Join(f.c.Agent.Path, fileProcs)); len(got) != 0 {
		t.Fatalf("the agent leaf's cgroup.procs holds %q", got)
	}
}

// A thread that the move left behind, or a pid that the kernel still lists in the agent leaf, is a move that failed.
func TestMoveToDeputyReadBackFails(t *testing.T) {
	cases := []struct {
		name   string
		lines  func(f *moveFixture) map[string]string
		agent  string // what the agent leaf's cgroup.procs lists after the move
		errHas string
	}{
		{"a thread left in the agent leaf", func(f *moveFixture) map[string]string {
			return map[string]string{"4242": f.scopeLine("deputy"), "4243": f.scopeLine("agent")}
		}, "", "not in the deputy leaf"},
		{"the whole process still in the agent leaf", func(f *moveFixture) map[string]string {
			return map[string]string{"4242": f.scopeLine("agent")}
		}, "", "not in the deputy leaf"},
		{"a leaf of another scope", func(f *moveFixture) map[string]string {
			return map[string]string{"4242": "/user.slice/run-other.scope/deputy"}
		}, "", "not in the deputy leaf"},
		{"the pid still listed in the agent leaf", func(f *moveFixture) map[string]string {
			return map[string]string{"4242": f.scopeLine("deputy")}
		}, "4242\n", "still in"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMoveFixture(t, nil)
			for tid, line := range tc.lines(f) {
				dir := filepath.Join(procRoot, f.pid, "task", tid)
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::"+line+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.agent != "" {
				if err := os.WriteFile(filepath.Join(f.c.Agent.Path, fileProcs), []byte(tc.agent), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			err := MoveToDeputy(f.c, 4242)
			if err == nil || !strings.Contains(err.Error(), tc.errHas) {
				t.Fatalf("MoveToDeputy = %v, want an error naming %q", err, tc.errHas)
			}
		})
	}
}

// The kernel refusing the write is the move's error, and a flat scope has nowhere to move to.
func TestMoveToDeputyRefusals(t *testing.T) {
	f := newMoveFixture(t, nil)
	if err := os.Remove(filepath.Join(f.c.Deputy.Path, fileProcs)); err != nil {
		t.Fatal(err)
	}
	if err := MoveToDeputy(f.c, 4242); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing cgroup.procs: %v", err)
	}
	if err := MoveToDeputy(Cgroup{Path: f.c.Path}, 4242); !errors.Is(err, ErrNoLeaves) {
		t.Errorf("a scope with no leaves: %v", err)
	}
}

// A thread that ended between the listing of the process's tasks and the read of its cgroup file is no task of it any
// more: it is skipped, and the move still reads back from the tasks that remain and from both cgroup.procs files. A
// process with no readable task at all is no move that was read back.
func TestMoveToDeputySkipsATaskThatVanished(t *testing.T) {
	f := newMoveFixture(t, nil)
	line := "0::" + f.scopeLine("deputy") + "\n"
	for tid, withFile := range map[string]bool{"4242": true, "4243": false} {
		dir := filepath.Join(procRoot, f.pid, "task", tid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if withFile {
			if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(line), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := MoveToDeputy(f.c, 4242); err != nil {
		t.Fatalf("a vanished task failed the move: %v", err)
	}
	if err := os.Remove(filepath.Join(procRoot, f.pid, "task", "4242", "cgroup")); err != nil {
		t.Fatal(err)
	}
	if err := MoveToDeputy(f.c, 4242); err == nil {
		t.Fatal("a move with no readable task read back")
	}
}
