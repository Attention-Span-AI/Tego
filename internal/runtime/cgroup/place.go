// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// ErrNoLeaves is a move into a leaf of a scope that has none (an adopted scope, or a Cgroup built by hand).
var ErrNoLeaves = errors.New("cgroup: the scope has no leaves")

// procRoot is the proc filesystem MoveToDeputy reads the move back from; a test points it at a fake tree.
var procRoot = "/proc"

// MoveToDeputy moves the process pid, every thread of it, into the scope's deputy leaf and reads the move back: each
// task's /proc cgroup line must name the deputy leaf of this scope, the leaf's cgroup.procs must list pid and the
// agent leaf's must not. The kernel moves a thread group under its lock, so no thread is left behind; the pid, its
// start time and its credentials are not changed by a move. The writer's access to the destination's and the common
// ancestor's cgroup.procs is checked with the writer's own credentials, here the launcher's, who made both.
//
// A move that fails, or reads back wrong, is an error and the process may be anywhere: the caller ends it (ADR 0161).
func MoveToDeputy(c Cgroup, pid int) error {
	if c.Deputy == nil || c.Agent == nil {
		return ErrNoLeaves
	}
	if err := writeControl(*c.Deputy, fileProcs, strconv.Itoa(pid)); err != nil {
		return fmt.Errorf("cgroup: move %d into %s: %w", pid, c.Deputy.Path, err)
	}
	return checkMoved(c, pid)
}

// checkMoved reads the move of pid into c's deputy leaf back from the kernel, from three places that must agree.
func checkMoved(c Cgroup, pid int) error {
	tasks, err := os.ReadDir(filepath.Join(procRoot, strconv.Itoa(pid), "task"))
	if err != nil {
		return fmt.Errorf("cgroup: read back the move of %d: %w", pid, err)
	}
	if len(tasks) == 0 {
		return fmt.Errorf("cgroup: read back the move of %d: no task", pid)
	}
	scope := filepath.Base(c.Path)
	read := 0
	for _, t := range tasks {
		raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "task", t.Name(), "cgroup"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue // a thread that ended between the listing and the read is no task of the process any more
		}
		if err != nil {
			return fmt.Errorf("cgroup: read back the move of %d: %w", pid, err)
		}
		read++
		line := proc.ParseCgroup(raw)
		if path.Base(line) != identity.DeputyLeaf || path.Base(path.Dir(line)) != scope {
			return fmt.Errorf("cgroup: task %s of %d is in %q, not in the %s leaf of %s", t.Name(), pid, line, identity.DeputyLeaf, scope)
		}
	}
	if read == 0 {
		return fmt.Errorf("cgroup: read back the move of %d: no task could be read", pid)
	}
	in, err := listsProc(*c.Deputy, pid)
	if err != nil {
		return err
	}
	if !in {
		return fmt.Errorf("cgroup: %d is not in %s/cgroup.procs after the move", pid, c.Deputy.Path)
	}
	left, err := listsProc(*c.Agent, pid)
	if err != nil {
		return err
	}
	if left {
		return fmt.Errorf("cgroup: %d is still in %s/cgroup.procs after the move", pid, c.Agent.Path)
	}
	return nil
}

// listsProc reports whether leaf's cgroup.procs names pid.
func listsProc(leaf Cgroup, pid int) (bool, error) {
	raw, err := readControl(leaf, fileProcs)
	if err != nil {
		return false, fmt.Errorf("cgroup: read back the move of %d: %w", pid, err)
	}
	for _, f := range strings.Fields(string(raw)) {
		if f == strconv.Itoa(pid) {
			return true, nil
		}
	}
	return false, nil
}
