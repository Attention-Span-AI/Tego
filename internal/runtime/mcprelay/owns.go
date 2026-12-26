// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// ownsDepth bounds the ancestors Owns walks. A process deeper than this below a server is taken for the agent's.
	ownsDepth = 256
	// ownsTries bounds the walks Owns starts again. A walk starts again when an ancestor ended under it, which moves
	// its child up, so it ends where processes stop ending.
	ownsTries = 64
)

// childrenOf lists the children of every thread of pid (/proc/<pid>/task/<tid>/children). An empty list of a thread
// says it had no child at that moment: the kernel reads the first entry under the lock that adds one. An error is a
// list that could not be read, on a kernel built without the file too.
func childrenOf(pid int) ([]int, error) {
	dir := "/proc/" + strconv.Itoa(pid) + "/task"
	tasks, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, t := range tasks {
		b, err := os.ReadFile(dir + "/" + t.Name() + "/children")
		if err != nil {
			if _, serr := os.Stat(dir + "/" + t.Name()); os.IsNotExist(serr) {
				continue // the thread ended, and its children went to another one of the process
			}
			return nil, err
		}
		for _, f := range strings.Fields(string(b)) {
			child, err := strconv.Atoi(f)
			if err != nil {
				return nil, err
			}
			out = append(out, child)
		}
	}
	return out, nil
}

// ReapAdopted waits for the ended children of this process other than keep, the ones a subreaper is given. keep is the
// caller's own to wait for, so nothing here waits for any child at once.
func ReapAdopted(keep int) {
	children, err := childrenOf(os.Getpid())
	if err != nil {
		return
	}
	for _, pid := range children {
		if pid != keep {
			_, _ = unix.Wait4(pid, nil, unix.WNOHANG, nil) // still running, or reaped already: nothing to do
		}
	}
}

// serverRoot is what one relayed server's processes are below: the shim, when all it ever had below it is the
// server's, else the server's own first process.
type serverRoot struct {
	pid   int
	start uint64
}

// Owns reports whether pid is a process of server behind this relay: the child whose start the gate took, or one below
// it. known is false when /proc did not let it be told.
//
// The shim is a child subreaper, so a process whose parent ended is given to the shim while it lives. A process gets
// below a process only by being born there, or by that. So when the shim had no child as it was admitted, before it
// started the server, everything below it is the server's. When it had one (a program can start a child and then
// become the shim), what is below it by that way alone may be the client's, and only what has the server's first process above
// it counts. A server's processes count while its shim is connected; after that no relay carries them.
func (s *Service) Owns(server string, pid int) (own, known bool) {
	var roots []serverRoot
	s.mu.Lock()
	for c := range s.conns {
		switch {
		case c.server != server || c.gated == 0:
		case c.alone:
			roots = append(roots, serverRoot{c.shim.pid, c.shim.start})
		case c.gatedStart != 0:
			roots = append(roots, serverRoot{c.gated, c.gatedStart})
		}
	}
	s.mu.Unlock()
	if len(roots) == 0 {
		return false, true
	}
	for range ownsTries {
		if own, known = below(pid, roots); known {
			return own, true
		}
	}
	return false, false
}

// below walks pid's parents up to a root. ok is false when a process of the way ended or moved under the walk. A shim
// is not a process of its server, so pid itself counts only as a server's first process, which is no shim.
func below(pid int, roots []serverRoot) (own, ok bool) {
	cur, err := statOf(pid)
	if err != nil {
		return false, false
	}
	at := pid
	for range ownsDepth {
		for _, r := range roots {
			if r.pid == at && r.start == cur.StartTicks {
				return true, true
			}
		}
		if cur.PPID <= 1 {
			return false, true
		}
		parent, err := statOf(cur.PPID)
		if err != nil {
			return false, false
		}
		// Still the parent after its line was read: the line is that parent's, not one of a process given its number since.
		again, err := statOf(at)
		if err != nil || again.PPID != cur.PPID || again.StartTicks != cur.StartTicks {
			return false, false
		}
		at, cur = cur.PPID, parent
	}
	return false, true
}
