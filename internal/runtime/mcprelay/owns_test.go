// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// processTree runs script under sh and returns the pids it printed by name ("name pid" lines). The script's processes
// live until the pipe at their descriptor 3 ends, which is when the test does.
func processTree(t *testing.T, script string, names ...string) map[string]int {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", script)
	cmd.ExtraFiles = []*os.File{r}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	t.Cleanup(func() {
		_ = w.Close()
		_, _ = io.Copy(io.Discard, out)
		_ = cmd.Wait()
	})
	pids := map[string]int{}
	for sc := bufio.NewScanner(out); len(pids) < len(names) && sc.Scan(); {
		name, pid, _ := strings.Cut(sc.Text(), " ")
		if pids[name], err = strconv.Atoi(pid); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
	}
	for _, name := range names {
		if pids[name] == 0 {
			t.Fatalf("no process %s: %v", name, pids)
		}
	}
	return pids
}

func startTime(t *testing.T, pid int) uint64 {
	t.Helper()
	start, err := startOf(pid)
	if err != nil {
		t.Fatal(err)
	}
	return start
}

// TestOwnsAServersProcesses: below a shim that had no child when it was admitted, everything is the server's; below one
// that had, only what is below the server's first process, so a child the client's program started before it became the
// shim is not. A process beside the shim, another server's, a shim whose start the gate has not taken, and a number
// that another process holds by now are nobody's.
func TestOwnsAServersProcesses(t *testing.T) {
	p := processTree(t, `echo shim $$
		sh -c 'echo server $$; cat <&3 & echo worker $!; wait' &
		cat <&3 & echo sibling $!
		wait`, "shim", "server", "worker", "sibling")
	shim := admission{pid: p["shim"], start: startTime(t, p["shim"])}
	server, start := p["server"], startTime(t, p["server"])
	relay := func(alone bool, gated int, gatedStart uint64) *Service {
		conn := &stdioConn{server: "files", shim: shim, alone: alone, gated: gated, gatedStart: gatedStart}
		return &Service{conns: map[*stdioConn]struct{}{conn: {}}}
	}
	alone, taken := relay(true, server, start), relay(false, server, start)
	for _, tc := range []struct {
		name string
		s    *Service
		pid  string
		own  bool
	}{
		{"the server, below a shim that was alone", alone, "server", true},
		{"its worker", alone, "worker", true},
		{"the server, below a shim with a child before it", taken, "server", true},
		{"its worker, below such a shim", taken, "worker", true},
		{"the child that shim had before", taken, "sibling", false},
		{"a start the gate has not taken", relay(true, 0, 0), "server", false},
		{"another process with the server's number", relay(false, server, start+1), "worker", false},
	} {
		if own, known := tc.s.Owns("files", p[tc.pid]); own != tc.own || !known {
			t.Errorf("%s: own %v, known %v; want own %v", tc.name, own, known, tc.own)
		}
	}
	s := alone
	if own, known := s.Owns("files", os.Getpid()); own || !known {
		t.Errorf("a process beside the shim: own %v, known %v", own, known)
	}
	if own, known := s.Owns("other", p["worker"]); own || !known {
		t.Errorf("another server's: own %v, known %v", own, known)
	}
	if own, known := s.Owns("files", 1<<30); own || known {
		t.Errorf("a process that is not there: own %v, known %v", own, known)
	}
	if got, err := childrenOf(p["shim"]); err != nil || !slices.Contains(got, p["server"]) || !slices.Contains(got, p["sibling"]) {
		t.Errorf("the shim's children %v, %v; want %d and %d", got, err, p["server"], p["sibling"])
	}
	if got, err := childrenOf(p["worker"]); err != nil || len(got) != 0 {
		t.Errorf("a process without a child has %v, %v", got, err)
	}
}

// TestOwnsAnAdoptedProcess: a server's process whose parent ended is still the server's, since the shim is its
// subreaper, and the shim waits for it when it ends.
func TestOwnsAnAdoptedProcess(t *testing.T) {
	if err := sys.SetChildSubreaper(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sys.SetChildSubreaper(false) })
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", `(cat <&3 >/dev/null 2>&1 & echo $!)`)
	cmd.ExtraFiles = []*os.File{r}
	out, err := cmd.Output()
	_ = r.Close()
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	conn := &stdioConn{server: "files", gated: 1 << 30, alone: true, shim: admission{pid: os.Getpid(), start: startTime(t, os.Getpid())}}
	s := &Service{conns: map[*stdioConn]struct{}{conn: {}}}
	if own, known := s.Owns("files", orphan); !own || !known {
		t.Errorf("an adopted process: own %v, known %v (parent %d, the shim %d)", own, known, ppidOf(orphan), os.Getpid())
	}
	ReapAdopted(0)
	if ppidOf(orphan) != os.Getpid() {
		t.Error("a running process was waited for")
	}
	_ = w.Close()
	testutil.Eventually(t, func() bool {
		ReapAdopted(0)
		children, err := childrenOf(os.Getpid())
		return err == nil && !slices.Contains(children, orphan)
	}, "the ended process is waited for")
}
