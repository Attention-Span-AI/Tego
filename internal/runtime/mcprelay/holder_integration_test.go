// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package mcprelay

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/peer"
	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func init() { hiddenHolderMain = hiddenHolder }

// hiddenHolder is the helper process: not dumpable, as a hardened agent CLI sets itself (PR_SET_DUMPABLE 0), so its
// descriptors are hidden from the launcher's user. With the argument "socket" it also holds a listening socket and prints
// the socket's inode. It holds until its standard input ends.
func hiddenHolder() int {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if len(os.Args) > 1 && os.Args[len(os.Args)-1] == "socket" {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		f, err := l.(*net.TCPListener).File()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(st.Ino)
	} else {
		fmt.Println(0)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

// startHidden starts the helper, still in the test's own cgroup, and returns its pid and the inode it printed.
func startHidden(t *testing.T, withSocket bool) (pid int, inode uint64) {
	t.Helper()
	args := []string{}
	if withSocket {
		args = append(args, "socket")
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), envFakeShim+"=hidden-holder")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("the helper said nothing: %v", err)
	}
	inode, err = strconv.ParseUint(strings.TrimSpace(line), 10, 64)
	if err != nil {
		t.Fatalf("the helper said %q", line)
	}
	return cmd.Process.Pid, inode
}

// moveInto writes pid to dir's cgroup.procs.
func moveInto(t *testing.T, dir string, pid int) {
	t.Helper()
	if err := os.WriteFile(dir+"/cgroup.procs", []byte(strconv.Itoa(pid)), 0); err != nil {
		t.Fatalf("move %d into %s: %v", pid, dir, err)
	}
}

// The search for the holder of a connection, over the host's real /proc and cgroup tree, with an agent CLI that hides
// its descriptors and the open deputy, which hides its own, in the same scope. Walked from the scope, two processes hide
// their descriptors and none can be named, so the caller's ask is refused as one whose holder cannot be placed. Walked
// from the agent's leaf, which is the run's root once the deputy has a leaf of its own (ADR 0161), the one that hides is the
// holder and is named by exclusion. 100 searches of each, with a one-cgroup scope (the layout before the split) beside.
func TestIntegrationHolderSearchWithAnUndumpableAgent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can list a process's descriptors whatever its dumpability: the hiding this tests is the user's")
	}
	fs, err := cgroup.Detect(os.Getuid())
	if err != nil {
		t.Skipf("no delegated cgroup subtree: %v", err)
	}
	if err := fs.CanPlace(); err != nil {
		t.Skipf("no run can be placed from this process: %v", err)
	}
	id := func(tag string) string {
		r, err := identity.NewRunID(identity.HostID([]byte("holder-"+tag)), time.Now(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return string(r)
	}
	split, err := fs.Create("itest", id("split"))
	if err != nil {
		t.Fatal(err)
	}
	flat, err := fs.CreateScope("itest", id("flat"), "adopt-"+id("flat")+".scope")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, c := range []cgroup.Cgroup{split, flat} {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = fs.Kill(c)
			_ = fs.WaitEmpty(ctx, c)
			_ = fs.Remove(ctx, c)
			cancel()
		}
	})

	agentPID, inode := startHidden(t, true)
	deputyPID, _ := startHidden(t, false)
	flatAgent, flatInode := startHidden(t, true)
	flatDeputy, _ := startHidden(t, false)
	moveInto(t, split.Agent.Path, agentPID)
	moveInto(t, split.Agent.Path, deputyPID)
	if err := cgroup.MoveToDeputy(split, deputyPID); err != nil {
		t.Fatal(err)
	}
	moveInto(t, flat.Path, flatAgent)
	moveInto(t, flat.Path, flatDeputy)

	procs := realProcs{}
	if _, state := procs.Holds(agentPID, inode); state != fdsHidden {
		t.Fatalf("the helper does not hide its descriptors (state %d): the test shows nothing", state)
	}
	search := func(info peer.SocketInfo, root uint64) (named, refused int) {
		for range 100 {
			if h := holderSearch(procs, info, root); h.pid != 0 {
				named++
			} else {
				refused++
			}
		}
		return named, refused
	}
	n, r := search(peer.SocketInfo{CgroupID: split.Agent.ID, Inode: inode}, split.Agent.ID)
	t.Logf("walked from the agent's leaf: %d named, %d refused of 100", n, r)
	if n != 100 || holderSearch(procs, peer.SocketInfo{CgroupID: split.Agent.ID, Inode: inode}, split.Agent.ID).pid != agentPID {
		t.Errorf("the agent's leaf: %d named, %d refused, want the agent CLI named by exclusion every time", n, r)
	}
	n, r = search(peer.SocketInfo{CgroupID: split.Agent.ID, Inode: inode}, split.ID)
	t.Logf("walked from the scope of the split run: %d named, %d refused of 100", n, r)
	if n != 0 {
		t.Errorf("the scope: %d named of 100, want none (two processes hide their descriptors)", n)
	}
	n, r = search(peer.SocketInfo{CgroupID: flat.ID, Inode: flatInode}, flat.ID)
	t.Logf("a scope of one cgroup, the layout before the split: %d named, %d refused of 100", n, r)
	if n != 0 {
		t.Errorf("the one-cgroup scope: %d named of 100, want none: the effect the split closes", n)
	}
}
