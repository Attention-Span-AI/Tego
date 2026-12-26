// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/proc"
)

// process is one process, known by its number and its start time: a number alone may be another process's by now.
type process struct {
	pid   int
	start uint64 // clock ticks since boot
	state byte
	comm  string
}

// id is what makes p that process, whatever it is doing.
func (p process) id() process { return process{pid: p.pid, start: p.start} }

func statOf(pid int) (proc.Stat, error) {
	return proc.ReadParsedStat(func() ([]byte, error) { return os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") })
}

// descendants are the processes below root that have not ended, each parent before its children.
func descendants(root int) []process {
	children := map[int][]proc.Stat{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if st, err := statOf(pid); err == nil {
			children[st.PPID] = append(children[st.PPID], st)
		}
	}
	var out []process
	below := []int{root}
	for len(below) > 0 {
		for _, st := range children[below[0]] {
			below = append(below, st.PID)
			if st.State != 'Z' && st.State != 'X' {
				out = append(out, process{pid: st.PID, start: st.StartTicks, state: st.State, comm: st.Comm})
			}
		}
		below = below[1:]
	}
	return out
}

// kill ends p and nothing else: the handle is taken first and the process behind the number is compared after, so a
// number that was given to another process in between is left alone.
func (p process) kill() {
	handle, err := os.FindProcess(p.pid)
	if err != nil {
		return
	}
	defer func() { _ = handle.Release() }()
	if st, err := statOf(p.pid); err == nil && st.StartTicks == p.start {
		_ = handle.Signal(unix.SIGKILL) // one that may not be signalled stays, and endAll says so
	}
}

func (p process) String() string {
	dir := "/proc/" + strconv.Itoa(p.pid)
	line, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
	command := strings.TrimSpace(string(bytes.ReplaceAll(line, []byte{0}, []byte{' '})))
	if command == "" {
		command = "[" + p.comm + "]"
	}
	if len(command) > 300 {
		command = command[:300] + "..."
	}
	out := fmt.Sprintf("pid %d, state %c, %s old: %s", p.pid, p.state, p.age(), command)
	if cwd, err := os.Readlink(filepath.Join(dir, "cwd")); err == nil { // a test's folder is its package's
		out += " (in " + cwd + ")"
	}
	return out
}

// age is how long ago p was started, to the second.
func (p process) age() time.Duration {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); err != nil {
		return 0
	}
	const ticksPerSecond = 100 // USER_HZ
	return (time.Duration(now.Nano()) - time.Duration(p.start)*time.Second/ticksPerSecond).Truncate(time.Second)
}
