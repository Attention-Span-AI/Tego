// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// roleVar makes this test binary, started again, one of the processes of the tests below: "leftover" is the program under
// test, anything else a command it runs or what such a command leaves behind. A subreaper cannot be undone in a process,
// so the program never runs in the test binary itself.
const roleVar = "TEGO_LEFTOVER_TEST_ROLE"

func TestMain(m *testing.M) {
	switch role := os.Getenv(roleVar); role {
	case "":
		os.Exit(m.Run())
	case "leftover":
		os.Exit(run(os.Args[1:], os.Stderr))
	default:
		os.Exit(play(role))
	}
}

// mayEnd is the named pipe the "a-little" process reads: it ends when the test opens the pipe and closes it.
const mayEnd = "may-end"

// play is one of the processes the program under test runs or finds. os.Args[1] is a folder they write their pids to.
func play(role string) int {
	dir := os.Args[1]
	// start starts another one and returns when that one is there (here) or has ended: both close its standard output.
	start := func(role string, wait bool) {
		cmd := exec.Command("/proc/self/exe", dir)
		cmd.Env = append(os.Environ(), roleVar+"="+role)
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err == nil {
			_, err = io.Copy(io.Discard, out)
		}
		if err != nil {
			panic(err)
		}
		if wait {
			_ = cmd.Wait()
		}
	}
	here := func(name string) {
		tmp := filepath.Join(dir, name+".new")
		if err := os.WriteFile(tmp, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			panic(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			panic(err)
		}
		_ = os.Stdout.Close()
	}
	stay := func() { // in a read that nothing answers
		r, w, err := os.Pipe()
		if err != nil {
			panic(err)
		}
		_, _ = io.Copy(io.Discard, r)
		_ = w.Close()
	}
	switch role {
	case "clean": // ends its child itself
		start("short", true)
		return 0
	case "short":
		return 0
	case "fails":
		return 7
	case "ends-by-signal":
		_ = unix.Kill(os.Getpid(), unix.SIGTERM)
		select {}
	case "late-child": // its child ends on its own, a little after it
		start("a-little", false)
		return 0
	case "a-little":
		here("a-little")
		_, _ = os.ReadFile(filepath.Join(dir, mayEnd))
		return 0
	case "forgets", "forgets-and-fails": // a helper started through a launcher that has ended, and a stopped one
		start("launcher", true)
		start("stopped", false)
		if role == "forgets-and-fails" {
			return 7
		}
		return 0
	case "launcher":
		start("helper", false)
		return 0
	case "helper":
		signal.Ignore(unix.SIGTERM)
		here("helper")
		stay()
	case "stopped":
		here("stopped")
		_ = unix.Kill(os.Getpid(), unix.SIGSTOP)
		stay()
	case "waits": // until it is told to end
		got := make(chan os.Signal, 1)
		signal.Notify(got, unix.SIGTERM)
		start("helper", false)
		here("waits")
		<-got
		return 9
	}
	return 0
}

// leftover starts the program under test on one of play's commands.
func leftover(t *testing.T, dir, role string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	var said bytes.Buffer
	cmd := exec.Command("/proc/self/exe", append(args, "/usr/bin/env", roleVar+"="+role, "/proc/"+strconv.Itoa(os.Getpid())+"/exe", dir)...)
	cmd.Env = append(os.Environ(), roleVar+"=leftover")
	cmd.Stdout, cmd.Stderr = &said, &said
	return cmd, &said
}

func codeOf(t *testing.T, err error) int {
	t.Helper()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitCode()
	}
	t.Fatal(err)
	return -1
}

func pidIn(dir, name string) int {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	pid, _ := strconv.Atoi(string(b))
	return pid
}

func wantGone(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		pid := pidIn(dir, name)
		if pid == 0 {
			t.Fatalf("the %s process never started", name)
		}
		// The folder in its command line says it is still that process, not another one with its number.
		st, err := statOf(pid)
		if p := (process{pid: pid, start: st.StartTicks}); err == nil && st.State != 'Z' && strings.Contains(p.String(), dir) {
			t.Errorf("the %s process, pid %d, is still there", name, pid)
			p.kill()
		}
	}
}

// A command that leaves nothing behind passes with its own status, and nothing is said.
func TestCleanCommandPasses(t *testing.T) {
	for role, want := range map[string]int{"clean": 0, "fails": 7, "ends-by-signal": 128 + int(unix.SIGTERM)} {
		cmd, said := leftover(t, t.TempDir(), role)
		if got := codeOf(t, cmd.Run()); got != want || said.Len() != 0 {
			t.Errorf("%s: status %d, want %d; said %q", role, got, want, said)
		}
	}
}

// A process the command forgot is named and ended, and the run fails, though its parent ended long before (a launcher's
// worker), though it ignores SIGTERM and though it is stopped. The command's own failure keeps its status.
func TestForgottenProcessesFailTheRunAndAreEnded(t *testing.T) {
	for role, want := range map[string]int{"forgets": 1, "forgets-and-fails": 7} {
		dir := t.TempDir()
		cmd, said := leftover(t, dir, role, "-wait", "10ms")
		got := codeOf(t, cmd.Run())
		wantGone(t, dir, "helper", "stopped")
		if got != want {
			t.Errorf("%s: status %d, want %d", role, got, want)
		}
		for _, name := range []string{"helper", "stopped"} {
			if !strings.Contains(said.String(), fmt.Sprintf("pid %d, state ", pidIn(dir, name))) {
				t.Errorf("%s: the %s process is not named in: %s", role, name, said)
			}
		}
		if !strings.Contains(said.String(), "ended 2.") || !strings.Contains(said.String(), dir) {
			t.Errorf("%s: the words do not say what was left: %s", role, said)
		}
	}
}

// What ends by itself within the wait is no finding.
func TestProcessThatIsStillEndingIsWaitedFor(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, mayEnd)
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, said := leftover(t, dir, "late-child", "-wait", "10m")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, func() bool {
		left := descendants(cmd.Process.Pid)
		return len(left) == 1 && left[0].pid == pidIn(dir, "a-little")
	}, "the command has ended and the late process is the only one left")
	testutil.EventuallyErr(t, func() error { // ENXIO until the late process reads it
		f, err := os.OpenFile(fifo, os.O_WRONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		return f.Close()
	}, "the late process waits for its end")
	if got := codeOf(t, cmd.Wait()); got != 0 || said.Len() != 0 {
		t.Fatalf("status %d, said %q", got, said)
	}
}

// An interrupted run passes the signal on, does not wait for what is still ending and leaves nothing either.
func TestSignalGoesToTheCommandAndNothingIsLeft(t *testing.T) {
	dir := t.TempDir()
	cmd, said := leftover(t, dir, "waits", "-wait", "10m")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, func() bool { return pidIn(dir, "waits") != 0 }, "the command waits")
	if err := cmd.Process.Signal(unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if got := codeOf(t, cmd.Wait()); got != 9 {
		t.Fatalf("status %d, want the command's own 9; said %s", got, said)
	}
	wantGone(t, dir, "helper")
}

// Only the command's own processes are ended: one started beside it, with the same name and arguments, stays.
func TestOnlyDescendantsAreEnded(t *testing.T) {
	beside := t.TempDir()
	other := exec.Command("/proc/self/exe", beside)
	other.Env = append(os.Environ(), roleVar+"=helper")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	testutil.Eventually(t, func() bool { return pidIn(beside, "helper") != 0 }, "the other process runs")
	dir := t.TempDir()
	cmd, _ := leftover(t, dir, "forgets", "-wait", "10ms")
	if got := codeOf(t, cmd.Run()); got != 1 {
		t.Fatalf("status %d, want 1", got)
	}
	wantGone(t, dir, "helper", "stopped")
	if st, err := statOf(other.Process.Pid); err != nil || st.State == 'Z' {
		t.Fatalf("a process that is not the command's was ended: %v %c", err, st.State)
	}
}

func TestUsage(t *testing.T) {
	for want, args := range map[int][]string{2: {"-no-such-flag"}, 127: {"/no/such/command"}} {
		cmd := exec.Command("/proc/self/exe", args...)
		cmd.Env = append(os.Environ(), roleVar+"=leftover")
		if got := codeOf(t, cmd.Run()); got != want {
			t.Errorf("%v: status %d, want %d", args, got, want)
		}
	}
	if got := run(nil, io.Discard); got != 2 {
		t.Errorf("no command: status %d, want 2", got)
	}
}
