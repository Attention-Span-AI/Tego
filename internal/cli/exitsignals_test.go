// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A copy of an interrupt that reaches the launcher after the run's subscriptions are released must not end the
// process by the default action (status 130 in place of the run's exit code). The helper is a separate process
// because the failure is the process dying.
func TestLateInterruptAfterReleaseDoesNotEndTheProcess(t *testing.T) {
	if os.Getenv("TEGO_TEST_LATE_INT_HELPER") == "1" {
		ExitsAfterMain()
		_, _, release := subscribeRunSignals(context.Background())
		release()
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		_ = syscall.Kill(os.Getpid(), syscall.SIGQUIT)
		<-time.After(300 * time.Millisecond) // long enough for a default action to end the process
		os.Stdout.WriteString("STILL-ALIVE\n")
		os.Exit(7)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLateInterruptAfterReleaseDoesNotEndTheProcess$")
	cmd.Env = append(os.Environ(), "TEGO_TEST_LATE_INT_HELPER=1")
	out, err := cmd.Output()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 7 || !strings.Contains(string(out), "STILL-ALIVE") {
		t.Fatalf("the process did not survive a late interrupt: err=%v out=%q", err, out)
	}
}

// TestRehearsalDoesNotHoldInterrupts: the scope rehearsal returns and the command goes on, so a second interrupt must
// still end it by the default action (the escape main.go documents); only a real scope's release holds them to the exit.
func TestRehearsalDoesNotHoldInterrupts(t *testing.T) {
	if os.Getenv("TEGO_TEST_REHEARSAL_HELPER") == "1" {
		ExitsAfterMain()
		stop := func() {}
		releaseScopeSignals(true, stop)
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		<-time.After(2 * time.Second)
		os.Stdout.WriteString("SURVIVED\n")
		os.Exit(7)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRehearsalDoesNotHoldInterrupts$")
	cmd.Env = append(os.Environ(), "TEGO_TEST_REHEARSAL_HELPER=1")
	out, err := cmd.Output()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != -1 || strings.Contains(string(out), "SURVIVED") {
		t.Fatalf("a second interrupt after the rehearsal did not end the process: err=%v out=%q", err, out)
	}
}
