// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/testutil"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoginCaptureUnlinkedAndCanceled(t *testing.T) {
	home := t.TempDir()
	marker := filepath.Join(home, "capture-target")
	t.Setenv("CAPTURE_TARGET", marker)
	bin := t.TempDir()
	script := "#!/bin/sh\nfor last do :; done\nprintf '%s\\n' \"$last\" > \"$CAPTURE_TARGET\"\nprintf '%s\\n' sk-ant-oat01-abcdefghijklmnopqrstuvwxyz > \"$last\"\nexec sleep 120\n"
	if err := os.WriteFile(filepath.Join(bin, "script"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := guideSetupToken(ctx, "claude", home); done <- err }()
	deadline := time.After(15 * time.Second)
	var target []byte
	for {
		// The redirection creates the marker before printf fills it. Wait for the
		// terminating newline so a partial path cannot satisfy the wait.
		if b, err := os.ReadFile(marker); err == nil && len(b) > 0 && b[len(b)-1] == '\n' {
			target = b[:len(b)-1]
			break
		}
		select {
		case <-deadline:
			t.Fatal("child did not start")
		case <-time.After(time.Millisecond * 5):
		}
	}
	if !strings.HasPrefix(string(target), "/proc/self/fd/") {
		t.Errorf("named transcript can survive termination: %s", target)
	}
	matches, _ := filepath.Glob(filepath.Join(home, ".tego", "sign-in-*"))
	if len(matches) != 0 {
		t.Errorf("named transcripts while waiting: %v", matches)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("cancellation ignored")
		}
	case <-time.After(15 * time.Second):
		t.Error("login kept waiting after cancellation")
		<-done
	}
}

func TestLoginCaptureWithSystemScript(t *testing.T) {
	if _, err := os.Stat("/usr/bin/script"); err != nil {
		t.Skip("system script unavailable")
	}
	bin := t.TempDir()
	program := filepath.Join(bin, "claude")
	token := "sk-ant-oat01-abcdefghijklmnopqrstuvwxyz"
	if err := os.WriteFile(program, []byte("#!/bin/sh\nprintf '%s\\n' "+token+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	old := guideLookPath
	t.Cleanup(func() { guideLookPath = old })
	guideLookPath = func(string) (string, error) { return "/usr/bin/script", nil }
	got, err := guideSetupToken(context.Background(), program, t.TempDir())
	if err != nil || got != token {
		t.Fatalf("script capture: %q %v", got, err)
	}
}

func TestLoginCancellationStopsSystemScriptChild(t *testing.T) {
	if _, err := os.Stat("/usr/bin/script"); err != nil {
		t.Skip("system script unavailable")
	}
	bin := t.TempDir()
	program := filepath.Join(bin, "claude")
	marker := filepath.Join(bin, "pid")
	t.Setenv("LOGIN_CHILD_PID", marker)
	if err := os.WriteFile(program, []byte("#!/bin/sh\ntrap '' TERM HUP\necho $$ > \"$LOGIN_CHILD_PID\"\nexec sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	old := guideLookPath
	t.Cleanup(func() { guideLookPath = old })
	guideLookPath = func(string) (string, error) { return "/usr/bin/script", nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := guideSetupToken(ctx, program, bin); done <- err }()
	var pid int
	deadline := time.After(15 * time.Second)
	for pid == 0 {
		if b, err := os.ReadFile(marker); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		select {
		case <-deadline:
			t.Fatal("login child did not start")
		case <-time.After(5 * time.Millisecond):
		}
	}
	defer func() { _ = unix.Kill(pid, unix.SIGKILL) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("script did not stop")
	}
	// script sends SIGKILL before returning; the kernel can still be completing the child's exit.
	testutil.EventuallyErr(t, func() error {
		st, err := proc.New().Stat(pid)
		if errors.Is(err, proc.ErrGone) || (err == nil && st.State == 'Z') {
			return nil
		}
		return fmt.Errorf("login child %d is still there (state %c): %v", pid, st.State, err)
	}, "the login child ends after cancellation")
}
