// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"golang.org/x/sys/unix"
)

func TestAgentInstallerConsentAndRoot(t *testing.T) {
	oldLook, oldInstall, oldUID := guideLookPath, guideInstall, learnEUID
	t.Cleanup(func() { guideLookPath, guideInstall, learnEUID = oldLook, oldInstall, oldUID })
	guideLookPath = func(string) (string, error) { return "", errors.New("missing") }
	for _, a := range guideAgents[:2] {
		for _, answer := range []string{"1\n", "2\n"} {
			var out bytes.Buffer
			calls := 0
			learnEUID = func() int { return 1000 }
			guideInstall = func(_ context.Context, line string, _ io.Writer) error {
				calls++
				prompt := strings.Index(out.String(), "Install "+a.label+" now?")
				command := strings.Index(out.String(), a.install)
				if line != a.install || command < 0 || command > prompt {
					t.Errorf("installer not disclosed before yes: %s", &out)
				}
				return errors.New("stand-in stops here")
			}
			g := newWalk(strings.NewReader(answer), &out, false)
			_, _ = g.installed(context.Background(), a, a.label, a.command, t.TempDir())
			if answer == "2\n" && calls != 0 {
				t.Error("installer ran without yes")
			}
			if answer == "1\n" && calls != 1 {
				t.Errorf("yes made %d install calls", calls)
			}
		}
	}
	learnEUID = func() int { return 0 }
	calls := 0
	guideInstall = func(context.Context, string, io.Writer) error { calls++; return nil }
	var out bytes.Buffer
	g := newWalk(strings.NewReader("1\n"), &out, false)
	code, _ := g.installed(context.Background(), guideAgents[0], "Claude Code", "claude", t.TempDir())
	if code != identity.ExitFinding || calls != 0 || !strings.Contains(out.String(), "root") || !strings.Contains(out.String(), guideAgents[0].install) {
		t.Fatalf("root installer allowed: %d %d %s", code, calls, &out)
	}
}

func TestGuideWorksAsRoot(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	fakeProgram(t, "claude")
	old := learnEUID
	learnEUID = func() int { return 0 }
	t.Cleanup(func() { learnEUID = old })
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "2\n1\n\n2\nsk-test-root\n")
	if code != identity.ExitOK || !strings.Contains(out, "Ready") {
		t.Fatalf("root guide: %d\n%s\n%s", code, out, errs)
	}
}

// Ctrl-C reaches the guide as a key while it holds the terminal, so the guide must end the installer itself: the
// whole process group of the install line, and promptly.
func TestGuideInstallStopsWithTheGuide(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	start := time.Now()
	go func() {
		result <- guideInstall(ctx, "sleep 300 & echo $$ $! > "+shellword.Quote(pidFile)+"; wait", io.Discard)
	}()
	var shell, pid int
	// Whatever the installer under test does, this test leaves no process behind.
	t.Cleanup(func() {
		for _, p := range []int{shell, pid} {
			if p > 1 {
				_ = unix.Kill(p, unix.SIGKILL)
			}
		}
	})
	testutil.Eventually(t, func() bool {
		if b, err := os.ReadFile(pidFile); err == nil && strings.HasSuffix(string(b), "\n") {
			if f := strings.Fields(string(b)); len(f) == 2 {
				shell, _ = strconv.Atoi(f[0])
				pid, _ = strconv.Atoi(f[1])
			}
		}
		return pid != 0
	}, "the install line starts")
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a stopped install returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the installer outlived the guide")
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("stopping took %s", took)
	}
	// The background member of the line's group is gone too (a zombie of a dead parent is reaped by init).
	testutil.Eventually(t, func() bool {
		if err := unix.Kill(pid, 0); errors.Is(err, unix.ESRCH) {
			return true
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		return err != nil || strings.Contains(string(b), ") Z ")
	}, fmt.Sprintf("pid %d of the install line has ended", pid))
}

// TestGuideCommandLeadsASessionOfItsOwn: a line the guide runs leads a new session, so it has no terminal to ask its
// questions on, and a new process group, which is the one the guide ends.
func TestGuideCommandLeadsASessionOfItsOwn(t *testing.T) {
	var out bytes.Buffer
	line := `read -r pid comm state ppid pgrp sid rest < /proc/$$/stat; echo "$pid $pgrp $sid"`
	if err := guideInstall(t.Context(), line, &out); err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(out.String())
	if len(f) != 3 || f[0] != f[1] || f[0] != f[2] {
		t.Fatalf("the install line's pid, process group and session are %q, want one number three times", out.String())
	}
}

// TestNoInstallLineLeavesTheGuidesSession: the guide ends an installer by the process group of the session it started
// it in (guideProcess.stop). A line that starts a session of its own leaves that group, and its installer goes on
// after the person stopped it.
func TestNoInstallLineLeavesTheGuidesSession(t *testing.T) {
	for _, a := range guideAgents {
		words := strings.FieldsFunc(a.install, func(r rune) bool { return strings.ContainsRune(" \t|;&()", r) })
		if slices.Contains(words, "setsid") {
			t.Errorf("%s's install line starts a session of its own: %s", a.label, a.install)
		}
	}
}

func TestGuideStopsWhenTheInstallIsInterrupted(t *testing.T) {
	oldLook, oldInstall, oldUID := guideLookPath, guideInstall, learnEUID
	t.Cleanup(func() { guideLookPath, guideInstall, learnEUID = oldLook, oldInstall, oldUID })
	guideLookPath = func(string) (string, error) { return "", errors.New("missing") }
	learnEUID = func() int { return 1000 }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	guideInstall = func(ctx context.Context, _ string, _ io.Writer) error { cancel(); return ctx.Err() }
	var out bytes.Buffer
	g := newWalk(strings.NewReader("1\n"), &out, false)
	_, err := g.installed(ctx, guideAgents[0], "Claude Code", "claude", t.TempDir())
	if !errors.Is(err, errStopped) {
		t.Fatalf("an interrupted install ended with %v, wanted the guide's stop: %s", err, &out)
	}
	if strings.Contains(out.String(), "didn't install") {
		t.Fatalf("an interrupted install was reported as a failed one: %s", &out)
	}
}

// TestNixOSWithoutNixLDDoesNotDefaultToTheVendorInstaller: on NixOS without nix-ld the program the vendor's installer
// downloads for Claude Code stops at the stub loader, so the first choice is the install line, with the two NixOS ways
// above the question. Codex's static build, Pi's installer (it fetches no program of its own: Pi runs on the Node.js
// the machine has), a system where the loader works and every other system keep "Yes" first.
func TestNixOSWithoutNixLDDoesNotDefaultToTheVendorInstaller(t *testing.T) {
	oldLook, oldInstall, oldUID, oldLD, oldVersion := guideLookPath, guideInstall, learnEUID, nixLDMissing, guideVersion
	t.Cleanup(func() {
		guideLookPath, guideInstall, learnEUID, nixLDMissing, guideVersion = oldLook, oldInstall, oldUID, oldLD, oldVersion
	})
	guideLookPath = func(name string) (string, error) {
		if name == "node" {
			return "/run/current-system/sw/bin/node", nil
		}
		return "", errors.New("missing")
	}
	guideVersion = func(context.Context, string) string { return "24.22.3" }
	learnEUID = func() int { return 1000 }
	for _, tc := range []struct {
		name    string
		agent   guideAgent
		nixos   bool
		missing bool
		answer  string
		ran     bool
	}{
		{"claude, NixOS, no nix-ld, first choice", guideAgents[0], true, true, "1\n", false},
		{"claude, NixOS, no nix-ld, second choice", guideAgents[0], true, true, "2\n", true},
		{"claude, NixOS with nix-ld", guideAgents[0], true, false, "1\n", true},
		{"claude, another system", guideAgents[0], false, false, "1\n", true},
		{"codex, NixOS, no nix-ld", guideAgents[1], true, true, "1\n", true},
		{"pi, NixOS, no nix-ld", guideAgents[2], true, true, "1\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "debian"
			if tc.nixos {
				id = "nixos"
			}
			f := filepath.Join(t.TempDir(), "os-release")
			if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(nixos.UseOSRelease(f))
			nixLDMissing = func() bool { return tc.nixos && tc.missing }
			calls := 0
			guideInstall = func(context.Context, string, io.Writer) error { calls++; return errors.New("stand-in stops here") }
			var out bytes.Buffer
			g := newWalk(strings.NewReader(tc.answer), &out, false)
			_, _ = g.installed(context.Background(), tc.agent, tc.agent.label, tc.agent.command, t.TempDir())
			if (calls == 1) != tc.ran {
				t.Errorf("installer ran %d times, want ran=%v:\n%s", calls, tc.ran, &out)
			}
			text := out.String()
			if tc.nixos && tc.missing {
				ways, ask := strings.Index(text, "programs.nix-ld.enable"), strings.Index(text, "Install "+tc.agent.label+" now?")
				if tc.agent.harness == "claude-code" && (ways < 0 || ask < 0 || ways > ask || !strings.Contains(text, "stub loader")) {
					t.Errorf("the NixOS ways do not come before the question:\n%s", text)
				}
			}
			// The answer that shows a line instead ends with the two NixOS ways, never with the vendor's line, which cannot
			// start the program there.
			if tc.nixos && tc.missing && !tc.ran {
				after := text[strings.Index(text, "Install "+tc.agent.label+" now?"):]
				if strings.Contains(after, tc.agent.install) || !strings.HasSuffix(strings.TrimSpace(after), strings.TrimSpace(nixosAgentWays)) {
					t.Errorf("after the question, want the two NixOS ways last and no vendor line:\n%s", after)
				}
			}
		})
	}
}

// TestAFailedVendorInstallOnNixOSSaysTheTwoWays: where the vendor's installer was run and failed on NixOS (its program
// stops at the stub loader), the guide ends with the two NixOS ways, in the words it uses for a program it did not find.
// Another system's failure ends as it did.
func TestAFailedVendorInstallOnNixOSSaysTheTwoWays(t *testing.T) {
	oldLook, oldInstall, oldUID, oldLD := guideLookPath, guideInstall, learnEUID, nixLDMissing
	t.Cleanup(func() { guideLookPath, guideInstall, learnEUID, nixLDMissing = oldLook, oldInstall, oldUID, oldLD })
	guideLookPath = func(string) (string, error) { return "", errors.New("missing") }
	learnEUID = func() int { return 1000 }
	nixLDMissing = func() bool { return false } // the check did not see the stub, so "Yes" is first and the installer runs
	guideInstall = func(context.Context, string, io.Writer) error { return errors.New("exit status 127") }
	for _, id := range []string{"nixos", "debian"} {
		t.Run(id, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "os-release")
			if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(nixos.UseOSRelease(f))
			var out bytes.Buffer
			g := newWalk(strings.NewReader("1\n"), &out, false)
			code, _ := g.installed(context.Background(), guideAgents[0], "Claude Code", "claude", t.TempDir())
			if code != identity.ExitFinding {
				t.Fatalf("exit %d:\n%s", code, &out)
			}
			text := out.String()
			failed := strings.Index(text, "didn't install")
			if failed < 0 {
				t.Fatalf("no failure line:\n%s", text)
			}
			// notFoundNotes also prints the ways before the question, so look after the failure line.
			after := text[failed:]
			if has := strings.Contains(after, nixosAgentWays); has != (id == "nixos") {
				t.Errorf("on %s the ways after the failure: %v\n%s", id, has, text)
			}
		})
	}
}

// Where nix-ld is already on, the notice before the question does not tell the person to turn it on.
func TestNixOSNoticeDropsTheNixLDHalfWhereNixLDIsOn(t *testing.T) {
	prev := nixLDActive
	t.Cleanup(func() { nixLDActive = prev })
	for _, on := range []bool{false, true} {
		nixLDActive = func() bool { return on }
		got := agentWaysHere()
		if has := strings.Contains(got, "nix-ld"); has == on {
			t.Errorf("nix-ld on=%v: %q", on, got)
		}
		if !strings.Contains(got, "nixpkgs package") {
			t.Errorf("nix-ld on=%v: the package way is gone: %q", on, got)
		}
	}
}
