// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestALoginIsSavedBesideTheOthers: saving one agent's login loses no other agent's. With a file that others could read,
// as a copy or a restore leaves it, it lost them all. One that others could change is left as it is, and the person
// hears how to go on.
func TestALoginIsSavedBesideTheOthers(t *testing.T) {
	const before = "CLAUDE_CODE_OAUTH_TOKEN='claude'\nCODEX_API_KEY='old'\n"
	for name, tc := range map[string]struct {
		mode    os.FileMode
		refused bool
	}{
		"closed":                {0o600, false},
		"others can read it":    {0o644, false},
		"the group can read it": {0o640, false},
		"others can change it":  {0o602, true},
		"the group can":         {0o660, true},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			at := filepath.Join(home, agentEnvRel)
			write(t, at, before)
			if err := os.Chmod(at, tc.mode); err != nil {
				t.Fatal(err)
			}
			err := saveLogin(home, "CODEX_API_KEY", "new")
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "chmod 600 ~/"+agentEnvRel) {
					t.Errorf("saved into a file others can change, or without saying what to do: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			want, mode := "CLAUDE_CODE_OAUTH_TOKEN='claude'\nCODEX_API_KEY='new'\n", os.FileMode(0o600)
			if tc.refused {
				want, mode = before, tc.mode
			}
			got, _ := os.ReadFile(at)
			st, err := os.Stat(at)
			if string(got) != want || err != nil || st.Mode().Perm() != mode {
				t.Errorf("the file holds %q (%v, %v), want %q (%v)", got, st.Mode().Perm(), err, want, mode)
			}
		})
	}
}

// ctrlC is an input whose person presses Ctrl-C after the last answer.
type ctrlC struct {
	io.Reader
	leave context.CancelFunc
}

func (c ctrlC) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	if err != nil {
		c.leave()
	}
	return n, err
}

// TestASecondLoginReplacesTheFirstOnceItIsThere: "Log in again" keeps the saved login until there is another one, so a
// person who leaves the sign-in, or whose browser finds no account, can still work.
func TestASecondLoginReplacesTheFirstOnceItIsThere(t *testing.T) {
	const first, second = "sk-ant-oat01-first-0123456789", "sk-ant-oat01-second-0123456789"
	const again = "1\nc\n3\n2\n" // the test project, then Login under c, and "Log in again"
	for name, tc := range map[string]struct{ answers, save, want string }{
		"left at the question":            {again, "", first},
		"left before the token":           {again + "2\n", "", first},
		"another one, saved":              {again + "1\n\n", "", second},
		"another one, for this time only": {again + "1\n\n", "0", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			noLogins(t)
			t.Setenv(saveLoginVar, tc.save)
			fakeProgram(t, "claude")
			t.Chdir(f.Home)
			if err := saveLogin(f.Home, "CLAUDE_CODE_OAUTH_TOKEN", first); err != nil {
				t.Fatal(err)
			}
			prev := guideSetupToken
			t.Cleanup(func() { guideSetupToken = prev })
			guideSetupToken = func(context.Context, string, string) (string, error) { return second, nil }
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			var in io.Reader = strings.NewReader(tc.answers)
			if tc.want == first {
				in = ctrlC{in, leave}
			}
			var out, errs bytes.Buffer
			code := runSetupGuide(ctx, in, &out, &errs, false)
			wantAll(t, name, out.String(), "Use your saved Claude Code login?", "How do you want to log in to Claude Code?")
			if ended := code == identity.ExitOK; ended != (tc.want != first) {
				t.Errorf("the guide ended with %d\n%s\n%s", code, &out, &errs)
			}
			if got := savedLogin(f.Home, "CLAUDE_CODE_OAUTH_TOKEN"); got != tc.want {
				t.Errorf("the saved login is %q, want %q\n%s", got, tc.want, &out)
			}
		})
	}
}

// TestASignInStartsInAnEmptyFolder: the agent's own sign-in runs outside every rule, so it starts neither in the project
// an agent has worked in, whose settings it would load, nor with the logins of the others.
func TestASignInStartsInAnEmptyFolder(t *testing.T) {
	home, project, bin := t.TempDir(), t.TempDir(), t.TempDir()
	noLogins(t)
	write(t, filepath.Join(project, ".claude/settings.json"), "{}")
	t.Chdir(project)
	report := filepath.Join(bin, "report")
	program := filepath.Join(bin, "agent")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n{ pwd -P; ls -A; } > "+report+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	real := guideLookPath
	t.Cleanup(func() { guideLookPath = real })
	guideLookPath = func(name string) (string, error) {
		if name == "script" {
			return "", os.ErrNotExist
		}
		return real(name)
	}
	at, done, err := openSignIn(home)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	for name, start := range map[string]func() error{
		"setup-token": func() error { _, err := realGuideChildLogin(t.Context(), program, home); return err },
		"login": func() error {
			return guideKeptSignIn(t.Context(), program, []string{"login"}, "CODEX_HOME="+filepath.Join(home, at))
		},
	} {
		if err := start(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := os.ReadFile(report)
		where, held, _ := strings.Cut(string(got), "\n")
		state, linkErr := filepath.EvalSymlinks(filepath.Join(home, ".tego"))
		if err != nil || linkErr != nil || filepath.Dir(where) != state || strings.Contains(held, ".claude") {
			t.Errorf("%s started in %q, which holds %q (%v, %v); want a folder of its own in %s", name, where, held, err, linkErr, state)
		}
	}
}

// TestWhatTheGuideStartsHoldsNoLogin: a program the guide starts for itself (npm, the dashboard's starter) has no login
// in its environment, which other programs of the account can read while it runs.
func TestWhatTheGuideStartsHoldsNoLogin(t *testing.T) {
	noLogins(t)
	for _, a := range guideAgents {
		for _, name := range a.savedNames() {
			t.Setenv(name, "a-login")
		}
	}
	t.Setenv("TEGO_TEST_KEPT", "stays")
	var out strings.Builder
	c := proc.Command("env")
	c.Stdout = &out
	if err := runGuideCommand(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "a-login") || !strings.Contains(out.String(), "TEGO_TEST_KEPT=stays\n") {
		t.Errorf("the environment of what the guide starts:\n%s", out.String())
	}
}
