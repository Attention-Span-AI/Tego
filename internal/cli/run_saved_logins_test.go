// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunSavedLogins(t *testing.T) {
	for _, kind := range []string{"saved", "exported", "exported-empty", "missing", "readable", "linked", "foreign"} {
		t.Run(kind, func(t *testing.T) {
			f := onFixture(t, "fresh")
			if kind == "foreign" && os.Geteuid() != 0 {
				t.Skip("changing a file to a foreign owner is unavailable to this uid")
			}
			if err := saveLogin(f.Home, "CODEX_API_KEY", "saved-token"); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(f.Home, agentEnvRel)
			t.Setenv("CODEX_API_KEY", "")
			if err := os.Unsetenv("CODEX_API_KEY"); err != nil {
				t.Fatal(err)
			}
			want := "saved-token"
			switch kind {
			case "exported":
				t.Setenv("CODEX_API_KEY", "exported-token")
				want = "exported-token"
			case "exported-empty":
				t.Setenv("CODEX_API_KEY", "")
				want = ""
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				want = ""
			case "readable":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
				want = ""
			case "foreign":
				if err := os.Chown(path, 1, -1); err != nil {
					t.Skipf("cannot give the test file a foreign owner: %v", err)
				}
				want = ""
			case "linked":
				target := path + "-target"
				if err := os.Rename(path, target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
				want = ""
			}
			contract := filepath.Join(f.Project, "saved-login.yaml")
			if err := os.WriteFile(contract, []byte("version: 0\nname: login\nharness: codex\ncommand: [/bin/sh]\nenv: {pass: [CODEX_API_KEY]}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			old := launchEnviron
			t.Cleanup(func() { launchEnviron = old })
			seen := "not-called"
			launchEnviron = func() []string {
				seen = os.Getenv("CODEX_API_KEY")
				cancel() // Stop before backend selection or launching a real program.
				return os.Environ()
			}
			var out bytes.Buffer
			_ = runRun(ctx, runOptions{contract: contract, offline: true}, &out)
			if seen != want {
				t.Fatalf("run compile saw %q, want %q: %s", seen, want, &out)
			}
			unsafe := kind == "readable" || kind == "foreign" || kind == "linked"
			lines := strings.Count(out.String(), "Ignored saved logins:")
			if unsafe && lines != 1 || !unsafe && lines != 0 {
				t.Fatalf("saved login diagnostic count %d: %s", lines, &out)
			}
		})
	}
}

// TestRunSavedLoginsFollowTheRunsAgent: a saved sign-in is put in a run's environment only when it is a sign-in of the
// agent the run starts, by the harness compile resolves (a named harness, else the command given after --, else the
// contract's own command). Another agent's saved sign-in stays out, so a contract with no env: section does not hand it
// on, and so do all of them for a run that starts neither agent; the run's first lines name what was not passed and how
// to pass it on purpose. A variable the person exported is untouched and never named, and no line is printed when
// nothing was left out. The agent's own sign-in reaches it as before.
func TestRunSavedLoginsFollowTheRunsAgent(t *testing.T) {
	const claude, codex = "CLAUDE_CODE_OAUTH_TOKEN", "CODEX_API_KEY"
	cases := []struct {
		name     string
		contract string   // the contract's harness: and command: lines
		command  []string // the command given after --
		exported map[string]string
		saved    []string
		passed   []string // saved sign-ins the compile must see, by the saved value
		named    []string // the sign-ins the line names
		why      string
	}{
		{name: "claude-code names its own", contract: "harness: claude-code\ncommand: [/bin/sh]\n", saved: []string{claude, codex},
			passed: []string{claude}, named: []string{codex}, why: "this run starts Claude Code"},
		{name: "codex names its own", contract: "harness: codex\ncommand: [/bin/sh]\n", saved: []string{claude, codex},
			passed: []string{codex}, named: []string{claude}, why: "this run starts Codex"},
		{name: "auto from the contract's command", contract: "command: [/opt/bin/claude]\n", saved: []string{claude, codex},
			passed: []string{claude}, named: []string{codex}, why: "this run starts Claude Code"},
		{name: "auto from the command after --", contract: "command: [/bin/sh]\n", command: []string{"codex", "exec"}, saved: []string{claude, codex},
			passed: []string{codex}, named: []string{claude}, why: "this run starts Codex"},
		{name: "a custom command gets none", contract: "command: [/bin/sh]\n", saved: []string{claude, codex},
			named: []string{claude, codex}, why: "this run starts neither Claude Code nor Codex"},
		{name: "generic is none even for a program named codex", contract: "harness: generic\ncommand: [codex]\n", saved: []string{codex},
			named: []string{codex}, why: "this run starts neither Claude Code nor Codex"},
		{name: "the person's own variable is untouched", contract: "harness: claude-code\ncommand: [/bin/sh]\n", saved: []string{claude, codex},
			exported: map[string]string{codex: "mine"}, passed: []string{claude}},
		{name: "the person's own variable for a custom command", contract: "command: [/bin/sh]\n", saved: []string{claude},
			exported: map[string]string{claude: "mine"}},
		{name: "a custom command whose contract names the variable in env.pass gets that one", contract: "command: [/bin/sh]\nenv:\n  pass: [PATH, " + claude + "]\n",
			saved: []string{claude, codex}, passed: []string{claude}, named: []string{codex}, why: "this run starts neither Claude Code nor Codex"},
		{name: "an env.pass that does not name it passes none", contract: "command: [/bin/sh]\nenv:\n  pass: [PATH]\n", saved: []string{claude},
			named: []string{claude}, why: "this run starts neither Claude Code nor Codex"},
		{name: "an empty env.pass passes none", contract: "command: [/bin/sh]\nenv:\n  pass: []\n", saved: []string{claude},
			named: []string{claude}, why: "this run starts neither Claude Code nor Codex"},
		{name: "codex with the other agent's variable named gets both", contract: "harness: codex\ncommand: [/bin/sh]\nenv:\n  pass: [PATH, " + claude + "]\n",
			saved: []string{claude, codex}, passed: []string{claude, codex}},
		{name: "nothing saved says nothing", contract: "command: [/bin/sh]\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			for _, v := range c.saved {
				if err := saveLogin(f.Home, v, "saved-"+v); err != nil {
					t.Fatal(err)
				}
			}
			for _, v := range []string{claude, codex} {
				t.Setenv(v, "")
				if err := os.Unsetenv(v); err != nil {
					t.Fatal(err)
				}
			}
			for v, val := range c.exported {
				t.Setenv(v, val)
			}
			contract := filepath.Join(f.Project, "agent-login.yaml")
			if err := os.WriteFile(contract, []byte("version: 0\nname: login\n"+c.contract), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			old := launchEnviron
			t.Cleanup(func() { launchEnviron = old })
			seen := map[string]string{}
			launchEnviron = func() []string {
				for _, v := range []string{claude, codex} {
					if val, ok := os.LookupEnv(v); ok {
						seen[v] = val
					}
				}
				cancel() // Stop before backend selection or launching a real program.
				return os.Environ()
			}
			var out bytes.Buffer
			_ = runRun(ctx, runOptions{contract: contract, command: c.command, offline: true}, &out)
			want := map[string]string{}
			for _, v := range c.passed {
				want[v] = "saved-" + v
			}
			for v, val := range c.exported {
				want[v] = val
			}
			if len(seen) != len(want) {
				t.Errorf("compile saw %v, want %v: %s", seen, want, &out)
			}
			for v, val := range want {
				if seen[v] != val {
					t.Errorf("compile saw %s=%q, want %q: %s", v, seen[v], val, &out)
				}
			}
			line := ""
			for _, l := range strings.Split(out.String(), "\n") {
				if strings.HasPrefix(l, "Saved sign-ins not passed") {
					line += l + "\n"
				}
			}
			if len(c.named) == 0 {
				if line != "" {
					t.Errorf("a line when nothing was left out: %s", line)
				}
				return
			}
			wantLine := "Saved sign-ins not passed to this run: " + strings.Join(c.named, ", ") + " (" + c.why +
				"). To pass one on purpose, name it in the contract's env.pass, or export it in your own shell before the run.\n"
			if line != wantLine {
				t.Errorf("line %q, want %q", line, wantLine)
			}
		})
	}
}
