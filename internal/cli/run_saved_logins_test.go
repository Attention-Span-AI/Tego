// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/sys"
)

func TestRunSavedLogins(t *testing.T) {
	for _, kind := range []string{"saved", "exported", "exported-empty", "missing", "readable", "linked", "foreign", "longest", "too-long"} {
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
			case "longest", "too-long":
				// The rest of the file is one comment line, so its length alone decides.
				size := agentEnvMax
				if kind == "too-long" {
					size, want = agentEnvMax+1, ""
				}
				b := []byte("CODEX_API_KEY='saved-token'\n#")
				if err := os.WriteFile(path, append(b, bytes.Repeat([]byte("x"), size-len(b))...), 0600); err != nil {
					t.Fatal(err)
				}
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
			unsafe := kind == "readable" || kind == "foreign" || kind == "linked" || kind == "too-long"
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
// nothing was left out. The agent's own sign-in reaches it when the contract keeps it (env.keep) or has a pass list;
// with neither, the run would leave it out as a credential (ADR 0067 D5), so it is not loaded and a second line says
// how to keep it.
func TestRunSavedLoginsFollowTheRunsAgent(t *testing.T) {
	const claude, codex = "CLAUDE_CODE_OAUTH_TOKEN", "CODEX_API_KEY"
	keep := func(name string) string { return "env:\n  keep: [" + name + "]\n" }
	// The one variable two agents sign in with: the guide saves it for Claude Code or for Pi.
	const anthropic = "ANTHROPIC_API_KEY"
	all := []string{claude, codex, anthropic}
	cases := []struct {
		name     string
		contract string   // the contract's harness: and command: lines
		command  []string // the command given after --
		exported map[string]string
		saved    []string
		passed   []string // saved sign-ins the compile must see, by the saved value
		named    []string // the sign-ins the line names
		why      string
		unkept   []string // the agent's own sign-ins the second line names
		agent    string   // the agent that line names
	}{
		{name: "claude-code names its own", contract: "harness: claude-code\ncommand: [/bin/sh]\n" + keep(claude), saved: []string{claude, codex},
			passed: []string{claude}, named: []string{codex}, why: "this run starts Claude Code"},
		{name: "codex names its own", contract: "harness: codex\ncommand: [/bin/sh]\n" + keep(codex), saved: []string{claude, codex},
			passed: []string{codex}, named: []string{claude}, why: "this run starts Codex"},
		{name: "auto from the contract's command", contract: "command: [/opt/bin/claude]\n" + keep(claude), saved: []string{claude, codex},
			passed: []string{claude}, named: []string{codex}, why: "this run starts Claude Code"},
		{name: "auto from the command after --", contract: "command: [/bin/sh]\n" + keep(codex), command: []string{"codex", "exec"}, saved: []string{claude, codex},
			passed: []string{codex}, named: []string{claude}, why: "this run starts Codex"},
		{name: "the agent's own, not kept, is left out and named", contract: "harness: claude-code\ncommand: [/bin/sh]\n", saved: []string{claude, codex},
			named: []string{codex}, why: "this run starts Claude Code", unkept: []string{claude}, agent: "Claude Code"},
		{name: "env.keep names another agent's sign-in", contract: "command: [/bin/sh]\n" + keep(claude), saved: []string{claude},
			passed: []string{claude}},
		{name: "pi gets neither of the other agents' sign-ins", contract: "command: [/opt/bin/pi]\n", saved: []string{claude, codex},
			named: []string{claude, codex}, why: "this run starts Pi"},
		// A command named pi is taken for Pi by its name alone, so a key saved for Claude Code's use reaches it too where
		// the contract keeps that name: the changelog and GAPS C104 say so.
		{name: "pi gets the Anthropic key it keeps, whichever agent it was saved for", contract: "command: [/opt/bin/pi]\n" + keep(anthropic), saved: []string{claude, codex, anthropic},
			passed: []string{anthropic}, named: []string{claude, codex}, why: "this run starts Pi"},
		{name: "pi's own, not kept, is left out and named", contract: "command: [/opt/bin/pi]\n", saved: []string{anthropic},
			unkept: []string{anthropic}, agent: "Pi"},
		{name: "a program named pi under harness: generic gets no saved key", contract: "harness: generic\ncommand: [/opt/bin/pi]\n", saved: []string{anthropic},
			named: []string{anthropic}, why: "this run starts no agent they were saved for"},
		{name: "a custom command gets none", contract: "command: [/bin/sh]\n", saved: []string{claude, codex},
			named: []string{claude, codex}, why: "this run starts no agent they were saved for"},
		{name: "generic is none even for a program named codex", contract: "harness: generic\ncommand: [codex]\n", saved: []string{codex},
			named: []string{codex}, why: "this run starts no agent they were saved for"},
		{name: "the person's own variable is untouched", contract: "harness: claude-code\ncommand: [/bin/sh]\n" + keep(claude), saved: []string{claude, codex},
			exported: map[string]string{codex: "mine"}, passed: []string{claude}},
		{name: "the person's own variable for a custom command", contract: "command: [/bin/sh]\n", saved: []string{claude},
			exported: map[string]string{claude: "mine"}},
		{name: "a custom command whose contract names the variable in env.pass gets that one", contract: "command: [/bin/sh]\nenv:\n  pass: [PATH, " + claude + "]\n",
			saved: []string{claude, codex}, passed: []string{claude}, named: []string{codex}, why: "this run starts no agent they were saved for"},
		{name: "an env.pass that does not name it passes none", contract: "command: [/bin/sh]\nenv:\n  pass: [PATH]\n", saved: []string{claude},
			named: []string{claude}, why: "this run starts no agent they were saved for"},
		{name: "an empty env.pass passes none", contract: "command: [/bin/sh]\nenv:\n  pass: []\n", saved: []string{claude},
			named: []string{claude}, why: "this run starts no agent they were saved for"},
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
			for _, v := range all {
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
				for _, v := range all {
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
			wantLine := ""
			if len(c.named) > 0 {
				wantLine = "Saved sign-ins not passed to this run: " + strings.Join(c.named, ", ") + " (" + c.why +
					"). To pass one on purpose, name it in the contract's env.keep.\n"
			}
			if len(c.unkept) > 0 {
				wantLine += "Saved sign-ins not passed to this run: " + strings.Join(c.unkept, ", ") +
					" (the contract's env.keep does not name it, and a run leaves out what looks like a credential). To pass it to " +
					c.agent + ", add it to the contract's env.keep.\n"
			}
			if line != wantLine {
				t.Errorf("line %q, want %q", line, wantLine)
			}
		})
	}
}

// TestRunSavedLoginsThroughSudo: a run started with sudo is root's, and the saved sign-ins are the person's who typed
// it. They are read as that person, with their uid and group and no capability, so the agent gets its sign-in as it does
// without sudo, where root's own reading refused the file as someone else's on every such run. Root that no sudo
// started reads as itself, and a person whose group is not known has nothing read (the run is refused for that). As
// root (the root suites) the file belongs to another user and the reading really is theirs, and a third user's file in
// that home is still refused.
func TestRunSavedLoginsThroughSudo(t *testing.T) {
	const name, ignored = "CODEX_API_KEY", "Ignored saved logins:"
	root := os.Geteuid() == 0
	type kase struct {
		name             string
		viaSudo, noGroup bool
		third            bool // the file is neither root's nor the person's
		seen             string
		lines            int // how often the run says it ignored the file
		asPerson         bool
	}
	cases := []kase{
		{name: "sudo", viaSudo: true, seen: "saved-token", asPerson: true},
		{name: "root without sudo", seen: "saved-token"},
		{name: "the person's group is not known", viaSudo: true, noGroup: true},
	}
	if root {
		cases = append(cases, kase{name: "a third user's file", viaSudo: true, third: true, lines: 1, asPerson: true})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			if err := saveLogin(f.Home, name, "saved-token"); err != nil {
				t.Fatal(err)
			}
			person := passUser{uid: os.Geteuid(), gid: os.Getegid() + 1}
			if root && tc.viaSudo {
				person = handOver(t, f.Home)
			}
			if tc.third {
				if err := os.Chown(filepath.Join(f.Home, agentEnvRel), passUID+1, passGID); err != nil {
					t.Fatal(err)
				}
			}
			asked := asRoot(t, person, tc.viaSudo)
			if tc.noGroup {
				invokingGID = func(int) (int, bool) { return 0, false }
			}
			t.Setenv(name, "")
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
			contract := filepath.Join(f.Project, "sudo-login.yaml")
			if err := os.WriteFile(contract, []byte("version: 0\nname: login\nharness: codex\ncommand: [/bin/sh]\nenv: {keep: ["+name+"]}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			old := launchEnviron
			t.Cleanup(func() { launchEnviron = old })
			seen := "not-called"
			launchEnviron = func() []string {
				seen = os.Getenv(name)
				cancel() // Stop before backend selection or launching a real program.
				return os.Environ()
			}
			var out bytes.Buffer
			_ = runRun(ctx, runOptions{contract: contract, offline: true}, &out)
			if seen != tc.seen {
				t.Errorf("run compile saw %q, want %q: %s", seen, tc.seen, &out)
			}
			if n := strings.Count(out.String(), ignored); n != tc.lines {
				t.Errorf("the run said %d times that it ignored the file, want %d: %s", n, tc.lines, &out)
			}
			u, g := uint32(person.uid), uint32(person.gid)
			var want []sys.TaskCreds
			if tc.asPerson {
				want = []sys.TaskCreds{{EUID: u, EGID: g, FSUID: u, FSGID: g, Groups: []uint32{g}}}
			}
			if !reflect.DeepEqual(*asked, want) && len(*asked)+len(want) > 0 {
				t.Errorf("the file was read as %+v, want %+v", *asked, want)
			}
		})
	}
}
