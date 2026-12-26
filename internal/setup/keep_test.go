// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestAgentKeyIsKeptWithoutAPassList (ADR 0067 D5): rules for an agent with no pass list (no-secrets not chosen) name
// the agent's login variables in env.keep, so the run, which leaves out what looks like a credential, still hands the
// agent its own key; the note says so. With no-secrets the names go to env.pass, as before, and no keep is written.
func TestAgentKeyIsKeptWithoutAPassList(t *testing.T) {
	dir := project(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	m := config.Builtin()
	m.Home = home
	env := CheckEnv{Machine: m, Options: []agent.CompileOption{agent.WithPATH(bin + ":/usr/bin:/bin"), agent.WithHome(home)}}

	r, err := Compose(Options{Presets: []string{"no-prod,repo-only-writes"}, Writes: []string{"src/"}, Name: "p", Dir: dir, Agent: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	text := string(r.Contract)
	if !strings.Contains(text, "  keep:\n") || !strings.Contains(text, "CLAUDE_CODE_OAUTH_TOKEN") || !strings.Contains(text, "ANTHROPIC_API_KEY") {
		t.Fatalf("rules do not keep the agent's login variables:\n%s", text)
	}
	if strings.Contains(text, "  pass:\n") {
		t.Errorf("rules with no-secrets left out write a pass list:\n%s", text)
	}
	if !slices.ContainsFunc(r.Notes, func(n string) bool { return strings.Contains(n, "env.keep passes these login variables") }) {
		t.Errorf("no note about env.keep: %q", r.Notes)
	}
	if _, err := Create(r, dir); err != nil {
		t.Fatal(err)
	}
	ds, ok := CheckFile(r.Contract, filepath.Join(t.TempDir(), "p.yaml"), dir, env)
	if !ok {
		t.Fatalf("rules do not compile: %v\n%s", ds, text)
	}

	r, err = Compose(Options{Presets: []string{"no-secrets,no-prod,repo-only-writes"}, Writes: []string{"src/"}, Name: "q", Dir: dir, Agent: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	if text := string(r.Contract); strings.Contains(text, "keep:") || !strings.Contains(text, "  pass:\n") {
		t.Errorf("rules with no-secrets keep instead of passing:\n%s", text)
	}
}

// TestCommandOfAKnownAgentKeepsItsSignIns (ADR 0067 D5): `tego setup --command` with a program the agent table knows
// writes the same env.keep as --agent, every sign-in variable of it (Codex's exec key too), though it adds none of the
// agent's other needs. The program is the line's first word, so a quoted prompt, which makes the contract's command
// /bin/sh -c, keeps them too; an unknown program, a line that starts something else first and a contract with a pass
// list get no keep.
func TestCommandOfAKnownAgentKeepsItsSignIns(t *testing.T) {
	dir := project(t)
	for command, want := range map[string][]string{
		"claude -p fix":               {"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"},
		"claude -p 'fix the tests'":   {"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"},
		"/usr/local/bin/codex exec x": {"OPENAI_API_KEY", "CODEX_API_KEY"},
		"pi -p fix":                   {"ANTHROPIC_API_KEY", "ANTHROPIC_OAUTH_TOKEN", "OPENAI_API_KEY"},
		"make test":                   nil,
		"npx claude -p fix":           nil,
		"sh -c 'claude -p fix'":       nil,
		"CI=1 claude -p fix":          nil,
	} {
		r, err := Compose(Options{Presets: []string{"no-prod"}, Name: "p", Dir: dir, Command: command})
		if err != nil {
			t.Fatal(err)
		}
		text := string(r.Contract)
		if kept := strings.Contains(text, "keep:"); kept != (want != nil) {
			t.Errorf("%s: keep written %t:\n%s", command, kept, text)
		}
		for _, name := range want {
			if n := strings.Count(text, `"`+name+`"`); n != 1 {
				t.Errorf("%s: keep names %s %d times, want once:\n%s", command, name, n, text)
			}
		}
		if strings.Contains(text, "CLAUDE_CONFIG_DIR") || strings.Contains(text, "CODEX_HOME") || strings.Contains(text, "PI_CODING_AGENT_DIR") {
			t.Errorf("%s: --command got the agent's other needs:\n%s", command, text)
		}
	}
	r, err := Compose(Options{Presets: []string{"no-prod"}, Name: "p", Dir: dir, Command: "claude", Pass: []string{"PATH"}})
	if err != nil {
		t.Fatal(err)
	}
	if text := string(r.Contract); strings.Contains(text, "keep:") {
		t.Errorf("a pass list got a keep:\n%s", text)
	}
}
