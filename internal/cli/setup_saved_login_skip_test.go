// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// Round seven, A and C (NixOS row): a line of agent.env written without the single quotes was skipped silently, so the
// agent said "Not logged in" and `tego setup` said "installed, not signed in" with no word of why. A skipped line is now
// named by its number and the file, and its text, which may be the sign-in itself, is never printed.
func TestSkippedSavedLoginLineIsNamedNotShown(t *testing.T) {
	const dummy = "dummy-not-a-token-0001"
	f := onFixture(t, "fresh")
	noLogins(t)
	fakeProgram(t, "claude")
	if err := saveLogin(f.Home, "CODEX_API_KEY", "dummy-not-a-token-0002"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.Home, agentEnvRel)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("# a comment is not a skipped line\n\nCLAUDE_CODE_OAUTH_TOKEN=" + dummy + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	values := readSavedLogins(f.Home, &out)
	if values["CLAUDE_CODE_OAUTH_TOKEN"] != "" || values["CODEX_API_KEY"] == "" {
		t.Fatalf("the quoted line must be read and the unquoted one not: %v", len(values))
	}
	for _, want := range []string{"line 4 of " + path, "NAME='value'", "tego setup writes the file in that form"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the run's first lines lack %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "line 1 ") || strings.Contains(out.String(), "line 3 ") {
		t.Errorf("a comment or a blank line was called skipped:\n%s", out.String())
	}

	// The same through a run, and the guide's first screen.
	out.Reset()
	loadRunSavedLogins(runOptions{}, f.Home, "", agent.EnvSection{}, &out)
	_, _, why := agentChoices(f.Home)
	for name, text := range map[string]string{"run": out.String(), "guide": why} {
		if !strings.Contains(text, "line 4 of "+path) {
			t.Errorf("%s does not name the skipped line:\n%s", name, text)
		}
		for _, secret := range []string{dummy, "dummy-not-a-token-0002"} {
			if strings.Contains(text, secret) {
				t.Errorf("%s prints a sign-in's value", name)
			}
		}
	}
}

// TestAFailedScriptHearsWhichSignInsItDidNotGet: the start of a script at a terminal says nothing of the saved sign-ins
// it leaves out, and a script may start an agent that Tego does not see. When it ends with an error, the last line says
// which it did not get.
func TestAFailedScriptHearsWhichSignInsItDidNotGet(t *testing.T) {
	const key = "ANTHROPIC_API_KEY"
	const said = "Your saved sign-ins were not passed to this run: " + key + ". If it needs one, name it under env.keep in its rules."
	for _, c := range []struct {
		name     string
		contract agent.Contract
		opts     runOptions
		exit     int
		terminal bool
		want     string
	}{
		{"it failed", agent.Contract{Command: []string{"./start-claude.sh"}}, runOptions{}, 1, true, said},
		{"it ended well", agent.Contract{Command: []string{"./start-claude.sh"}}, runOptions{}, 0, true, ""},
		{"an agent, whose start says it", agent.Contract{Command: []string{"codex"}}, runOptions{}, 1, true, ""},
		{"the rules name it", agent.Contract{Command: []string{"./start-claude.sh"}, Env: agent.EnvSection{Keep: []string{key}}}, runOptions{}, 1, true, ""},
		{"the rules give it a value", agent.Contract{Command: []string{"./start-claude.sh"}, Env: agent.EnvSection{Set: map[string]string{key: "theirs"}}}, runOptions{}, 1, true, ""},
		{"the rules deny it", agent.Contract{Command: []string{"./start-claude.sh"}, Env: agent.EnvSection{Deny: []string{key}}}, runOptions{}, 1, true, ""},
		{"--no-summary, which says it at the start", agent.Contract{Command: []string{"./start-claude.sh"}}, runOptions{noSummary: true}, 1, true, ""},
		{"-v, which says it at the start", agent.Contract{Command: []string{"./start-claude.sh"}}, runOptions{verbose: true}, 1, true, ""},
		{"piped output, which says it at the start", agent.Contract{Command: []string{"./start-claude.sh"}}, runOptions{}, 1, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			noLogins(t)
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
			if err := saveLogin(f.Home, key, "saved"); err != nil {
				t.Fatal(err)
			}
			terminal := stderrIsTerminal
			t.Cleanup(func() { stderrIsTerminal = terminal })
			stderrIsTerminal = func() bool { return c.terminal }
			sum := &endSummary{agentFailed: c.exit, machine: &config.Machine{Home: f.Home}}
			if got := signInsLeftHint(c.opts, &agent.RuleTable{Contract: &c.contract}, sum); got != c.want {
				t.Errorf("said %q, want %q", got, c.want)
			}
		})
	}
}
