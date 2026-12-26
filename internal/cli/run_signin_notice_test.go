// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAPlainScriptsStartInATerminalSaysNothingOfSignIns: the sign-ins saved for an agent are of no concern to a script
// somebody runs at a terminal. -v, piped output and a run of an agent still say which were not passed.
func TestAPlainScriptsStartInATerminalSaysNothingOfSignIns(t *testing.T) {
	const claude, codex = "CLAUDE_CODE_OAUTH_TOKEN", "CODEX_API_KEY"
	for _, c := range []struct {
		name, contract    string
		terminal, verbose bool
		said              bool
	}{
		{"a script at a terminal", "command: [/bin/sh]\n", true, false, false},
		{"a script at a terminal with -v", "command: [/bin/sh]\n", true, true, true},
		{"a script whose output is piped", "command: [/bin/sh]\n", false, false, true},
		{"an agent at a terminal", "harness: claude-code\ncommand: [/bin/sh]\n", true, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			for _, v := range []string{claude, codex} {
				t.Setenv(v, "")
				if err := os.Unsetenv(v); err != nil {
					t.Fatal(err)
				}
			}
			if err := saveLogin(f.Home, codex, "saved"); err != nil {
				t.Fatal(err)
			}
			contract := filepath.Join(f.Project, "agent-login.yaml")
			if err := os.WriteFile(contract, []byte("version: 0\nname: login\n"+c.contract), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			oldTerminal, oldEnviron := stderrIsTerminal, launchEnviron
			t.Cleanup(func() { stderrIsTerminal, launchEnviron = oldTerminal, oldEnviron })
			stderrIsTerminal = func() bool { return c.terminal }
			launchEnviron = func() []string {
				cancel() // Stop before backend selection or launching a real program.
				return os.Environ()
			}
			var out bytes.Buffer
			_ = runRun(ctx, runOptions{contract: contract, offline: true, verbose: c.verbose}, &out)
			if said := strings.Contains(out.String(), "Saved sign-ins not passed to this run: "+codex); said != c.said {
				t.Errorf("the line is said: %v, want %v:\n%s", said, c.said, &out)
			}
		})
	}
}
