// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestAnUnknownCommandSaysWhatToType: a slip, another tool's word, saved rules, a rules file and a program each lead to
// the command that was meant. The word install never leads to the command that removes Tego.
func TestAnUnknownCommandSaysWhatToType(t *testing.T) {
	w := newAgentWorld(t)
	w.rules(t, "shop", `["claude"]`, w.Project)
	bin := t.TempDir()
	writeExecutable(t, filepath.Join(bin, "gemini"), "#!/bin/sh\n")
	writeExecutable(t, filepath.Join(bin, "ls"), "#!/bin/sh\n")
	t.Setenv("PATH", bin)
	for _, tc := range []struct{ typed, want string }{
		{"claud", `tego: unknown command "claud"; did you mean tego claude? [usage]`},
		{"cluade", `did you mean tego claude?`},
		{"claude-code", `did you mean tego claude?`},
		{"dashbord", `did you mean tego dashboard?`},
		{"install", `did you mean tego setup?`},
		{"instal", `did you mean tego setup?`},
		{"uninstal", `did you mean tego uninstall?`},
		{"ls", `did you mean tego session list?`},
		{"sessoin", `did you mean tego session?`},
		{"shop", `to start an agent under these rules: tego run shop`},
		{"./agent.yaml", `to start an agent under these rules: tego run ./agent.yaml`},
		{"my\x1brules.yaml", `tego run 'my\x1brules.yaml'`},
		{"gemini", `to start gemini under rules: tego setup, then choose Another program`},
		{"xyzzy", `run tego help for the list`},
		{"r", `run tego help for the list`},
		{"session lsit", `tego session: unknown command "lsit"; did you mean tego session list?`},
		{"session xyzzy", `run tego session for the list`},
		{"dash", `did you mean tego dashboard?`},
		{"rules hist shop", `tego rules: unknown command "hist"; did you mean tego rules history?`},
		{"rules undoo shop", `did you mean tego rules undo?`},
		{"help claud", `tego help: no command "claud"; did you mean tego claude?`},
		{"help xyzzy", `run tego help -a for the list`},
	} {
		code, out, errs := run(t, strings.Fields(tc.typed)...)
		if code != identity.ExitUsage || out != "" || !strings.Contains(errs, tc.want) || strings.Count(errs, "\n") != 1 {
			t.Errorf("tego %s: exit %d, want %q in one line\n%s%s", tc.typed, code, tc.want, out, errs)
		}
	}
}
