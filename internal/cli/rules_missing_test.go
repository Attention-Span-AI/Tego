// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestRulesEditSavesRulesNamingAProgramNotInstalledYet: rules can be changed before the programs they name are
// installed (rules imported first, tools later). The edit is saved, and each missing program is named once, with the
// check to run once it is installed.
func TestRulesEditSavesRulesNamingAProgramNotInstalledYet(t *testing.T) {
	w := newRegistryWorld(t)
	path := filepath.Join(w.project, "agent.yaml")
	if err := os.WriteFile(path, []byte("version: 0\nname: helper\ncommand: [\"/bin/sh\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	editor := filepath.Join(t.TempDir(), "editor")
	script := "#!/bin/sh\nprintf 'exec:\\n  allow: [\"/bin/sh\", \"nosuchprogram get\", \"nosuchprogram logs\"]\\n' >> \"$1\"\n"
	if err := os.WriteFile(editor, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", editor)
	code, out, errs := run(t, "rules", "edit", path)
	if code != identity.ExitOK {
		t.Fatalf("exit %d: %s %s", code, out, errs)
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "nosuchprogram get") {
		t.Errorf("the edit was not saved:\n%s", b)
	}
	want := "! nosuchprogram isn't installed: install it, then check with tego rules check helper"
	if strings.Count(out, want) != 1 {
		t.Errorf("want %q once:\n%s", want, out)
	}
}

func TestMissingProgramLines(t *testing.T) {
	ds := []agent.Diagnostic{
		{Code: agent.CodeExecNotOnPath, Message: `exec.allow "kubectl get" is not an executable on the run's PATH`},
		{Code: agent.CodeExecNotOnPath, Message: `exec.allow "kubectl logs" is not an executable on the run's PATH`},
		{Code: agent.CodeExecNotOnPath, Message: `command "claude" is not an executable on the run's PATH`},
		{Code: agent.CodeHostUnresolvable, Message: `net.allow "x" does not resolve`},
	}
	got := strings.Join(missingProgramLines(ds, "sre"), "|")
	want := "kubectl isn't installed: install it, then check with tego rules check sre|" +
		"claude isn't installed: install it, then check with tego rules check sre"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
