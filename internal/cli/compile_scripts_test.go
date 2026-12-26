// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestRulesCheckSaysAScriptTheRunWillRefuse: the command is a script, and the interpreter it names is itself a script
// whose own interpreter no rule grants. tego run stops at its start for it, so tego rules check says so, in the run's
// words, and keeps its exit status.
func TestRulesCheckSaysAScriptTheRunWillRefuse(t *testing.T) {
	summaryHarness(t)
	dir := t.TempDir()
	t.Chdir(dir)
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	agent, node := filepath.Join(bin, "agent"), filepath.Join(bin, "node")
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(agent, "#!/usr/bin/env node\n")
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	rules := filepath.Join(dir, "agent.yaml")
	write(rules, "version: 0\nname: scripted\ncommand: [\""+agent+"\"]\n")

	check := func() (int, string) {
		var out, errs bytes.Buffer
		code := runCompile(context.Background(), rules, compileRequest{}, &out, &errs)
		return code, errs.String()
	}
	const says = `script interpreter is not granted: script "`
	write(node, "#!/bin/sh\n")
	code, errs := check()
	if code != identity.ExitOK || !strings.Contains(errs, says+node+`" needs "/bin/sh"`) {
		t.Errorf("exit %d, want the run's refusal beside a clean exit:\n%s", code, errs)
	}
	// A node that is a program is what the run starts: nothing to say.
	if err := os.Remove(node); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/true", node); err != nil {
		t.Fatal(err)
	}
	if code, errs := check(); code != identity.ExitOK || strings.Contains(errs, says) {
		t.Errorf("exit %d, nothing is refused here:\n%s", code, errs)
	}
}
