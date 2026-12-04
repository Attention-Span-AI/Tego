// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func saveRules(t *testing.T, w registryWorld, name, body string) string {
	t.Helper()
	agents := filepath.Join(w.user, registry.AgentsDir)
	if err := os.MkdirAll(agents, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(agents, name+".yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSetupUsesSavedRulesAsTheyAre: rules imported for Claude Code are offered as "Use saved rules", checked in the
// project, and kept as they are: no copy, no Overwrite question.
func TestSetupUsesSavedRulesAsTheyAre(t *testing.T) {
	w := newRegistryWorld(t)
	body := "version: 0\nname: lab\nharness: claude-code\ncommand: [\"/bin/sh\"]\n"
	file := saveRules(t, w, "lab", body)
	saveRules(t, w, "other", "version: 0\nname: other\nharness: codex\ncommand: [\"/bin/sh\"]\n")
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// 4: Use saved rules (after the three built-in choices); 1: lab, the only Claude Code rules.
	g := newWalk(strings.NewReader("4\n1\n"), &out, false)
	g.ctx = context.Background()
	rc, err := g.rules(g.ctx, m, "Claude Code", guideAgents[0], w.project)
	if err != nil || rc.file != file {
		t.Fatalf("rules: %+v, %v\n%s", rc, err, &out)
	}
	if strings.Contains(out.String(), "other") {
		t.Errorf("rules for another agent were offered:\n%s", &out)
	}
	code, err := g.saveAgent(g.ctx, m, guideAgents[0], "", "lab", w.project, &rc, false, os.Stderr)
	if err != nil || code != identity.ExitOK {
		t.Fatalf("save: %d %v", code, err)
	}
	wantAll(t, "saved rules", out.String(), "Use saved rules", "Which rules?", "✓ Using lab as it is")
	if strings.Contains(out.String(), "Overwrite it?") {
		t.Errorf("asked to overwrite the very rules picked:\n%s", &out)
	}
	if b, _ := os.ReadFile(file); string(b) != body {
		t.Errorf("the saved rules changed:\n%s", b)
	}
}

// TestSetupOffersNoSavedRulesForAnotherAgent: with only another agent's rules saved, the choice is not offered.
func TestSetupOffersNoSavedRulesForAnotherAgent(t *testing.T) {
	w := newRegistryWorld(t)
	saveRules(t, w, "other", "version: 0\nname: other\nharness: codex\ncommand: [\"/bin/sh\"]\n")
	m, _, _ := loadMachine(config.TrustWarn)
	if got := savedRulesFor(m, guideAgents[0]); len(got) != 0 {
		t.Errorf("offered %v for Claude Code", got)
	}
}
