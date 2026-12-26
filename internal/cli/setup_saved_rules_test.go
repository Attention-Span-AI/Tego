// SPDX-License-Identifier: AGPL-3.0-only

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
	code, err := g.saveAgent(g.ctx, m, guideAgents[0], "", "lab", w.project, &rc, os.Stderr)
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

// TestSetupRulesStepNamesProgramsNotInstalled: rules can be imported and chosen before the tools they name are
// installed, and tego run then refuses. The Rules step says which program is missing, once each, with the check to run
// after installing it: the lines tego rules import prints. Rules whose programs are all there get no such line.
func TestSetupRulesStepNamesProgramsNotInstalled(t *testing.T) {
	const want = "! nosuchprogram isn't installed: install it, then check with tego rules check lab"
	const body = "version: 0\nname: lab\nharness: claude-code\ncommand: [\"/bin/sh\"]\n"
	const exec = "exec:\n  allow: [\"/bin/sh\", \"nosuchprogram get\", \"nosuchprogram logs\"]\n"
	for _, tc := range []struct {
		name, rules, answers string
		lines                int
	}{
		// 4: Use saved rules (after the three built-in choices); 1: lab.
		{"saved rules that name a missing program", body + exec, "4\n1\n", 1},
		{"saved rules whose programs are installed", body, "4\n1\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRegistryWorld(t)
			file := saveRules(t, w, "lab", tc.rules)
			m, _, err := loadMachine(config.TrustWarn)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			g := newWalk(strings.NewReader(tc.answers), &out, false)
			g.ctx = context.Background()
			rc, err := g.rules(g.ctx, m, "Claude Code", guideAgents[0], w.project)
			if err != nil || rc.file != file {
				t.Fatalf("rules: %+v, %v\n%s", rc, err, &out)
			}
			if got := strings.Count(out.String(), want); got != tc.lines {
				t.Errorf("%q is printed %d times, want %d:\n%s", want, got, tc.lines, &out)
			}
		})
	}
	t.Run("a rules file of the person's own", func(t *testing.T) {
		w := newRegistryWorld(t)
		own := filepath.Join(t.TempDir(), "own.yaml")
		if err := os.WriteFile(own, []byte(body+exec), 0o600); err != nil {
			t.Fatal(err)
		}
		m, _, err := loadMachine(config.TrustWarn)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		g := newWalk(strings.NewReader("4\n"+own+"\n"), &out, false) // 4: Use my own rules file, with no rules saved
		g.ctx = context.Background()
		rc, err := g.rules(g.ctx, m, "Claude Code", guideAgents[0], w.project)
		if err != nil || rc.file != own {
			t.Fatalf("rules: %+v, %v\n%s", rc, err, &out)
		}
		if got := strings.Count(out.String(), want); got != 1 {
			t.Errorf("%q is printed %d times, want once:\n%s", want, got, &out)
		}
	})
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
