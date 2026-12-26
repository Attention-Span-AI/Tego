// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/presets"
)

// TestAnAgentMayRunItsServers: the rules made for each agent, for one task and interactive, let it run servers of its own
// on this computer (net.own_servers) and open no other listener. The rules of a read-only review and those made for another
// command say nothing of it.
func TestAnAgentMayRunItsServers(t *testing.T) {
	load := func(t *testing.T, o Options) *agent.Contract {
		t.Helper()
		if o.Name, o.Dir = "p", project(t, "src/"); !o.ReadOnlyProject {
			o.Writes = []string{"src/"}
		}
		r, err := Compose(o)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(o.Dir, "agent.yaml")
		if err := os.WriteFile(path, r.Contract, 0o600); err != nil {
			t.Fatal(err)
		}
		c, ds, err := agent.Load(path, (&agent.ProfileChain{}).WithBuiltin(presets.Source{}))
		if err != nil || agent.HasErrors(ds) {
			t.Fatalf("Load: %v %v\n%s", err, ds, r.Contract)
		}
		return c
	}
	may := func(c *agent.Contract) bool { return c.Net != nil && c.Net.OwnServers }
	for _, list := range []string{"repo-only-writes", "no-secrets,no-prod,repo-only-writes"} {
		for _, h := range Harnesses() {
			for _, interactive := range []bool{false, true} {
				t.Run(fmt.Sprint(h.Name, " ", interactive, " ", list), func(t *testing.T) {
					if c := load(t, Options{Presets: []string{list}, Agent: h.Name, Interactive: interactive}); !may(c) || c.Net.Listen != nil {
						t.Errorf("net: %+v", c.Net)
					}
					if c := load(t, Options{Presets: []string{list}, Agent: h.Name, Interactive: interactive, ReadOnlyProject: true}); may(c) {
						t.Error("a read-only review may run servers")
					}
				})
			}
		}
		if c := load(t, Options{Presets: []string{list}, Command: "sh -c true"}); may(c) {
			t.Errorf("rules for sh, %s: own_servers is on", list)
		}
	}
}

// TestInteractiveAgentRules: an interactive Claude Code starts `claude` with its own default settings and reaches its
// model directly; the rules compile, and the option combinations that make no sense are refused.
func TestInteractiveAgentRules(t *testing.T) {
	dir := project(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	m := config.Builtin()
	m.Home = home
	env := CheckEnv{Machine: m, Options: []agent.CompileOption{agent.WithPATH(bin + ":/usr/bin:/bin"), agent.WithHome(home)}}
	base := Options{Presets: []string{"no-secrets,no-prod,repo-only-writes"}, Writes: []string{"src/"}, Name: "p", Dir: dir,
		Agent: "claude-code", Interactive: true}

	r, err := Compose(base)
	if err != nil {
		t.Fatal(err)
	}
	text := string(r.Contract)
	for _, want := range []string{`command: ["claude"]`, `"tcp://api.anthropic.com:443"`, "capture: off", "harness: claude-code"} {
		if !strings.Contains(text, want) {
			t.Errorf("rules lack %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, `"claude", "-p"`) || strings.Contains(text, "forwarder") || strings.Contains(text, "dangerously") {
		t.Errorf("rules start print mode, the forwarder, or change Claude's own settings:\n%s", text)
	}
	if _, err := Create(r, dir); err != nil {
		t.Fatal(err)
	}
	// Checked as the guide saves it: a registry file outside the project, run from the project.
	if ds, ok := CheckFile(r.Contract, filepath.Join(t.TempDir(), "p.yaml"), dir, env); !ok {
		t.Fatalf("rules do not compile: %v\n%s", ds, text)
	}

	for _, bad := range []Options{
		{Presets: base.Presets, Name: "p", Dir: dir, Command: "sh", Interactive: true},
		{Presets: base.Presets, Name: "p", Dir: dir, Agent: "claude-code", Interactive: true, Prompt: "x"},
	} {
		if _, err := Compose(bad); err == nil || !IsUsage(err) {
			t.Errorf("Compose(%+v) = %v, want a usage error", bad, err)
		}
	}
}
