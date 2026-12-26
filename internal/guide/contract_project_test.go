// SPDX-License-Identifier: AGPL-3.0-only

package guide_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/internal/guide/guidetest"
	"github.com/attention-span-ai/tego/internal/registry"
)

// TestAContractNoRunUsedCompilesInItsLinkedProject: tego setup saves an agent's rules in the user registry and links
// the agent to its project, where tego run <name> runs it (registry.ProjectOf). With no run of it yet, the contract
// step compiles it there, as that run will, not from the registry's folder: rules that write "./" hold the rules file
// itself there, which no run ever meets. Both surfaces: the dashboard (no working folder) and tego setup from home.
func TestAContractNoRunUsedCompilesInItsLinkedProject(t *testing.T) {
	const rules = "version: 0\nname: web\ncommand: [\"sh\"]\ntier: landlock\nexec:\n  allow: [sh]\nfs:\n  write: [./]\n"
	for _, dir := range []string{"", "home"} {
		t.Run("dir "+dir, func(t *testing.T) {
			f := guidetest.Make(t, guidetest.Fresh)
			agents := filepath.Join(f.Registry, registry.AgentsDir)
			if err := os.WriteFile(filepath.Join(agents, "web.yaml"), []byte(rules), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := registry.WriteProject(f.Registry, "web", f.Project); err != nil {
				t.Fatal(err)
			}
			if err := guide.StoreCheck(f.Home, f.Probe); err != nil {
				t.Fatal(err)
			}
			in := f.Inputs(t)
			if in.Dir = ""; dir == "home" {
				in.Dir = f.Home
			}
			s := guide.Compute(t.Context(), in)
			st := step(s, guide.StepContract)
			if st.State != guide.Done || *st.Fact != "web compiles now" || !strings.Contains(st.Link, "compiled in its project "+f.Project) {
				t.Errorf("contract: %s %q, link %q", st.State, *st.Fact, st.Link)
			}
			if s.Next.Rule != guide.RuleContractDone || s.Next.Command != "tego run web" {
				t.Errorf("next %+v", s.Next)
			}
		})
	}
	// A link to a folder that is gone is what tego run refuses first: the step says so, never that the rules compile.
	f := guidetest.Make(t, guidetest.Fresh)
	if err := os.WriteFile(filepath.Join(f.Registry, registry.AgentsDir, "web.yaml"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(f.Home, "gone")
	if err := registry.WriteProject(f.Registry, "web", gone); err != nil {
		t.Fatal(err)
	}
	if st := step(stored(t, f), guide.StepContract); st.State != guide.Blocked || !strings.Contains(*st.Fact, "web's project "+gone+" is gone") {
		t.Errorf("gone project: %s %q", st.State, *st.Fact)
	}
}

// TestAContractWithNoProjectAndNoRunCompiles: rules saved with tego rules import are linked to no project, and nobody
// knows where they will run before their first run. They are checked as the import checked them, away from any project:
// from the folder the saved copy lies in, ./ holds that copy, and rules that are right were called wrong.
func TestAContractWithNoProjectAndNoRunCompiles(t *testing.T) {
	for name, c := range map[string]struct {
		rules string
		state string
	}{
		"the project itself":    {"fs:\n  write: [./]\n", guide.Done},
		"places in the project": {"fs:\n  write: [./src/gen]\n  deny_write: [./src/gen/kept.txt]\n", guide.Done},
		"a mistake":             {"fs:\n  not_a_key: [./]\n", guide.Blocked},
	} {
		t.Run(name, func(t *testing.T) {
			f := guidetest.Make(t, guidetest.Fresh)
			rules := "version: 0\nname: web\ncommand: [\"sh\"]\ntier: landlock\n" + c.rules
			if err := os.WriteFile(filepath.Join(f.Registry, registry.AgentsDir, "web.yaml"), []byte(rules), 0o600); err != nil {
				t.Fatal(err)
			}
			st := step(stored(t, f), guide.StepContract)
			if st.State != c.state || st.State == guide.Done && *st.Fact != "web compiles now" {
				t.Errorf("contract: %s %q, link %q", st.State, *st.Fact, st.Link)
			}
		})
	}
	// A project's own rules (.tego/agents) are read from the project.
	f := guidetest.Make(t, guidetest.Fresh)
	agents := filepath.Join(f.Project, registry.ProjectDir, registry.AgentsDir)
	for _, d := range []string{agents, filepath.Join(f.Project, "src")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(agents, "web.yaml"), []byte("version: 0\nname: web\ncommand: [\"sh\"]\ntier: landlock\nfs:\n  write: [./src/gen]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := step(stored(t, f), guide.StepContract); st.State != guide.Done || *st.Fact != "web compiles now" {
		t.Errorf("a project's own rules: %s %q", st.State, *st.Fact)
	}
}
