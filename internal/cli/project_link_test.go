// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// linkedAgent saves rules named lab in the user registry whose command is ./tool (so they check only where ./tool
// exists), makes a project holding it, links lab to it, and leaves the working directory elsewhere. It returns the
// project.
func linkedAgent(t *testing.T, w registryWorld) string {
	t.Helper()
	agents := filepath.Join(w.user, registry.AgentsDir)
	if err := os.MkdirAll(agents, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agents, "lab.yaml"), []byte("version: 0\nname: lab\ncommand: [\"./tool\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(filepath.Dir(w.project), "lab-project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "tool"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := registry.WriteProject(w.user, "lab", project); err != nil {
		t.Fatal(err)
	}
	return project
}

// TestRulesCheckByNameUsesTheLinkedProject: from a folder without ./tool, the rules check by the agent's name because
// they are checked in the project tego setup linked; given by path, they are checked where the command runs.
func TestRulesCheckByNameUsesTheLinkedProject(t *testing.T) {
	w := newRegistryWorld(t)
	linkedAgent(t, w)
	if code, out, errs := run(t, "rules", "check", "lab", "--offline"); code != identity.ExitOK {
		t.Fatalf("by name from another folder: exit %d\n%s%s", code, out, errs)
	}
	t.Chdir(w.project)
	if code, _, _ := run(t, "rules", "check", filepath.Join(w.user, registry.AgentsDir, "lab.yaml"), "--offline"); code == identity.ExitOK {
		t.Error("by path, the rules are checked in the working folder, which has no ./tool")
	}
}

// TestTheLinkWinsOverTheFolder: in a second checkout, which holds rules files of its own for the same name, the name
// means the saved rules in the linked project, and their relative folders are the project's.
func TestTheLinkWinsOverTheFolder(t *testing.T) {
	w := newRegistryWorld(t)
	project := linkedAgent(t, w)
	rules := func(write string) []byte {
		return []byte("version: 0\nname: lab\ncommand: [\"./tool\"]\nfs:\n  write: [\"" + write + "\"]\n")
	}
	if err := os.WriteFile(filepath.Join(w.user, registry.AgentsDir, "lab.yaml"), rules("./out/"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(filepath.Dir(w.project), "second-checkout")
	for _, d := range []string{filepath.Join(project, "out"), filepath.Join(second, "out"), filepath.Join(second, "elsewhere"),
		filepath.Join(second, registry.ProjectDir, registry.AgentsDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"agent.yaml", "lab.yaml", filepath.Join(registry.ProjectDir, registry.AgentsDir, "lab.yaml")} {
		if err := os.WriteFile(filepath.Join(second, f), rules("./elsewhere/"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(second)
	code, out, errs := run(t, "rules", "check", "lab", "--json", "--offline")
	if code != identity.ExitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(out, filepath.Join(project, "out")) || strings.Contains(out, "second-checkout") {
		t.Errorf("the rules in force are not the linked project's:\n%s", out)
	}
}

// TestEnterRunProjectSaysItOnce: a run by name started elsewhere moves into the linked project and says so; started
// in the project, it says nothing.
func TestEnterRunProjectSaysItOnce(t *testing.T) {
	w := newRegistryWorld(t)
	project := linkedAgent(t, w)
	var errs bytes.Buffer
	if code, done := enterRunProject("lab", &errs); done {
		t.Fatalf("refused: %d %s", code, &errs)
	}
	if wd, _ := os.Getwd(); !sameDir(wd, project) || os.Getenv("PWD") != project {
		t.Errorf("working folder %s, PWD %s; want %s", wd, os.Getenv("PWD"), project)
	}
	if !strings.Contains(errs.String(), "Running in ") || !strings.Contains(errs.String(), "(lab's project)") {
		t.Errorf("no notice: %q", errs.String())
	}
	errs.Reset()
	enterRunProject("lab", &errs)
	if errs.Len() != 0 {
		t.Errorf("a second notice in the project itself: %q", errs.String())
	}
	m, _, _ := loadMachine(config.TrustWarn)
	if dir, rerr := enterProject("./lab.yaml", m); dir != "" || rerr != nil {
		t.Errorf("a path argument moved: %q %v", dir, rerr)
	}
}

// TestSetupLinksTheProject: setup links an agent to its project without asking; set up again in the same folder it
// asks nothing; in another folder it asks Overwrite, and No keeps the agent, its rules and its link in the first one.
func TestSetupLinksTheProject(t *testing.T) {
	w := newRegistryWorld(t)
	if err := os.MkdirAll(filepath.Join(w.user, registry.AgentsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	first, second := t.TempDir(), t.TempDir()
	places := registry.Places{User: w.user, UID: os.Getuid()}
	for _, c := range []struct {
		name, dir, answers, want string
		asked                    bool
	}{
		{"first link", first, "", first, false},
		{"same folder", first, "", first, false},
		{"another folder, No", second, "1\n", first, true},
		{"another folder, Yes", second, "2\n", second, true},
	} {
		var out bytes.Buffer
		g := newWalk(strings.NewReader(c.answers), &out, false)
		abs, err := g.projectFor(m, "lab", c.dir)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if abs != c.want {
			t.Errorf("%s: set up in %q, want %q", c.name, abs, c.want)
		}
		g.linkProject(m, "lab", abs)
		if got, err := places.ProjectOf("lab"); err != nil || got != c.want {
			t.Errorf("%s: linked to %q, %v; want %q", c.name, got, err, c.want)
		}
		if asked := strings.Contains(out.String(), "Overwrite it?"); asked != c.asked {
			t.Errorf("%s: asked %v, want %v:\n%s", c.name, asked, c.asked, &out)
		}
	}
}

// TestRulesEditWithTheProjectGone: the linked folder was deleted; the rules are still edited, with one line saying
// their paths were not checked, while a check by name refuses and names tego setup.
func TestRulesEditWithTheProjectGone(t *testing.T) {
	w := newRegistryWorld(t)
	project := linkedAgent(t, w)
	if err := os.RemoveAll(project); err != nil {
		t.Fatal(err)
	}
	editor := filepath.Join(t.TempDir(), "editor")
	if err := os.WriteFile(editor, []byte("#!/bin/sh\nprintf '# edited\\n' >> \"$1\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", editor)
	code, out, errs := run(t, "rules", "edit", "lab")
	if code != identity.ExitOK || !strings.Contains(out, "its paths are not checked") {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
	if b, _ := os.ReadFile(filepath.Join(w.user, registry.AgentsDir, "lab.yaml")); !strings.Contains(string(b), "# edited") {
		t.Errorf("not saved:\n%s", b)
	}
	if code, _, errs := run(t, "rules", "check", "lab", "--offline"); code == identity.ExitOK || !strings.Contains(errs, "tego setup") {
		t.Errorf("check with the project gone: exit %d %s", code, errs)
	}
}
