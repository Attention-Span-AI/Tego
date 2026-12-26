// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// A build in a dev shell wrote in the shell's folder: the proposal gives the run ./.tego/tmp/ and points the four
// variables at it, each an absolute path once the run expands it, and nothing in the shared root is allowed.
func TestDevShellRunGetsATemporaryFolderAndTheFourVariables(t *testing.T) {
	r := newRun(t, ws)
	r.open(ws+"/out/a.o", wronly|creat)
	r.open("/tmp/nix-shell.jwKfXm/cc1.s", wronly|creat)
	p := r.propose(Options{})
	c := p.Contract()
	if p.TempFor != "/tmp/nix-shell.jwKfXm" {
		t.Fatalf("TempFor = %q\n%s", p.TempFor, c)
	}
	contract := load(t, c)
	if got := contract.Env.Set; len(got) != 4 {
		t.Fatalf("env.set = %v, want the four variables", got)
	}
	for _, name := range []string{"TMPDIR", "TMP", "TEMP", "TEMPDIR"} {
		if got := contract.Env.Set[name]; got != "${TEGO_PROJECT_DIR}/.tego/tmp" {
			t.Errorf("env.set.%s = %q", name, got)
		}
	}
	if contract.Env.Pass != nil {
		t.Errorf("env.pass = %v: the section must leave env as open as it was", contract.Env.Pass)
	}
	for _, want := range []string{"grows until you empty it", "50000 entries", "107 bytes", ".gitignore of *"} {
		if !strings.Contains(p.Write[len(p.Write)-1].Note, want) {
			t.Errorf("the entry's note lacks %q:\n%s", want, c)
		}
	}
	if !strings.Contains(strings.Join(p.leftOut(), "\n"), "env: the section only sets the four temporary-folder variables") {
		t.Errorf("the header still says there is no env section:\n%s", c)
	}
}

// No env section is written, and no temporary entry, when no write went to a session folder.
func TestNoTemporaryFolderWithoutASessionFolder(t *testing.T) {
	r := newRun(t, ws)
	r.open(ws+"/out/a.o", wronly|creat)
	r.open("/tmp/build/x.o", wronly|creat) // a fixed name, not a session's
	r.open("/tmp/codex-daemon-1000/sock", wronly|creat)
	p := r.propose(Options{})
	if p.TempFor != "" || strings.Contains(p.Contract(), "\nenv:") || strings.Contains(p.Contract(), ".tego/tmp") {
		t.Errorf("a temporary folder was proposed:\n%s", p.Contract())
	}
}

// With no workspace there is no entry and no variables, only today's line with the advice (condition: a temporary
// folder outside the workspace, or any entry when learn has no workspace, is never written).
func TestNoTemporaryFolderWithoutAWorkspace(t *testing.T) {
	r := newRun(t, "/")
	r.open("/tmp/nix-shell.jwKfXm/cc1.s", wronly|creat)
	p := r.propose(Options{})
	c := p.Contract()
	if p.TempFor != "" || strings.Contains(c, "\nenv:") {
		t.Fatalf("a temporary folder was proposed with no workspace:\n%s", c)
	}
	if !strings.Contains(c, "add the entry `./.tego/tmp/` to the fs.write list above") {
		t.Errorf("the advice is gone:\n%s", c)
	}
}

// A run whose working directory is at or beneath a shared temporary root gets today's line only: the entry would be a
// write entry under /tmp by the way of the working directory (condition 3), whatever --workspace says.
func TestNoTemporaryFolderWhenTheWorkingDirectoryIsUnderASharedRoot(t *testing.T) {
	for _, cwd := range []string{"/tmp/try", "/tmp/nix-shell.jwKfXm/work", "/var/tmp/p", "/dev/shm/p"} {
		for _, workspace := range []string{"", "/tmp", cwd} {
			r := newRun(t, cwd)
			r.open(cwd+"/out/a.o", wronly|creat)
			r.open("/tmp/nix-shell.jwKfXm/cc1.s", wronly|creat)
			p := r.propose(Options{Workspace: workspace})
			c := p.Contract()
			if p.TempFor != "" || strings.Contains(c, "\nenv:") {
				t.Errorf("cwd %s workspace %q: a temporary folder was proposed:\n%s", cwd, workspace, c)
			}
		}
	}
}

// A working directory outside the workspace: ./.tego/tmp/ would lie outside it, so there is none.
func TestNoTemporaryFolderOutsideTheWorkspace(t *testing.T) {
	r := newRun(t, "/work/elsewhere")
	r.open(ws+"/out/a.o", wronly|creat)
	r.open("/tmp/nix-shell.jwKfXm/cc1.s", wronly|creat)
	p := r.propose(Options{Workspace: ws})
	if p.TempFor != "" {
		t.Errorf("the run's working directory is outside the workspace, yet:\n%s", p.Contract())
	}
}

// The folder is made by the run beside the contract's own state: where it would be inside tego's state directory, none.
func TestNoTemporaryFolderInsideTegosStateDirectory(t *testing.T) {
	r := newRun(t, "/home/u")
	r.open("/tmp/nix-shell.jwKfXm/cc1.s", wronly|creat)
	p := r.propose(Options{Workspace: "/home/u", StateDirs: []string{"/home/u/.tego"}})
	if p.TempFor != "" {
		t.Errorf("an entry inside tego's state directory:\n%s", p.Contract())
	}
}

// Whatever the record holds, no fs entry of a proposal whose working directory and workspace are not under a shared
// temporary root is one beneath it (a workspace the person put there, with --workspace or by running there, allows what
// it holds, as it always has); the temporary entry is never made from one; no env.pass names a temporary variable; no
// value is a relative path.
func TestNoProposalHoldsAnEntryUnderASharedRoot(t *testing.T) {
	cwds := []string{ws, "/tmp/try", "/tmp", "/var/tmp/x", "/dev/shm", "/home/u/proj", "/tmp/nix-shell.jwKfXm"}
	dirs := []string{"/tmp/nix-shell.jwKfXm/a", "/tmp/nix-shell-1/b", "/var/tmp/tmp.Xy3kQ9aB", "/dev/shm/nix-shell.x1y2z3/c", "/tmp/build", "/tmp"}
	for _, cwd := range cwds {
		for _, workspace := range []string{"", ws, "/", cwd, "/tmp", "/home/u"} {
			for i := range dirs {
				r := newRun(t, cwd)
				r.open(cwd+"/out/a.o", wronly|creat)
				for _, d := range dirs[:i+1] {
					r.open(d+"/f", wronly|creat)
				}
				p, err := propose(r.events, Options{Workspace: workspace})
				if err != nil {
					continue // a workspace of / is refused
				}
				for _, w := range p.Write {
					if underSharedTempRoot(w.Value) && w.Value != "" && !underSharedTempRoot(cwd) && !underSharedTempRoot(p.Workspace) {
						t.Errorf("cwd %s workspace %q: fs.write %q is under a shared temporary root\n%s", cwd, workspace, w.Value, p.Contract())
					}
					if w.Value == tempFolder && underSharedTempRoot(cwd) {
						t.Errorf("cwd %s: ./.tego/tmp/ proposed from a shared temporary root\n%s", cwd, p.Contract())
					}
				}
				if p.TempFor != "" {
					contract := load(t, p.Contract())
					for name, v := range contract.Env.Set {
						if !slices.Contains(tempVars, name) || !strings.HasPrefix(v, agent.ProjectDirToken+"/") {
							t.Errorf("env.set.%s = %q", name, v)
						}
					}
					if slices.ContainsFunc(contract.Env.Pass, func(n string) bool { return slices.Contains(tempVars, n) }) {
						t.Errorf("env.pass names a temporary variable: %v", contract.Env.Pass)
					}
				}
			}
		}
	}
}

// The entry is exactly ./.tego/tmp/: never ./.tego/ or ./ in its place.
func TestTemporaryEntryIsNotWiderThanTheNeed(t *testing.T) {
	r := newRun(t, ws)
	r.open("/tmp/nix-shell.jwKfXm/cc1.s", wronly|creat)
	p := r.propose(Options{})
	if len(p.Write) != 1 || p.Write[0].Value != "./.tego/tmp/" || !strings.Contains(p.Write[0].Note, "it is the only place in the project this entry lets the agent write") {
		t.Errorf("fs.write = %+v", p.Write)
	}
}
