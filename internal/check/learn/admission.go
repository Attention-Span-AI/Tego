// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// CompileFunc compiles the contract text of a learn check as tego run will: on the PATH the run recorded (execPath), in
// the run's working directory cwd, offline, with a missing program or path deferred. It is the one part of the check
// that depends on who asks (the command line and the dashboard's view each hold their own machine config and options);
// everything else, the contract it is given and the way its table answers, is CompiledAdmission's, so a proposal
// reads the same from both.
type CompileFunc func(contract []byte, execPath []string, cwd string) (*agent.RuleTable, error)

// CompiledAdmission is Options.Admission over compile (ADR 0174 D15): it compiles a contract whose exec.allow is the
// entries, on the PATH the run recorded, and answers from the table it makes. A compile that fails is an error, and
// learn then writes every program by its path.
func CompiledAdmission(compile CompileFunc) func(entries, execPath []string, cwd string) (ExecAdmission, error) {
	return func(entries, execPath []string, cwd string) (ExecAdmission, error) {
		var b strings.Builder
		b.WriteString("version: 0\nname: \"learn-check\"\ncommand: [\"/usr/bin/env\"]\nexec:\n")
		if len(entries) == 0 {
			b.WriteString("  allow: []\n")
		} else {
			b.WriteString("  allow:\n")
		}
		for _, e := range entries {
			fmt.Fprintf(&b, "    - %s\n", quote(e))
		}
		rt, err := compile([]byte(b.String()), execPath, cwd)
		if err != nil {
			return nil, err
		}
		return tableAdmission{rt}, nil
	}
}

// tableAdmission answers learn's questions from a compiled rule table.
type tableAdmission struct{ rt *agent.RuleTable }

// Admits reports whether a rule of the table is for file: its own path, the file that path leads to, or a directory entry
// above it.
func (a tableAdmission) Admits(file string) bool {
	real, err := filepath.EvalSymlinks(file)
	if err != nil {
		real = file
	}
	for _, r := range a.rt.Exec {
		// Only what an exec.allow entry grants, directly or as a file derived from one: the proposal's command, the
		// interpreters it needs and a helper image are granted by the check's stand-in command, never by an entry.
		if (r.Verdict != agent.VerdictAllow && r.Verdict != "") || !(strings.Contains(r.Source, agent.ExecSourceAllow) || r.Derived != nil) {
			continue
		}
		switch {
		case r.Path == file || r.Resolved == file || r.Path == real || r.Resolved == real:
			return true
		case r.IsDir && (strings.HasPrefix(file, r.Path+"/") || strings.HasPrefix(real, r.Resolved+"/")):
			return true
		}
	}
	return false
}

// AdmitsAs reports whether the table starts file under argv0: Admits, and for a GNU coreutils file the table holds to
// some names (agent.CoreFile), argv0 runs one of them.
func (a tableAdmission) AdmitsAs(file, argv0 string) bool {
	if !a.Admits(file) {
		return false
	}
	kind, id, ok := agent.IsCoreFile(file)
	if !ok {
		return true
	}
	c, ok := a.rt.CoreFileOf(id)
	if !ok || c.Whole {
		return true
	}
	if kind == agent.CoreKindRust {
		// The Rust file's names are the tools its grants picked: argv0 must pick one of them.
		_, tool, _ := agent.CoreToolAt(file, argv0)
		return tool != "" && slices.Contains(c.Names, tool)
	}
	return slices.ContainsFunc(c.Names, func(n string) bool { return execmatch.GNUProgram(n) == execmatch.GNUProgram(argv0) })
}

// RefusesScript is agent.RuleTable.RefusesCoreScript over the check's table.
func (a tableAdmission) RefusesScript(file string) (agent.CoreScript, string, bool) {
	return a.rt.RefusesCoreScript(file)
}

func (a tableAdmission) PackageFiles(entry string) int {
	for _, g := range a.rt.Packages {
		if g.Entry == entry {
			return len(g.Files)
		}
	}
	return 0
}
