// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/nextrun"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// This file is what a command needs to change a rules file the way `tego rule` does: the machine config, the refusal
// inside a run, one file with its compile, its comparison and its one writer, and the question before it. It is exported
// for a command in a package of its own.

// Machine is the machine config, whole; ok is false when it could not be loaded and the message is written.
func Machine(stderr io.Writer) (m *config.Machine, ok bool) {
	m, err := (&machineOnce{stderr: stderr, strict: true}).get()
	return m, err == nil
}

// RefuseGoverned refuses the command name inside a run and writes why; true when it refused.
func RefuseGoverned(name string, stderr io.Writer) bool { return refuseGoverned(name, stderr) }

// RulesFile is one agent's rules file, read once.
type RulesFile struct {
	// Path is the file's absolute path, every link followed.
	Path string
	Text []byte

	m   *config.Machine
	cwd string
	// unplaced says that the file is a saved one that is linked to no project: nobody knows where its agent runs.
	unplaced bool
	guard    rulefile.Guard
}

// OpenRules finds and reads the rules file arg names.
func OpenRules(m *config.Machine, arg string) (*RulesFile, error) {
	r, err := FindRules(m, arg)
	if err != nil {
		return nil, err
	}
	if err := r.Open(); err != nil {
		return nil, err
	}
	return r, nil
}

// FindRules finds the rules file arg names, a path or the name of a saved agent, and does not read it.
func FindRules(m *config.Machine, arg string) (*RulesFile, error) {
	ref, rerr := resolveContract(arg, false, m)
	if rerr != nil {
		return nil, rerr
	}
	r := &RulesFile{m: m}
	named, err := filepath.Abs(ref.label())
	if err == nil {
		r.Path, err = filepath.EvalSymlinks(named)
	}
	if err != nil {
		return nil, errors.New(missingFileWhy(err, arg))
	}
	r.cwd = filepath.Dir(r.Path)
	project := registry.Holder(named)
	if name := savedName(m, named); name != "" {
		if project, err = userPlaces(m).ProjectOf(name); err != nil {
			return nil, err
		}
		r.unplaced = project == ""
	}
	if project != "" {
		r.cwd = project
	}
	return r, nil
}

// Open reads the file's text. A file that rulefile's guards refuse, and so could not be written back, is an error. The
// folder of the runs, where the change history lies, is made when no agent ran here yet.
func (r *RulesFile) Open() error {
	if root, err := ledgerRootOf(r.m); err == nil {
		_ = ledger.MakeDirs(root) // where it cannot be made, editGuard says that it is not there
	}
	var why string
	if r.guard, why = editGuard(r.m); why != "" {
		return errors.New("the change could not be kept in the history: " + why)
	}
	f, err := rulefile.Read(r.Path, r.guard)
	if err != nil {
		return err
	}
	r.Text = f.Text
	if dir := filepath.Dir(r.Path); !unixWritable(dir) {
		return errors.New("this account may not write in " + dir)
	}
	return nil
}

// Compile is the table text compiles to as this file, its extends: read from profiles, as the next run would compile it
// but with no name looked up. The error carries the diagnostics.
func (r *RulesFile) Compile(ctx context.Context, text []byte, profiles agent.ProfileSource) (*agent.RuleTable, error) {
	c, ds, err := agent.LoadBytes(r.Path, text, profiles)
	if err != nil {
		return nil, nextrun.DiagError(ds, err)
	}
	cc := nextrun.Context{Contract: r.Path, Cwd: r.cwd, Unplaced: r.unplaced, Tiers: builtTiers(), PATH: os.Getenv("PATH"), Home: r.m.Home,
		RuntimeDirs: config.RuntimeDirBases(), Exe: runningBinary(), PlannedDirectories: ownFolders(c, r.cwd)}
	if p, err := anchorPath(r.m); err == nil {
		cc.Anchor = p
	}
	return nextrun.CompileLoaded(ctx, r.m, cc, c)
}

// Replace writes text over what was read, with the history and the undo of any rule change. It refuses when the file
// changed since; an error means that nothing was written. said is what a person is told of where the old text is.
func (r *RulesFile) Replace(ctx context.Context, text []byte, summary string, direction rule.Direction) (said string, err error) {
	e, err := rulefile.Replace(ctx, r.guard, r.Path, rulefile.Sum(r.Text), text,
		rulefile.Change{Via: "cli", Summary: summary, Direction: string(direction)})
	switch {
	case errors.Is(err, rulefile.ErrJournal):
		return "The change is not in the history: " + err.Error(), nil
	case err != nil:
		return "", err
	}
	return recordedWords(e, r.Path), nil
}

// ChangeLines are what the next run may newly do after a change, what it no longer may, and what of the change cannot be
// told.
func ChangeLines(c rule.Comparison) []string {
	var lines []string
	part := func(title string, grants []string, words func(string) string) {
		if len(grants) > 0 {
			lines = append(lines, title)
		}
		for i, g := range grants {
			if i == maxChangeLines {
				lines = append(lines, fmt.Sprintf("  and %d more", len(grants)-i))
				break
			}
			lines = append(lines, "  "+record.Printable(words(g)))
		}
	}
	part("From the next run on, the agent may no longer:", c.Less, lessWords)
	part("From the next run on, the agent may also:", c.More, moreWords)
	for _, f := range c.Unordered {
		lines = append(lines, "Look at this yourself: "+f+" changes, and Tego cannot tell whether it allows more")
	}
	if len(lines) == 0 {
		lines = append(lines, "The agent may do the same as before.")
	}
	return lines
}

// maxChangeLines bounds each part of ChangeLines.
const maxChangeLines = 50

// Confirm asks question at a terminal, and takes yes for an answer already given. ok is false when nothing is to be
// done, with the exit code.
func Confirm(name, question string, yes bool, stdout, stderr io.Writer) (code int, ok bool) {
	if yes {
		return identity.ExitOK, true
	}
	if !stdinIsTerminal() {
		message(stderr, "", 0, 0, "tego "+name+": this is confirmed at a terminal; without one, add --yes. Nothing was written", codeUsage)
		return identity.ExitUsage, false // R25: usage error
	}
	if !askedYes(confirmInput, stdout, question+" [y/N] ") {
		fmt.Fprintln(stdout, "Nothing changed.")
		return identity.ExitFinding, false
	}
	return identity.ExitOK, true
}
