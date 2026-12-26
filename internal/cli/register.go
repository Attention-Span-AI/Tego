// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"sort"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// commandTable is the command table (R29): each noun's file registers its command from init, so no file edits another
// noun's registration (ADR 0100 (2)). It holds constructors, so each Main builds fresh commands, whose flag values
// live in the closures.
var commandTable = map[string]func() Command{}

// register adds a noun's command. A second registration of one name is a programming error, caught by every test
// of this package at its start.
func register(mk func() Command) {
	name := mk().Name
	if _, dup := commandTable[name]; dup {
		panic("tego: command " + name + " registered twice")
	}
	commandTable[name] = mk
}

// Register adds the command of a feature in a package of its own. It is called from an init. A command of this package
// uses register.
func Register(mk func() Command) { register(mk) }

// RegisterHelpGroup adds a group to `tego help -a`, after the groups that are there. Each name is a registered command's
// or "noun verb"; its line is the command's Summary.
func RegisterHelpGroup(title string, names ...string) {
	advancedGroups = append(advancedGroups, helpGroup{title, names})
}

// uninstallNotes are what RegisterUninstallNote was given.
var uninstallNotes []func(ctx context.Context, m *config.Machine) []string

// RegisterUninstallNote adds lines `tego uninstall` says before it asks: what a feature keeps on the machine, and what
// stops working when that is gone.
func RegisterUninstallNote(note func(ctx context.Context, m *config.Machine) []string) {
	uninstallNotes = append(uninstallNotes, note)
}

// featureUninstallNotes are the lines of every feature, none when the machine config does not load: a removal needs none.
func featureUninstallNotes(ctx context.Context) []string {
	if len(uninstallNotes) == 0 {
		return nil
	}
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return nil
	}
	var out []string
	for _, note := range uninstallNotes {
		out = append(out, note(ctx, m)...)
	}
	return out
}

// commands is the dispatch table, sorted by name, the order usage lists them in.
func commands() []Command {
	names := make([]string, 0, len(commandTable))
	for n := range commandTable {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Command, 0, len(names))
	for _, n := range names {
		out = append(out, inThisBuild(commandTable[n]()))
	}
	return out
}
