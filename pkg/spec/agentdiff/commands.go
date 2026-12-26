// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"reflect"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// The program arguments family: the command rules (exec.allow entries with words, exec.deny, exec.ask) compiled into
// ExecCommands, and the names each GNU coreutils file may start under (CoreFiles). Its direction is the one
// ExecCommands.Index.Decide gives: for every exec, an allow, an ask or a refusal, in that order from loose to strict.
//
// That decision is not monotone in the entries (ADR 0048 (1), (2)). A bare entry lifts a tool's words, so adding a
// worded entry to a lifted tool changes nothing. A file two ruled names resolve to is read as both, and the stricter
// decides, so an allow entry for a second name can narrow the first. An ask match decides before an unlisted or an
// unresolved refusal, so an ask entry can turn a refusal into an ask. commandsAtMost holds the conditions under which
// one table decides every exec at least as strictly as another; every other change is CannotClassify.

// commandTable is what one table's command rules decide by. ExecCommands' own fields are the options its Index was
// built with (agent execCommands and the harness hook's rebuild), so they are read as the index reads them.
type commandTable struct {
	ec    *agent.ExecCommands
	cores []agent.CoreFile
	// decides is false where no command rule can answer: no ExecCommands, or an index with no tool and no GNU file.
	decides bool
	// read is false where a pattern names a list this comparison does not know.
	read  bool
	tools map[string]*commandTool
	// carry maps a ruled file's identity (dev, ino) to every tool an exec of it is read as.
	carry map[[2]uint64][]string
	// asks says some exec.ask entry exists; runtime says the index holds a runtime grant's exact pattern.
	asks, runtime bool
	// exec are the program rows; listed says they are all that may start, and closed that the contract's own list is empty.
	exec           []agent.ExecRule
	listed, closed bool
}

// commandTool is one tool's patterns, each by its entry: Parse is a function of the entry, its list and the rows, and
// every table is parsed with the same rows, so one entry is one compiled pattern.
type commandTool struct {
	deny, ask []string
	// allow are the allow entries with words; a bare one shows only in constrained.
	allow       []string
	constrained bool
	// dispatches says the tool's row is a multi-call or an interpreter row: its invocations start more invocations.
	dispatches bool
	// autocorrect says the tool's readings depend on git's candidate set (ExecCommands.Candidates).
	autocorrect bool
}

func readCommands(t *agent.RuleTable) commandTable {
	out := commandTable{ec: t.ExecCommands, cores: t.CoreFiles, read: true, tools: map[string]*commandTool{}, carry: map[[2]uint64][]string{}, exec: t.Exec}
	if c := t.Contract; c != nil && !c.ExecUnrestricted() {
		out.listed, out.closed = true, len(c.Exec.Allow) == 0
	}
	ec := t.ExecCommands
	if ec == nil || ec.Index.Empty() {
		return out
	}
	out.decides = true
	for _, p := range ec.Index.Patterns() {
		tool := out.tools[p.Tool]
		if tool == nil {
			tool = &commandTool{constrained: ec.Index.Constrained(p.Tool)}
			out.tools[p.Tool] = tool
		}
		if p.Row != nil {
			tool.dispatches = p.Row.Multicall || p.Row.Interp != nil
			tool.autocorrect = p.Row.Autocorrect
		}
		key := p.Entry
		if p.Runtime != "" {
			out.runtime = true
			key = "\x00" + p.Runtime + "\x00" + p.Argv0 + "\x00" + strings.Join(p.Words, "\x00")
		}
		switch p.List.String() {
		case "deny":
			tool.deny = append(tool.deny, key)
		case "ask":
			tool.ask = append(tool.ask, key)
			out.asks = true
		case "allow":
			if !p.Bare {
				tool.allow = append(tool.allow, key)
			}
		default:
			out.read = false
		}
	}
	for id, first := range ec.Identities {
		out.carryAs(id.Dev, id.Ino, first)
	}
	for id, more := range ec.IdentitiesMore {
		out.carryAs(id.Dev, id.Ino, more...)
	}
	return out
}

// carryAs records that a file is read as tools, leaving out each tool whose reading decides nothing: one no entry rules
// (a bare allow entry alone: no deny entry, no ask entry, no words that constrain it) and whose row starts no program of
// its own. Such a reading meets no entry and reaches no other tool, so a table reads the same with it and without it.
// Where a contract's only command rule is the name rule of a core tools file (nearly every allow list on Ubuntu 25.10
// and later), every bare entry's file is read as its tool, and adding one would else read as a change of this family.
func (c *commandTable) carryAs(dev, ino uint64, tools ...string) {
	for _, name := range tools {
		if t := c.tools[name]; t != nil && !t.constrained && !t.dispatches && len(t.deny)+len(t.ask) == 0 {
			continue
		}
		k := [2]uint64{dev, ino}
		c.carry[k] = append(c.carry[k], name)
	}
}

// programArguments orders a change to the command rules by commandsAtMost in both directions.
func programArguments(a, b *agent.RuleTable) Result {
	if sameCompiled(a.ExecCommands, b.ExecCommands) && sameCompiled(a.CoreFiles, b.CoreFiles) {
		return Result{Direction: Unchanged}
	}
	x, y := readCommands(a), readCommands(b)
	if !x.read || !y.read {
		return unknown()
	}
	narrower, wider := commandsAtMost(y, x), commandsAtMost(x, y)
	switch {
	case narrower && wider:
		return Result{Direction: Unchanged}
	case narrower:
		return Result{Direction: Narrowed}
	case wider:
		return Result{Direction: Widened, NewlyAllowed: commandsAdded(x, y)}
	}
	return unknown()
}

// commandsAtMost reports whether b decides every exec at least as strictly as a: what b allows a allows, and what b
// asks about a asks about or allows. The order is the rules' decision of a complete argv within the matcher's bounds.
// A refusal made only because a dispatch passes those bounds (command-unresolved) or an argv is too long to read
// (args-unreadable) is not compared, so the next run can admit such an exec after a change called Narrowed or
// Unchanged. The conditions, each needed by the argument in the comment beside it:
//
//   - The files the rules know of are the same: dynamic loaders (the supervisor reads a loader's program by them), the
//     Rust core tools (read by every name a start could run under, in place of the multi-call readings), the core
//     tools files held to names, where b holds each to no more programs than a (coresAtMost), and git's candidate set
//     where both tables rule an autocorrect tool.
//   - Per tool: b's deny entries hold a's, the ask entries are the same, and a tool a constrains b constrains to no
//     more allow entries. Each match is a pattern's against an invocation, so with the same invocations every
//     outcome of b is at least as strict.
//   - Per ruled file: b reads it as every tool a does, and maybe more. A file read as more tools, or a tool that gains
//     its first deny or ask entry (its names join the multi-call readings), adds invocations. Such a tool must start
//     none of its own (no multi-call or interpreter row), so the invocations a dispatches through keep their order
//     and depth; past the bound on interpretations an exec is refused as unresolved. And no table may hold an ask
//     entry, which decides before that refusal and before an unlisted one, nor a runtime exact pattern, which reads
//     the way an invocation came and could meet a new one first.
//
// A program b's list does not hold starts with no argument at all, so no rule of a about it is looser than b's silence:
// a core tools file only a grants is left out before the conditions are asked. The other way round, b is not at most a
// where it grants such a file, or an entry with words beside an empty list. An entry with words that leaves an empty
// list stays without an order: the programs the contract itself starts (the command, an MCP server's) can start under
// any name, and the entry could refuse them one.
func commandsAtMost(b, a commandTable) bool {
	if len(a.cannotStart(b)) > 0 || a.closed && a.lacksWordsOf(b) {
		return false
	}
	gone := b.cannotStart(a)
	a = a.without(gone)
	if !a.decides {
		return true
	}
	if !b.decides {
		return false
	}
	if !sameCompiled(a.ec.Loaders, b.ec.Loaders) || !sameUutils(a, b, gone) || !coresAtMost(b.cores, a.cores) {
		return false
	}
	var grown []string
	for _, name := range commandToolNames(a, b) {
		at, bt := a.tool(name), b.tool(name)
		if (at.autocorrect || bt.autocorrect) && a.tools[name] != nil && b.tools[name] != nil && !sameCompiled(a.ec.Candidates, b.ec.Candidates) {
			return false
		}
		if !subset(at.deny, bt.deny) || !subset(at.ask, bt.ask) || !subset(bt.ask, at.ask) {
			return false
		}
		if at.constrained && (!bt.constrained || !subset(bt.allow, at.allow)) {
			return false
		}
		if len(at.deny)+len(at.ask) == 0 && len(bt.deny)+len(bt.ask) > 0 {
			grown = append(grown, name)
		}
	}
	for id, tools := range a.carry {
		if !subset(tools, b.carry[id]) {
			return false
		}
	}
	for id, tools := range b.carry {
		before := setOf(a.carry[id])
		for _, t := range tools {
			if !before.has(t) {
				grown = append(grown, t)
			}
		}
	}
	if len(grown) == 0 {
		return true
	}
	if a.asks || b.asks || a.runtime || b.runtime {
		return false
	}
	for _, name := range grown {
		if t := b.tools[name]; t == nil || t.dispatches {
			return false
		}
	}
	return true
}

// cannotStart are the core tools files of o that c neither grants nor could start by another of its rows.
func (c commandTable) cannotStart(o commandTable) []agent.CoreFile {
	if !c.listed {
		return nil
	}
	var out []agent.CoreFile
	for _, f := range o.cores {
		if !holdsCore(c.cores, f) && !c.mayStart(f, o) {
			out = append(out, f)
		}
	}
	return out
}

// mayStart reports whether a row of c could start the core tools file f of o, or a program o reads as one: a folder can
// hold another name of the file, a row by name admits a file by its last component, a copy a package update removed is
// known by its name alone, and a dynamic loader starts the file it is given.
func (c commandTable) mayStart(f agent.CoreFile, o commandTable) bool {
	last := func(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }
	names := slices.Concat(f.Names, f.Unknown, []string{last(f.Path)})
	for _, p := range f.OtherPaths {
		names = append(names, last(p))
	}
	if o.ec != nil {
		names = append(names, o.ec.Uutils[f.ID].Names...)
	}
	for _, r := range o.exec {
		if r.Interp != "" {
			names = append(names, last(r.Interp))
		}
	}
	known := setOf(names)
	return slices.ContainsFunc(c.exec, func(r agent.ExecRule) bool {
		return r.IsDir || f.At(r.Path) || f.At(r.Resolved) || known.has(r.Basename) || known.has(last(r.Path)) || known.has(last(r.Resolved))
	})
}

// lacksWordsOf reports whether an allow entry with words of o constrains a tool c does not.
func (c commandTable) lacksWordsOf(o commandTable) bool {
	for name, t := range o.tools {
		if t.constrained && !c.tool(name).constrained {
			return true
		}
	}
	return false
}

// without is c with the files gone left out. What the rules of c still decide is asked again, since the names of such a
// file can be all its command rules were.
func (c commandTable) without(gone []agent.CoreFile) commandTable {
	if len(gone) == 0 {
		return c
	}
	c.cores = slices.DeleteFunc(slices.Clone(c.cores), func(f agent.CoreFile) bool { return holdsCore(gone, f) })
	c.decides = c.runtime || len(c.carry) > 0 || slices.ContainsFunc(c.cores, func(f agent.CoreFile) bool { return !f.Whole })
	for _, t := range c.tools {
		c.decides = c.decides || t.constrained || len(t.deny)+len(t.ask) > 0
	}
	return c
}

func holdsCore(files []agent.CoreFile, f agent.CoreFile) bool {
	return slices.ContainsFunc(files, func(have agent.CoreFile) bool { return have.ID == f.ID })
}

// sameUutils reports whether two tables know the same Rust core tools files, the files gone aside.
func sameUutils(x, y commandTable, gone []agent.CoreFile) bool {
	count := func(c commandTable) int {
		n := len(c.ec.Uutils)
		for _, f := range gone {
			if _, has := c.ec.Uutils[f.ID]; has {
				n--
			}
		}
		return n
	}
	for id, f := range x.ec.Uutils {
		other, has := y.ec.Uutils[id]
		if !slices.ContainsFunc(gone, func(g agent.CoreFile) bool { return g.ID == id }) && !(has && sameCompiled(f, other)) {
			return false
		}
	}
	return count(x) == count(y)
}

// coresAtMost reports whether b's core tools files (GNU's single binary, the Rust core tools: ADR 0174 D18 and D23) start
// as no more programs than a's. The name rule of such a file sits after every deny and ask step of the decision and
// before the allow side, and what the allow side reads of an admitted start depends on the start and the file, not on
// the names granted: so with the same files, a file held to fewer programs refuses at least what it refused before and
// changes nothing else. That needs the same files of the same kind, and each whole in both tables or in neither: a
// file that turns from whole to held to names changes what the allow side reads of it (its identity reading goes), and
// a file only one table has is no change of this family alone. A name of the Rust file that picks no tool admits
// nothing and is not compared, nor are the paths the rules reach a file by.
func coresAtMost(b, a []agent.CoreFile) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range b {
		j := slices.IndexFunc(a, func(c agent.CoreFile) bool { return c.ID == b[i].ID })
		if j < 0 || a[j].Kind != b[i].Kind || a[j].Whole != b[i].Whole {
			return false
		}
		if !b[i].Whole && !subset(b[i].Programs(), a[j].Programs()) {
			return false
		}
	}
	return true
}

// commandsAdded names what b decides more loosely than a, where commandsAtMost(a, b) holds: never empty.
func commandsAdded(a, b commandTable) []string {
	var added []string
	for _, bc := range b.cores {
		j := slices.IndexFunc(a.cores, func(c agent.CoreFile) bool { return c.ID == bc.ID })
		var before textSet
		switch {
		case j >= 0 && !bc.Whole:
			before = setOf(a.cores[j].Programs())
		case j >= 0 || !a.listed:
			continue
		case bc.Whole:
			added = append(added, "Start any of the core tools from "+bc.Path)
			continue
		}
		for i, p := range bc.Programs() {
			if !before.has(p) {
				added = append(added, "Start "+bc.Names[i]+" from "+bc.Path+", the core tools as one program file")
			}
		}
	}
	for _, name := range commandToolNames(a, b) {
		at, bt := a.tool(name), b.tool(name)
		denied, allowed := setOf(bt.deny), setOf(at.allow)
		for _, e := range at.deny {
			if !denied.has(e) {
				added = append(added, "Run "+e+" (no longer refused by exec.deny)")
			}
		}
		switch {
		case at.constrained && !bt.constrained:
			added = append(added, "Run "+name+" with any arguments")
		case at.constrained:
			for _, e := range bt.allow {
				if !allowed.has(e) {
					added = append(added, "Run "+e)
				}
			}
		}
	}
	// A file no longer read as a tool that still has rules: its starts under other names escape them. A tool left with
	// no rule is named above.
	for id, tools := range a.carry {
		after := setOf(b.carry[id])
		for _, t := range tools {
			if bt := b.tool(t); !after.has(t) && (bt.constrained || len(bt.deny)+len(bt.ask) > 0) {
				added = append(added, "Start the file "+t+" resolves to under other names without "+t+"'s rules")
			}
		}
	}
	if len(added) == 0 {
		added = append(added, "Run commands the command rules refused before")
	}
	slices.Sort(added)
	return slices.Compact(added)
}

func (c commandTable) tool(name string) commandTool {
	if t := c.tools[name]; t != nil {
		return *t
	}
	return commandTool{}
}

func commandToolNames(a, b commandTable) []string {
	var names []string
	for name := range a.tools {
		names = append(names, name)
	}
	for name := range b.tools {
		if a.tools[name] == nil {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// subset reports whether every member of x is in y.
func subset(x, y []string) bool {
	if len(x) == 0 {
		return true
	}
	in := setOf(y)
	return !slices.ContainsFunc(x, func(v string) bool { return !in.has(v) })
}

// sameCompiled is compiledEqual of two values of one type.
func sameCompiled(x, y any) bool {
	return compiledEqual(reflect.ValueOf(x), reflect.ValueOf(y), map[equalPointerPair]bool{})
}
