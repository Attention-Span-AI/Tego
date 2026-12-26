// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"path"
	"slices"
	"strings"
)

// planCommand is an exec rule on the program's command: block adds the command to exec.deny (the exec command-rule
// grammar, ADR 0048), so the program's other commands still run; allow removes an exec.deny command entry of this
// file that refused the event, or adds the command a tool's command list left out (allowUnlisted). exec.ask stays
// reserved (ADR 0048 (5)), so there is no ask.
func (p *planner) planCommand(prog string, isOwn, listed bool) (string, error) {
	if p.req.Action == Allow {
		if !p.t.Refused {
			return "", nothing("running %s was already allowed", prog)
		}
		k, e, ok := ruleEntry(p.t.Rule)
		if ok && k == "exec.args" {
			return p.allowUnlisted(prog, e)
		}
		if !ok || k != "exec.deny" || !strings.Contains(e, " ") {
			return "", refuse("running %s was refused by %s, not by a command entry of exec.deny; allow the program instead", prog, p.t.decider())
		}
		if !slices.Contains(list(p.top, k), e) {
			return "", refuse("running %s was refused by %s, which this file does not spell; tego rule never changes it", prog, p.t.Rule)
		}
		p.remove(k, e)
		return "allow `" + e + "` to run", nil
	}
	cmd, grammar := Command(prog, p.t.Argv)
	if cmd == "" {
		return "", refuse("this run of %s names no subcommand a command rule can spell; block the whole program instead", prog)
	}
	if p.t.Refused {
		return "", nothing("running %s was already refused (%s)", prog, p.t.because())
	}
	if isOwn {
		return "", refuse("%s is the run's own command; blocking it would stop every run of this contract", prog)
	}
	if !listed {
		return "", refuse("this contract's exec: section has neither allow nor deny, and adding exec.deny would let " +
			"every other program run (deny-list mode); add an exec.allow list first")
	}
	p.add("exec.deny", cmd)
	base, sub, _ := strings.Cut(cmd, " ")
	if !grammar {
		return "refuse to run `" + cmd + "` (" + base + " has no grammar row, so any " + base + " run whose arguments hold the word " +
			sub + " is refused); other " + base + " commands still run", nil
	}
	return "refuse to run `" + cmd + "` however its options are spelled; other " + base + " commands still run", nil
}

// allowUnlisted is Allow at the command scope of a run that tool's command list refused (exec.args[<tool>]: the rules
// allow the tool for the commands they list, and this is none of them). It adds the line's own command, as Command
// reads it with the tool's grammar row, to exec.allow: that command runs next time, and the tool's other unlisted
// commands stay refused. It never adds the bare program, which would lift the whole list, nor a shorter command. It
// refuses a tool with no grammar row (its entry would match the word anywhere in a later argv), a reading that is not
// a whole command (readCommand: a group's entry would admit every command under it, and an entry read past an unknown
// option would not admit the line), and an argv the recorder cut, whose words may not be the ones decided.
func (p *planner) allowUnlisted(prog, tool string) (string, error) {
	base := path.Base(prog)
	if tool != base {
		return "", refuse("running %s was refused by %s, which is %s's command list, not %s's; add the command you mean to exec.allow yourself",
			prog, p.t.Rule, tool, base)
	}
	if p.t.ArgvCut {
		return "", refuse("the record cut this run's command line (argv_truncated), so its words may not be the command that was decided; " +
			"add the command you mean to exec.allow yourself")
	}
	cmd, grammar, whole := readCommand(prog, p.t.Argv)
	if cmd == "" {
		return "", refuse("this run of %s names no subcommand a command rule can spell; add the command to exec.allow yourself", prog)
	}
	if !grammar {
		return "", refuse("%s has no grammar row, so the entry %s would allow every %s run whose arguments hold the word %s; "+
			"add the entry yourself if that is what you mean", base, cmd, base, strings.TrimPrefix(cmd, base+" "))
	}
	if !whole {
		return "", refuse("this run of %s is not one whole command %s's grammar knows (%s is a group of commands, or an option it does "+
			"not list comes first): an entry %s would allow every command under it, or not this run; add the entry yourself if you mean the group",
			prog, base, cmd, cmd)
	}
	if !has(p.top, "exec.allow") {
		return "", refuse("this contract has no exec.allow list; running %s was refused by %s, which tego rule does not lift", prog, p.t.decider())
	}
	if slices.Contains(list(p.top, "exec.allow"), cmd) {
		return "", refuse("exec.allow already holds %s, and running %s was refused by %s all the same; tego rule adds nothing", cmd, prog, p.t.decider())
	}
	p.add("exec.allow", cmd)
	return "allow `" + cmd + "` to run; other " + base + " commands the rules do not list stay refused", nil
}

// planHost is a net rule on the destination's whole host. net.allow names host:port only (no any-port form), and
// the grammar has no net deny list, so: block removes every net.allow and net.ask entry of this file for the host;
// allow and ask refuse. An allow the file does not spell (built in, a profile's) refuses.
func (p *planner) planHost(d string) (string, error) {
	host := hostOf(d)
	if host == "" {
		return "", refuse("%s names no host and port", d)
	}
	if p.req.Action != Block {
		return "", refuse("net.%s names a host and a port, and has no any-port form; pick this destination (%s) instead",
			map[Action]string{Allow: "allow", Ask: "ask"}[p.req.Action], d)
	}
	if !has(p.top, "net") {
		return "", noNetNarrower()
	}
	k, e, ok := ruleEntry(p.t.Rule)
	if !p.t.Refused {
		if !ok || k != "net.allow" && k != "net.ask" {
			return "", refuse("%s was allowed by %s, which tego rule does not narrow", d, p.t.decider())
		}
		if !slices.Contains(list(p.top, k), e) {
			return "", refuse("%s was allowed by %s, which this file does not spell; tego rule never changes it", d, p.t.Rule)
		}
	}
	for _, key := range []string{"net.allow", "net.ask"} {
		for _, entry := range list(p.top, key) {
			if sameHost(entry, host) {
				p.remove(key, entry)
			}
		}
	}
	if len(p.changes) == 0 {
		return "", nothing("no entry of this contract names %s: every port of it is already refused", host)
	}
	return "refuse connections to every port of " + host, nil
}
