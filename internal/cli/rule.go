// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/nextrun"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdRule) }

// cmdRule is `tego rule <run> <seq> --block|--ask|--allow [--folder|--level N|--command|--host] [--dry-run] [--yes]`: make
// what line #seq of a run shows a rule of the contract that run compiled, so the next run blocks it, asks first, or
// allows it. The scope is the event's file, program or destination, or with --folder the file's folder, --level N
// the folder N-1 levels above that (up to the run's working directory or home), --command the program's command
// ("git push", an exec command rule) and --host the destination's whole host. It prints the
// diff, writes the contract (the old one kept as <file>.bak) unless --dry-run, and says what the next run does
// differently. The write goes through internal/rulefile, as the dashboard's does: the contract must pass its guards,
// and the change is journaled under the run's ledger root (.rule-changes/), with its sentences and direction as the
// dashboard journals the same change, where the dashboard's history and Undo read it. The new contract is compiled
// first, as tego compile would, and never written when it does not. Its table is compared with the one of the rules
// there now (compareRule), and a change that is not narrowing is asked about (confirmWider). Inside a run nothing is
// written. A host name the rule adds that does not resolve here is a warning on stderr, never a refusal
// (warnUnresolved).
func cmdRule() Command {
	var block, ask, allow, folder, dry, yes, command, host bool
	var level int
	return Command{
		Name:    "rule",
		Summary: "make what a run did a rule of its contract: block, ask or allow it next time",
		Usage:   "<run> <seq> --block|--ask|--allow [--folder|--level N|--command|--host] [--dry-run] [--yes]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&block, "block", false, "refuse it next time")
			fs.BoolVar(&ask, "ask", false, "hold it next time until you answer")
			fs.BoolVar(&allow, "allow", false, "allow it next time")
			fs.BoolVar(&folder, "folder", false, "name the file's folder, not the file (a read or a write)")
			fs.IntVar(&level, "level", 0, "name an ancestor folder of the file: 1 its folder (as --folder), N the folder N-1 levels above it, up to the run's working directory or home")
			fs.BoolVar(&command, "command", false, "name the program's command (\"git push\": program and subcommand), not the whole program (a run of a program)")
			fs.BoolVar(&host, "host", false, "name the destination's whole host, every port (a connection)")
			fs.BoolVar(&dry, "dry-run", false, "print the diff and its direction, write nothing")
			fs.BoolVar(&yes, "yes", false, "do not ask before a change that is not narrowing (required for one without a terminal)")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			var actions []rule.Action
			for a, on := range map[rule.Action]bool{rule.Block: block, rule.Ask: ask, rule.Allow: allow} {
				if on {
					actions = append(actions, a)
				}
			}
			if fs.NArg() != 2 || len(actions) != 1 {
				message(stderr, "", 0, 0, "tego rule: a run id, a line number and exactly one of --block, --ask, --allow", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			seq, err := strconv.ParseUint(strings.TrimPrefix(fs.Arg(1), "#"), 10, 64)
			if err != nil {
				message(stderr, "", 0, 0, "tego rule: "+fs.Arg(1)+" is not a line number", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			scopes := 0
			for _, on := range []bool{folder, level > 0, command, host} {
				if on {
					scopes++
				}
			}
			if scopes > 1 || level < 0 {
				message(stderr, "", 0, 0, "tego rule: at most one of --folder, --level N (N >= 1), --command, --host", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			if folder {
				level = 1
			}
			return runRule(ctx, fs.Arg(0), seq, actions[0], ruleScope{level, command, host}, dry, yes, stdout, stderr)
		},
	}
}

// ruleScope is the rule's scope beyond the event's own target: a folder level, the command, the whole host.
type ruleScope struct {
	level         int
	command, host bool
}

// ruleApplyFailed says why the rule change could not be made, and returns the exit code: a finding when the change
// is nothing, is refused or is not supported, Tego's own error otherwise.
func ruleApplyFailed(err error, contract string, stderr io.Writer) int {
	what := "tego rule: " + err.Error()
	if strings.Contains(what, agent.CodeExecNotOnPath) {
		// The compile ran on this terminal's PATH (ruleContext), which is what "the run's PATH" there means here.
		what += "; tego rule compiles the change on this terminal's PATH, so run it where the program is on PATH"
	}
	message(stderr, contract, 0, 0, what, codeUsage)
	if errors.Is(err, rule.ErrNothing) || errors.Is(err, rule.ErrRefused) || errors.Is(err, rule.ErrUnsupported) {
		return identity.ExitFinding
	}
	return identity.ExitError
}

func runRule(ctx context.Context, ref string, seq uint64, a rule.Action, sc ruleScope, dry, yes bool, stdout, stderr io.Writer) int {
	mc := &machineOnce{stderr: stderr, strict: true}
	dir, err := resolveRunDir("rule", ref, true, mc)
	if err != nil {
		return runRefFailed(stderr, "rule", err)
	}
	m, err := mc.get()
	if err != nil {
		return identity.ExitError
	}
	found, err := rulefile.FindIn(dir, seq, ruleGuard(dir, m))
	if errors.Is(err, rulefile.ErrNoContract) {
		// A watched run has no file to change; the next step is to write one from what it did.
		run := filepath.Base(dir)
		message(stderr, "", 0, 0, fmt.Sprintf("tego rule: %v; once the run has ended, write a contract from what it did "+
			"with tego rules learn %s --out agent.yaml, then run the agent with tego run agent.yaml", err, run), codeUsage)
		return identity.ExitFinding
	}
	if err != nil {
		message(stderr, "", 0, 0, "tego rule: "+err.Error(), codeIO)
		return identity.ExitError
	}
	check := func(text []byte) error { return compileRule(ctx, m, dir, found, text) }
	req := found.Request(a, false, m.Home, time.Now().Format(time.DateOnly), check)
	req.Level, req.Command, req.HostOnly = sc.level, sc.command, sc.host
	res, err := rule.Apply(req)
	if err != nil {
		return ruleApplyFailed(err, found.Contract, stderr)
	}
	if hint := rule.OwnServersHint(found.Event); hint != "" && a != rule.Block {
		fmt.Fprintf(stderr, "tego rule: %s\n", hint)
	}
	if _, err := io.WriteString(stdout, res.Diff); err != nil {
		return identity.ExitError
	}
	// The direction is the compiled comparison's, as the dashboard's is; the action's own word (res.Direction) is read
	// from the run's line, and the rules may have changed since that run.
	cmp, err := compareRule(ctx, m, ruleContext(m, dir, found), found.Text, res.Text)
	if err != nil {
		message(stderr, found.Contract, 0, 0, "tego rule: the change could not be compared with the rules there now, so nothing was written: "+err.Error(), codeIO)
		return identity.ExitError
	}
	fmt.Fprintf(stdout, "Direction: %s (%s)\n", cmp.Direction, record.Printable(cmp.Why))
	if dry {
		fmt.Fprintf(stdout, "dry run: nothing written. Without --dry-run the next run of %s will %s.\n", found.Contract, res.Effect)
		warnUnresolved(ctx, stderr, res.Changes)
		return identity.ExitOK
	}
	// A run writes no rules in either direction: the contract may be another agent's (ADR 0123).
	if a := selfAnswer(); !a.Outside() {
		message(stderr, "", 0, 0, notOutside("rule", a, "cannot change its own governance, nor another run's", "nothing was written",
			"a person writes it with the same command, outside every run; a run narrows itself with tego block"), codeGoverned)
		return identity.ExitFinding
	}
	if cmp.Direction != rule.Narrows {
		if code, ok := confirmWider(cmp, yes, stdout, stderr); !ok {
			return code
		}
	}
	// The journal line says the change as the dashboard's line for it would, sentences and direction included: the
	// dashboard's history shows it in words.
	found.Via, found.Summary, found.Direction = "cli", res.Summary, string(cmp.Journal)
	for _, s := range res.Sentences {
		found.Sentences = append(found.Sentences, rulefile.SentenceLine(s.Before, s.After))
	}
	bak, err := found.Write(res.Text)
	if err != nil {
		message(stderr, found.Contract, 0, 0, "tego rule: "+err.Error(), codeIO)
		return identity.ExitError
	}
	fmt.Fprintf(stdout, "wrote %s (the old file is %s)\n%s\nThe next run of %s will %s.\n", found.Contract, bak, res.Summary,
		found.Contract, res.Effect)
	warnUnresolved(ctx, stderr, res.Changes)
	return identity.ExitOK
}

// compareRule compares what the contract compiles to with the text before and after a change, both in cc. A text before
// that does not compile is a repair, and mixed; one after that does not is the error.
func compareRule(ctx context.Context, m *config.Machine, cc nextrun.Context, before, after []byte) (rule.Comparison, error) {
	now, err := nextrun.Compile(ctx, m, cc, after)
	if err != nil {
		return rule.Comparison{}, err
	}
	old, err := nextrun.Compile(ctx, m, cc, before)
	if err != nil {
		return rule.Comparison{Direction: rule.Mixed, Journal: rule.Mixed,
			Why: "the rules there now do not compile, so there is nothing to compare the change with"}, nil
	}
	return rule.CompareTables(old, now), nil
}

// confirmWider says what a change that is not narrowing allows, and asks for a yes at a terminal unless yes is set. ok
// is false when it is not to be written, with the exit code.
func confirmWider(c rule.Comparison, yes bool, stdout, stderr io.Writer) (code int, ok bool) {
	for _, l := range widerLines(c) {
		fmt.Fprintln(stdout, l)
	}
	if yes {
		return identity.ExitOK, true
	}
	if !stdinIsTerminal() {
		message(stderr, "", 0, 0, "tego rule: this change is not narrowing, so it is confirmed at a terminal; without one, add --yes. Nothing was written", codeUsage)
		return identity.ExitUsage, false // R25: usage error
	}
	if !askedYes(confirmInput, stdout, "Write it? [y/N] ") {
		fmt.Fprintln(stdout, "Nothing changed.")
		return identity.ExitFinding, false
	}
	return identity.ExitOK, true
}

// widerLines are what the next run may newly do under a change that is not narrowing, and what of it cannot be told.
func widerLines(c rule.Comparison) []string {
	var lines []string
	if len(c.More) > 0 {
		lines = append(lines, "This change allows more from the next run:")
	}
	for i, g := range c.More {
		if i == maxEditGrants {
			lines = append(lines, fmt.Sprintf("  and %d more", len(c.More)-i))
			break
		}
		lines = append(lines, "  "+record.Printable(moreWords(g)))
	}
	for _, f := range c.Unordered {
		lines = append(lines, "Also review: "+f+" changed and Tego cannot tell whether it allows more")
	}
	if len(lines) == 0 {
		lines = append(lines, "Tego cannot tell whether this change allows more: "+c.Why)
	}
	return lines
}

// ruleResolver is the DNS lookup tego rule warns with (warnUnresolved); nil is the system's. Tests replace it.
var ruleResolver agent.Resolver

// warnUnresolved warns, on stderr, of each host name the rule adds to net.allow or net.ask that does not resolve here:
// the one lookup tego rule makes (nextrun.UnresolvedHosts, all at once within nextrun.HostBudget), since the check
// compiles with no DNS. It is never a refusal and leaves the exit status alone: the next run resolves every host when
// it starts, and a mistyped one stops it there. The dashboard's previews say the same (internal/control/rules hosts.go).
func warnUnresolved(ctx context.Context, stderr io.Writer, changes []rule.Change) {
	for _, u := range nextrun.UnresolvedHosts(ctx, ruleResolver, rule.NetAdded(changes), nextrun.HostBudget) {
		message(stderr, "", 0, 0, "warning: tego rule: host "+u.Host+" does not resolve here ("+u.Why+"): the next run "+
			"resolves it when it starts and does not start while it fails (tego run --offline starts anyway); check the name",
			agent.CodeHostUnresolvable)
	}
}

// ruleGuard is where tego rule refuses a contract and journals its change: the run directory's parent is the run's
// ledger root (the journal goes there, where the dashboard serving that root reads it), and the machine's ledger root
// and tego's home under m.Home are refused too.
func ruleGuard(dir string, m *config.Machine) rulefile.Guard {
	g := rulefile.DefaultGuard(filepath.Dir(dir))
	if root, err := ledgerRootOf(m); err == nil && root != "" {
		g.Refuse = append(g.Refuse, root)
	}
	if m.Home != "" {
		g.Refuse = append(g.Refuse, filepath.Join(m.Home, ".tego"))
	}
	return g
}

// compileRule compiles text as the contract the run in dir found ran, as tego compiles the next run of it
// (internal/nextrun, the compile the dashboard's rule service calls too): the run's tier, run command grant and
// working directory, offline with no DNS, on this PATH and then the run's exec directories. The error carries the
// diagnostics.
func compileRule(ctx context.Context, m *config.Machine, dir string, found *rulefile.Found, text []byte) error {
	_, err := nextrun.Compile(ctx, m, ruleContext(m, dir, found), text)
	return err
}

// ruleContext is the run's compile context as tego rule fills it: this build's tiers for an auto contract whose run
// recorded none, and the launcher's chain anchor and runtime directories.
func ruleContext(m *config.Machine, dir string, found *rulefile.Found) nextrun.Context {
	cc := nextrun.Context{Contract: found.Contract, Cwd: found.Cwd, Tier: found.Tier, Tiers: builtTiers(),
		RunCommandGrant: found.RunCommandGrant, PATH: os.Getenv("PATH"), RunDir: dir, Home: m.Home,
		RuntimeDirs: config.RuntimeDirBases(), Exe: runningBinary()}
	if p, err := anchorPath(m); err == nil {
		cc.Anchor = p
	}
	return cc
}
