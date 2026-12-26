// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/selfbin"
	"github.com/attention-span-ai/tego/internal/watch/procconn"
	"github.com/attention-span-ai/tego/internal/watch/sig"
	"github.com/attention-span-ai/tego/internal/watch/watcher"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"golang.org/x/sys/unix"
)

// codePrivilege is the diagnostic code of a command that needs a privilege it was not given.
const codePrivilege = "privilege"

// Variables so a test can take the privileged path without privilege: the root check, the proc-connector open and
// the /proc root (a directory tree standing in for it).
var (
	agentsPrivileged = config.InitNSRoot
	agentsOpen       = func() (watcher.Source, error) { return procconn.Open() }
	agentsProcRoot   = "/proc"
)

func init() { register(cmdAgents) }

// cmdAgents is `tego agents [--signature <rule>]... [--follow] [--children] [--json]`, detection only. It names the agent processes on this machine, the ones a signature recognises, and says for
// each whether it is running inside a tego run. With --follow it goes on listening to the kernel's process events
// (the proc connector) and reports each agent as it starts and as it exits.
//
// It only observes. It never signals, moves, blocks, traces or changes a process, and it writes nothing but its
// report. It needs root: the proc connector needs CAP_NET_ADMIN, and /proc/<pid>/environ and /proc/<pid>/exe of
// other users' processes are root's to read. Without it the command says so and exits 125 [privilege].
//
// With --follow --adopt it is the guard (ADR 0055): each agent it reports outside every governed run
// whose real, effective and saved uid are one --uid is adopted (tego adopt), its tree moved into a run and recorded
// from the kernel; any other is reported and left alone. --uid is required: any local user can name a program claude.
func cmdAgents() Command {
	var f agentsFlags
	return Command{
		Name:    "agents",
		Summary: "(root) list the agent processes running here, and report new ones (observes only, unless --adopt)",
		Usage: "[--signature <rule>]... [--follow [--adopt --uid <uid>... [--boundary <agent.yaml | name>] [--record <mode>]]] " +
			"[--children] [--json] [--no-default-signatures]",
		Flags: f.register,
		Run:   f.run,
	}
}

// agentsFlags is what `tego agents`' flags resolved to.
type agentsFlags struct {
	specs      []string
	follow     bool
	children   bool
	asJSON     bool
	noDefaults bool
	adoptAll   bool
	uids       []int
	boundary   string
	recordMode string
}

func (f *agentsFlags) register(fs *flag.FlagSet) {
	fs.Func("signature", "a rule naming an agent, added to the list (repeatable): a program name (claude), an absolute path "+
		"(/opt/a/agent), or name=<argv pattern> (web=node .../web/cli.js), or name=file:<dev>:<inode>; "+
		"the same name as a shipped rule replaces it, name= alone removes it", func(s string) error {
		f.specs = append(f.specs, s)
		return nil
	})
	fs.BoolVar(&f.noDefaults, "no-default-signatures", false, "start from an empty list instead of the shipped one (claude, codex, opencode, gemini, pi)")
	fs.BoolVar(&f.follow, "follow", false, "keep running and report each agent as it starts and exits, until interrupted (observation only: no process is signaled, moved, blocked or changed)")
	fs.BoolVar(&f.children, "children", false, "with --follow, also report each process an agent starts: its forks, programs and exits")
	fs.BoolVar(&f.asJSON, "json", false, "one JSON object per line")
	fs.BoolVar(&f.adoptAll, "adopt", false, "with --follow, adopt each agent found outside a governed run whose uid is a --uid: "+
		"its process tree moves into a run that records it from the kernel (tego adopt); it is released, never killed, when this stops")
	fs.Func("uid", "with --adopt, a uid whose agents are adopted (repeatable; required): real, effective and saved uid must all be it; "+
		"root's processes only with --uid 0", func(v string) error {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fmt.Errorf("%q is not a uid", v)
		}
		f.uids = append(f.uids, int(n))
		return nil
	})
	fs.StringVar(&f.boundary, "boundary", "", "with --adopt, hold every adopted agent to this contract's file rules and exec allow-list (tego adopt --boundary)")
	fs.StringVar(&f.recordMode, "record", "", "with --adopt, the record level of each adoption (full|summary|off)")
}

// usageProblem is the first thing wrong with the arguments and flags as given, as the line to say, or "" for none.
func (f *agentsFlags) usageProblem(fs *flag.FlagSet) string {
	switch {
	case fs.NArg() != 0:
		return "tego agents: no arguments; the rules are --signature"
	case f.children && !f.follow:
		return "tego agents: --children needs --follow"
	case f.adoptAll && !f.follow:
		return "tego agents: --adopt needs --follow"
	case f.boundary == "" && flagGiven(fs, "boundary"):
		// An unset "$CONTRACT" would otherwise adopt every agent record-only, no rule refusing anything.
		return "tego agents: --boundary is an empty string; name a contract, or leave --boundary out to only record"
	case !f.adoptAll && (len(f.uids) > 0 || f.boundary != "" || f.recordMode != ""):
		return "tego agents: --uid, --boundary and --record need --adopt"
	case f.adoptAll && len(f.uids) == 0:
		return "tego agents: --adopt needs at least one --uid: a signature alone is a name any local user " +
			"can give a program, so the guard adopts only the agents of the users you list (--uid 1000; --uid 0 for root's)"
	}
	if f.recordMode != "" {
		if _, err := parseRecordMode(f.recordMode); err != nil {
			return "tego agents: " + err.Error()
		}
	}
	return ""
}

func (f *agentsFlags) run(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
	if problem := f.usageProblem(fs); problem != "" {
		message(stderr, "", 0, 0, problem, codeUsage)
		return identity.ExitUsage
	}
	var base sig.List
	if !f.noDefaults {
		base = sig.Default()
	}
	rules, err := sig.Merge(base, f.specs)
	if err != nil {
		message(stderr, "", 0, 0, "tego agents: --signature: "+err.Error(), codeUsage)
		return identity.ExitUsage
	}
	if len(rules) == 0 {
		message(stderr, "", 0, 0, "tego agents: no signatures to look for: add one with --signature", codeUsage)
		return identity.ExitUsage
	}
	var guardOpts *agentsAdopt
	if f.adoptAll {
		guardOpts = &agentsAdopt{uids: f.uids, o: adoptOptions{boundary: f.boundary, record: f.recordMode}}
	}
	if !agentsPrivileged() {
		message(stderr, "", 0, 0, agentsPrivilegeMessage(rules, fs.NFlag() > 0), codePrivilege)
		// The way without root, part of the refusal (an exit 125 has no hint): tego watch records any agent
		// started under it, by whatever name.
		fmt.Fprintln(stderr, "to record any agent without root, start it under tego watch -- "+startPlaceholder)
		fmt.Fprintln(stderr, "to look for your own agents without root: tego scan")
		return identity.ExitLauncher
	}
	return runAgents(ctx, rules, f.follow, f.children, f.asJSON, guardOpts, stdout, stderr)
}

// privilegeMessage is the one sentence a refusal for want of privilege says once the command is running as root
// and the kernel still refuses it.
const privilegeMessage = "tego agents: needs root (CAP_NET_ADMIN, to listen to the kernel's process events, and the right to read other " +
	"users' /proc entries): run it with sudo; it only observes and changes no process"

// agentsPrivilegeMessage is the refusal of a tego agents run without root: a command sudo can run (sudoSelf: it said
// "run it with sudo", and `sudo tego agents` answered "sudo: tego: command not found" on Ubuntu and Fedora), what it
// looks for and how to name another agent (a fresh guest's own agent was none of the four, FIRST-TEN-MINUTES stumble
// 5). flags says the command line had flags, which the command run as root needs too.
func agentsPrivilegeMessage(rules sig.List, flags bool) string {
	run, why := sudoSelf("agents")
	if why != "" {
		run = "root with sudo (" + strings.TrimSuffix(why, ".") + ")"
	}
	if flags {
		run += " with the same flags"
	}
	return "tego agents: needs root (CAP_NET_ADMIN, to listen to the kernel's process events, and the right to read other " +
		"users' /proc entries): run it as " + run + "; it looks for " + ruleNames(rules) +
		" (another agent: --signature <its program name>), and only observes, changing no process"
}

// namedSelf is selfbin.Named for this process's executable: the running tego as a sudo line names it, or why it cannot
// be named. A variable so a test describes the binary.
var namedSelf = func() (string, string) { return selfbin.Named(executable) }

// sudoSelf is `sudo <this tego's absolute path> <args>`, a command a person can paste: sudo resets PATH to its
// secure_path, which leaves out ~/.local/bin, where the installer puts tego (doctor's fix lines name it the same way,
// doctor.sudoDoctor). A binary whose path cannot be named safely (selfbin.Named: unreadable, replaced since it started,
// a character that does not print, not executable, or its path ownership/write authority cannot be verified) gives no command and why; it never falls back to a lookup of tego
// in the reader's PATH, which would select another binary and run it as root.
func sudoSelf(args string) (command, why string) {
	return selfbin.Sudo(args, namedSelf)
}

// agentsNext is the "next:" block a scan's text report ends with, true for what it found: the pids of the agents
// found outside every governed run and the runs that govern the others. An agent outside a run can be recorded where
// it is (tego adopt, from the kernel; adopt says itself what else it can and cannot hold on a running process); one
// inside a run is that run's; and finding none may mean the agent goes by a name no rule knows, or it is started some
// other way, which tego watch records whatever its name.
func agentsNext(outside []int32, runs []string) (text, command string) {
	switch {
	case len(outside) > 0:
		pid := "<a pid above>"
		if len(outside) == 1 {
			pid = strconv.Itoa(int(outside[0]))
		}
		command, why := sudoSelf("adopt --pid " + pid)
		if why != "" {
			return why, ""
		}
		return "record it while it runs; Ctrl-C releases it, never kills it:", command
	case len(runs) > 0:
		return "it runs inside a tego run; see that run:", "tego status " + runs[0]
	}
	return "if yours goes by another name, record it as you start it:", "tego watch -- " + startPlaceholder
}

// agentsAdopt is the guard's part of `tego agents --follow --adopt`.
type agentsAdopt struct {
	uids []int
	o    adoptOptions
}

// agentCount counts the agents a scan found, and says which are outside every governed run and which are inside one.
type agentCount struct {
	found   int
	outside []int32
	runs    []string
}

func (c *agentCount) see(s watcher.Sighting) {
	if s.Event != watcher.EventAgentStarted {
		return
	}
	c.found++
	if s.OutsideGovernedRun != nil && *s.OutsideGovernedRun {
		c.outside = append(c.outside, s.PID)
	} else if s.RunCgroupID != "" {
		c.runs = append(c.runs, s.RunCgroupID)
	}
}

// scanAgentsOnce looks at the processes running now, once, and says what it found and what to type next.
func scanAgentsOnce(w *watcher.Watcher, seen *agentCount, rules sig.List, asJSON bool, stdout, stderr io.Writer) int {
	if err := w.Scan(); err != nil {
		message(stderr, "", 0, 0, "tego agents: "+err.Error(), codeIO)
		return identity.ExitError
	}
	if seen.found == 0 {
		fmt.Fprintf(stderr, "tego agents: rules %s; for another name, use tego watch -- %s\n", ruleNames(rules), startPlaceholder)
	}
	if !asJSON {
		if seen.found == 0 {
			fmt.Fprintln(stdout, "no agent process is running")
		}
		text, command := agentsNext(seen.outside, seen.runs)
		runHint(stderr, text, command)
	}
	return identity.ExitOK
}

// agentsOpenFailed says why the process-event source could not be opened.
func agentsOpenFailed(err error, stderr io.Writer) int {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		message(stderr, "", 0, 0, privilegeMessage, codePrivilege)
		return identity.ExitLauncher
	}
	hint := ""
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EAFNOSUPPORT) {
		hint = " (this kernel has no proc connector: CONFIG_PROC_EVENTS and CONFIG_CONNECTOR)"
	}
	message(stderr, "", 0, 0, "tego agents: "+err.Error()+hint, codeIO)
	return identity.ExitLauncher
}

// runAgents is the scan or the follow, once the caller has checked for root (agentsPrivilegeMessage).
func runAgents(ctx context.Context, rules sig.List, follow, children, asJSON bool, adoptAll *agentsAdopt, stdout, stderr io.Writer) int {
	emit := watcher.Text(stdout)
	if asJSON {
		emit = watcher.JSONLines(stdout)
	}
	var g *guard
	// The guard's adoptions end with this context: cancelled when the watcher stops for any reason, so a watcher that
	// fails never leaves an adopted agent held.
	gctx, gcancel := context.WithCancel(ctx)
	defer gcancel()
	if adoptAll != nil {
		m, cds, err := loadMachine(config.TrustAbort)
		writeConfigDiagnostics(stderr, cds)
		if err != nil {
			configRefused(stderr, "tego agents", err)
			return identity.ExitConfig
		}
		makeOwnDirs(m)
		if g, err = newGuard(gctx, m, adoptAll.uids, adoptAll.o, emit, stderr); err != nil {
			message(stderr, "", 0, 0, "tego agents: "+err.Error(), codeAdoptRefused)
			return identity.ExitLauncher
		}
		emit = g.emit
	}
	var seen agentCount
	counted := func(s watcher.Sighting) error {
		seen.see(s)
		err := emit(s)
		if g != nil {
			g.observe(s)
		}
		return err
	}
	opts := watcher.Options{Rules: rules, Emit: counted, Children: children}
	if g != nil {
		opts.Tap = g // the adopted agents' exit statuses come from the watcher's own events
	}
	w := watcher.New(watcher.NewFS(agentsProcRoot), opts)
	if g != nil {
		fmt.Fprintf(stderr, "tego agents: looking for %s; adopting each one found outside a governed run whose uid is one of %v: "+
			"its process tree moves into a run that records it from the kernel, nothing else moves, and it is released, never "+
			"killed, when this stops\n", ruleNames(rules), adoptAll.uids)
	} else {
		fmt.Fprintf(stderr, "tego agents: looking for %s (add another with --signature); this only observes and never signals, moves, "+
			"blocks or changes a process\n", ruleNames(rules))
	}
	if !follow {
		return scanAgentsOnce(w, &seen, rules, asJSON, stdout, stderr)
	}
	src, err := agentsOpen()
	if err != nil {
		return agentsOpenFailed(err, stderr)
	}
	runErr := w.Run(ctx, src)
	gcancel()
	if g != nil {
		// Every adoption ends before the guard does: with ctx done each releases its agent.
		gs := g.wait()
		fmt.Fprintf(stderr, "tego agents: %d agent(s) adopted, %d refused, %d failed; every adopted agent was released or had ended\n",
			gs.adopted, gs.refused, gs.failed)
	}
	if runErr != nil {
		message(stderr, "", 0, 0, "tego agents: "+runErr.Error(), codeIO)
		return identity.ExitError
	}
	st := w.Stats()
	fmt.Fprintf(stderr, "tego agents: stopped; %d agent(s) recognised, %d overrun(s) of the kernel's event buffer, %d session(s) dropped\n",
		st.Matched, st.Overruns, st.Dropped)
	return identity.ExitOK
}

// ruleNames is the distinct rule names, in order, for the one line that says what is being looked for.
func ruleNames(rules sig.List) string {
	var names []string
	seen := map[string]bool{}
	for _, r := range rules {
		if !seen[r.Name] {
			seen[r.Name] = true
			names = append(names, r.Name)
		}
	}
	return strings.Join(names, ", ")
}
