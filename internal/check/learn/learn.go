// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/check/mirror"
	"github.com/attention-span-ai/tego/internal/check/syslookup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/reason"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/subpath"
)

// Bounds on what one run can make the learner hold. A run can open any number of distinct paths, and the record
// is the agent's own doing: past maxDistinct a map stops taking new keys (the ones it has keep counting) and the
// proposal says it was cut, rather than a hostile run growing this process without limit.
const (
	maxDistinct = 100_000
	// maxWriteDirs is the most fs.write entries one proposal holds. Past it the directories are collapsed to their
	// first level under the workspace, then to the workspace itself: never to anything broader.
	maxWriteDirs = 32
	// maxOutside is how many directories outside the workspace the proposal names one by one; the rest are one line.
	maxOutside = 20
)

// ErrNoRunStart is Proposal's error for a record with no run_start line: there is no run to learn from.
var ErrNoRunStart = errors.New("the record holds no run_start")

// Options is what the proposal depends on besides the record.
type Options struct {
	// Workspace is the directory the proposal may allow writes under: absolute. Empty is the run's working
	// directory from run_start. "/" is refused: it is every directory.
	Workspace string
	// StateDirs are tego's own directories (the run's record, the ledger root, the chain anchor's directory, the host
	// state directory): an fs.write entry that is one, is inside one or holds one is never proposed, because tego
	// refuses a contract that lets the agent write them.
	StateDirs []string
	// Executable reports whether path is, on this machine, a program an exec could have started: a regular file
	// with an execute bit, reached by following its links. Nil is the real file system (executable). An exec.allow
	// entry is proposed only when it holds: tego compile refuses a path that does not exist (path-missing), and a
	// PATH search's misses are paths that do not (docs/OPERATIONS.md "tego learn").
	Executable func(path string) bool
	// LeaveLeaksToCaller turns the leak rule (leak.go) off: every address the run reached is proposed, and the caller
	// judges them. The dashboard does, with its own verdict, which knows the run's pair and its contract
	// (rulesview.Withhold). Anything else leaves it false, so a proposal leaves out every address the rule names.
	LeaveLeaksToCaller bool
	// Hosts are the names the person gave with tego learn --allow-host, each with its answer here now, looked up by
	// the caller (this package does no I/O). Each is written in place of the run's addresses its answer holds
	// (nameHosts), or the proposal is refused with a HostError. None: the proposal names hosts only where the
	// record does. Not with LeaveLeaksToCaller: the proposal is then refused, since learn would know no address the
	// leak rule withholds.
	Hosts []HostAnswer
	// DeniedResolved is the machine config's denied_resolved_addresses: ranges no entry by host name admits, on top of
	// the built-in classes (agent.DeniedResolvedClass). Compile drops an address in them from a name's answer, so a
	// name of Hosts never stands for one: it stays an address, as a loopback or metadata address does.
	DeniedResolved []netip.Prefix
	// Now is the time a refusal of a name measures the run's age from; zero says no age.
	Now time.Time
	// Admission compiles a contract whose exec.allow is entries, with execPath, the PATH the run's start line recorded, in the run's own working directory cwd, and says
	// what its table admits (ExecAdmission). With it a proposal names programs where a name reaches the very file the
	// run started, and checks its own proposal (execNames); an error from it makes every program a path. Nil: the
	// proposal keeps writing every program by its path, as a record before revision 43 always does.
	Admission func(entries, execPath []string, cwd string) (ExecAdmission, error)
	// Shebang is the first line of a file when it is a #! script, "" otherwise (nil: the real file system); the tests give their own.
	Shebang func(file string) string
	// ResolveName, SameFile and UserChain are the file-system questions execNames asks: the file a bare name reaches on
	// the recorded PATH (nil: agent.ResolveExecName), whether two paths name one file (nil: os.SameFile of their stat),
	// and the first place on the way to a file that its user can change ("" for none; nil: the real chain). Tests give
	// their own.
	ResolveName func(name string, dirs []string) (string, bool)
	SameFile    func(a, b string) bool
	UserChain   func(file string) string
}

// executable is Options.Executable's default: a regular file with an execute bit, by os.Stat, which follows links
// as compile's own check of a path entry does.
func executable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}

// Item is one entry of a list the proposal writes, with how many times the run did it.
type Item struct {
	Value string // the entry as the contract spells it
	Count int
	Note  string // a short remark ("created by the run"), or empty; it may hold a name as the record has it, as Excluded
}

// Excluded is something the run did that the proposal does not allow, and why. Section is the contract section it
// would have gone in: "fs", "exec" or "net", and "listen" for net.listen. What and Why hold names as the record has them: the renderer makes them
// safe to write (comment).
type Excluded struct {
	Section string
	What    string
	Why     string
	Count   int
}

// Limits is the suggestion the resource peaks give. A field is empty when the record held no peak for it.
type Limits struct {
	Memory, MemoryPeak string
	Pids, PidsPeak     string
	Wall, Ran          string
}

// Proposal is what learn found in one run, ready to be written (Contract).
type Proposal struct {
	Run, Agent string
	Started    time.Time
	// Ended is false when the record has no run_end: the run was still going or was cut off, and no limits are
	// suggested.
	Ended     bool
	EndReason string
	ExitCode  int
	Ran       time.Duration

	Name        string
	Command     []string
	CommandNote string
	// ReasonReads writes reason: {reads: on} (ADR 0077): a read the contract refuses has a line at tier landlock under
	// every record level, at a cost compile states. Set by the caller (tego learn --reads on); off by default.
	ReasonReads bool
	// Cwd is the run's working directory as its run_start recorded it, "" when it names none.
	Cwd       string
	Workspace string
	// NoWorkspace is why there is no workspace to allow writes under, when Workspace is empty.
	NoWorkspace string

	Write []Item
	// TempFor is the session folder in a shared temporary root (/tmp/nix-shell.jwKfXm) that the run wrote its
	// temporary files in, when the proposal gives the run a temporary folder of its own in its place: the write entry
	// tempFolder and the env section that points the four temporary-folder variables at it. "" when it does not.
	TempFor string
	// Keep is env.keep: the sign-in variables of the agent the run's command started, when the agent table knows it
	// (agentknow.SignIns, the list tego setup writes), and KeepFor that agent's name. A run under the proposal leaves
	// out what looks like a credential, the agent's own key included, unless env.keep names it.
	Keep    []Item
	KeepFor string
	Exec    []Item
	// ExecNote is why the programs are written by path when names could not be checked (a record without the PATH its
	// programs were found on); the exec section says it in a comment. Empty otherwise.
	ExecNote string
	Net      []Item
	// Listen is net.listen: what the run's programs listened on, empty for a run that opened no TCP port (proposeListen).
	Listen []Item
	// PortsUnknown is true when the record would not show a program that listened, so an empty Listen says nothing.
	PortsUnknown bool
	// Left lists what was seen and not allowed, in the order the contract's sections print them.
	Left []Excluded

	Limits *Limits

	// Leaks are the destinations the leak rule says the run's secrets may have gone to, in the order it reached them,
	// and LeakSecrets the secrets that went with them. LeakChecked is false when Options.LeaveLeaksToCaller turned the
	// rule off.
	Leaks       []*Leak
	LeakSecrets []string
	LeakChecked bool
	// Here are the local sockets the run reached next to a read of a secret, and HereSecrets those secrets. They are no
	// leak and withhold nothing (leak.go); a warning names them.
	Here, HereSecrets []string

	// Named is what each name of Options.Hosts covered, in the order given.
	Named []NamedHost

	// Reads is how many file opens for reading the run made; none of them is in the proposal.
	Reads int
	// Refused counts the actions the record shows refused or held for approval (an enforced run's): none is
	// proposed, since a refused action did not happen.
	Refused int
	// NameCoverageRename calls for contract guidance, never an automatically proposed allow.
	NameCoverageRename bool
	// NameMoveTakesName, NameMoveBeneath and NameMoveLeaves are the arms of that refusal the run's refused renames broke
	// (agent.NameMoveArmOf): a folder renamed to a dependency-folder name, moved beneath a dependency folder, moved out of the
	// folders the rule covers. All false when no refused rename shows both ends.
	NameMoveTakesName, NameMoveBeneath, NameMoveLeaves bool
	// Failed counts the exec and fs actions that did not succeed (a nonzero errno): none is proposed.
	Failed int
	// SearchMisses counts exec attempts that were not a program starting: a PATH search tries each directory in turn,
	// and the record of a run with no kernel outcome shows every try.
	SearchMisses int
	// Unresolved counts fs actions whose path was not absolute, which no entry can name.
	Unresolved int
	// Alternates counts the opens a person answered with another file (tego alternate, ADR 0057 D1): the agent did
	// not get the file it asked for, and the file it got was the person's choice, not its own reach, so none is
	// proposed.
	Alternates int
	// RuntimeGranted counts fs actions the run's grant of its own CODEX_HOME allowed (fs.codex_home[...], a grant the
	// run made on its own authority, agent.IsRuntimeRule): every run makes that grant again, and no entry can name its
	// path.
	RuntimeGranted int
	// HarnessStateGranted counts fs actions the run's grant of its harness's hook-state directory allowed
	// (fs.harness-state[...]), the same kind of grant, made for a provisioned harness.
	HarnessStateGranted int
	// HarnessHookGranted counts the execs the run's grant of its harness hook's exact argv allowed
	// (exec.harness-hook[...], ADR 0064): an entry naming the tego binary would admit every argv of it, and every
	// run of an allow-list contract makes the grant again, so none is proposed.
	HarnessHookGranted int
	// Collapsed is non-empty when the write directories were merged to stay under maxWriteDirs: the level they
	// were merged to.
	Collapsed string
	// Truncated is true when a bound (maxDistinct) cut what the learner kept.
	Truncated bool

	// resolvers are the entries left out of net.allow as the machine's resolver (Learner.machineResolver): tego allows
	// the run's resolver itself, and an address kept would admit whatever answers there once the contract is used on
	// another network. The net section names them in a comment.
	resolvers []string
	// withheld is protocol://address:port history, independent of the entries proposed by name.
	withheld []string
	// resolversKept are the machine's resolver entries kept in net.allow because no other TCP or UDP entry is left
	// (keepResolvers). AddressEntries leaves them out: no host name stands for them.
	resolversKept map[string]bool
}

// writtenDevices are the devices a proposal gives an fs.write entry of their own when the run opened them.
var writtenDevices = []string{"/dev/null", "/dev/tty"}

// WriteDirs are the fs.write entries of the proposal, without the devices. A relative entry (the project temp folder)
// is joined to the run's working folder, so every entry is absolute for a caller that compares it with a path.
func (p *Proposal) WriteDirs() []string {
	var out []string
	for _, it := range p.Write {
		v := it.Value
		switch {
		case slices.Contains(writtenDevices, v): // by name: a folder under /dev/shm is one
			continue
		case !path.IsAbs(v) && path.IsAbs(p.Cwd):
			joined := path.Join(p.Cwd, v)
			if strings.HasSuffix(v, "/") {
				joined += "/"
			}
			v = joined
		}
		out = append(out, v)
	}
	return out
}

type netKey struct{ proto, dst string }

// Learner accumulates one run's record. The zero value is not usable: use New.
type Learner struct {
	opts Options

	start *record.RunStartPayload
	run   struct {
		id, agent string
		ts        time.Time
		mono      uint64
	}
	end     *record.RunEndPayload
	endTS   time.Time
	endMono uint64

	execs              map[string]*execStat
	pending            map[string]pendingExec
	devs               map[string]int
	writeDirs          map[string]int
	touched            map[string]bool
	nets               map[netKey]int
	names              map[netKey]string // the host name the entry that allowed a destination names (namedDst)
	resolverLines      map[netKey]int    // the lines to a destination the engine named a query to the run's resolver
	probeSends         map[netKey]bool   // the UDP destinations on a route probe's port a datagram's own line names
	probeLines         map[netKey]int    // the lines to a destination the engine named a lookup's address probe
	tcpPorts           map[uint16]bool   // the ports the run reached over TCP (tcpOnPort)
	binds, listens     map[netKey]int    // the addresses its programs bound, and those they listened on (proposeListen)
	heardListeners     bool              // a bind or listen line, whatever came of it
	openNet            bool              // an enforced run connected where no rule allowed it: its rules left the network open
	reads              int
	refused            int
	nameCoverageRename bool
	moveArms           map[agent.NameMoveArm]bool // the arms the refused renames broke (agent.NameMoveArmOf)
	alternates         int
	failed             int
	misses             int
	unresolved         int
	runtime            int
	hookState          int
	hookExecs          int
	truncated          bool
	leak               *leakRule

	// pairs holds the lines before the one being added: a refused line that mirrors a refused action line is that
	// action again, and counts once, as drift and measure count it.
	pairs mirror.Pairs
}

// New is a Learner for one run.
func New(o Options) *Learner {
	return &Learner{
		opts:          o,
		execs:         map[string]*execStat{},
		pending:       map[string]pendingExec{},
		devs:          map[string]int{},
		writeDirs:     map[string]int{},
		moveArms:      map[agent.NameMoveArm]bool{},
		touched:       map[string]bool{},
		nets:          map[netKey]int{},
		names:         map[netKey]string{},
		resolverLines: map[netKey]int{},
		probeSends:    map[netKey]bool{},
		probeLines:    map[netKey]int{},
		binds:         map[netKey]int{},
		listens:       map[netKey]int{},
		leak:          newLeakRule(),
	}
}

// Add takes the run's next event. Events that say nothing about what the run did (gaps, model traffic, decisions)
// are ignored; one whose payload does not decode is an error, since a record this reader cannot read must not
// become a proposal that looks complete.
func (l *Learner) Add(e *record.Event) error {
	line := l.pairs.TakeLine(e)
	mirrored := line.Mirror
	switch e.Kind {
	case record.KindRunStart:
		if l.start != nil {
			return nil
		}
		var p record.RunStartPayload
		if err := e.DecodePayload(&p); err != nil {
			return fmt.Errorf("learn: run_start: %w", err)
		}
		l.start = &p
		l.run.id, l.run.agent, l.run.ts, l.run.mono = e.Run, e.Agent, e.TS, e.MonoNS
	case record.KindRunEnd:
		if l.end != nil {
			return nil
		}
		var p record.RunEndPayload
		if err := e.DecodePayload(&p); err != nil {
			return fmt.Errorf("learn: run_end: %w", err)
		}
		l.end, l.endTS, l.endMono = &p, e.TS, e.MonoNS
	case record.KindRefused:
		l.nameCoverageRename = l.nameCoverageRename || reason.BuiltInNameMove(e.Reason, e.Rule)
		if !mirrored {
			l.refused++
		}
		return l.leakAddRefused(e)
	case record.KindAsk:
		return l.leakAddAsk(e)
	case record.KindExec:
		if line.Tries >= 2 && e.Verdict == record.VerdictRefused {
			return nil // another folder of a program search: its first folder's refusal counts it
		}
		return l.addExec(e)
	case record.KindFS:
		return l.addFS(e)
	case record.KindNet:
		return l.addNet(e)
	}
	return nil
}

// notDone is whether the event says the action did not happen: refused, or held and not yet allowed.
func notDone(e *record.Event) bool {
	return e.Verdict == record.VerdictRefused || e.Verdict == record.VerdictAsk
}

func (l *Learner) addExec(e *record.Event) error {
	var p record.ExecPayload
	if err := e.DecodePayload(&p); err != nil {
		return fmt.Errorf("learn: exec at seq %d: %w", e.Seq, err)
	}
	switch {
	case notDone(e):
		l.refused++
		return nil
	case p.Errno != 0 || p.SyscallRet < 0:
		l.failed++
		return nil
	case p.Path == "":
		l.unresolved++
		return nil
	case agent.IsRuntimeRule(e.Rule) && strings.HasPrefix(e.Rule, "exec."+agent.HarnessHookGrant+"["):
		l.hookExecs++
		return nil
	}
	argv := strings.Join(p.Argv, "\x00")
	key := p.ExecID
	if key == "" {
		key = fmt.Sprint("pid:", e.PID)
	}
	if prev, ok := l.pending[key]; ok {
		if argv != "" && prev.argv == argv && path.Base(prev.paths[0]) == path.Base(p.Path) {
			// The same process asked for the same command line again: execvp walking PATH, one directory after
			// another (a directory listed twice is tried twice), where every attempt but one failed. The record of
			// a run with no kernel outcome (tier 1, record-only) shows each attempt as an exec, so only one of them
			// is a program that started: the chain is settled when it ends (commitChain). Only attempts at one file name are a
			// search: a wrapper that re-executes its target with the same argv (a makeWrapper script's exec -a) starts two
			// programs, and the target's file has another name (.gh-wrapped). A program that
			// re-executes itself with its own command line is the one case this reads wrongly, and it loses a
			// count, never a path that exists.
			l.misses++
			if len(prev.paths) < maxChain {
				prev.paths = append(prev.paths, p.Path)
				prev.rules = append(prev.rules, e.Rule)
			} else {
				prev.paths[len(prev.paths)-1] = p.Path
				prev.rules[len(prev.rules)-1] = e.Rule
			}
			l.pending[key] = prev
			return nil
		}
		l.commitChain(prev)
	}
	if len(l.pending) >= maxDistinct {
		l.flushExecs()
	}
	argv0 := ""
	if len(p.Argv) > 0 {
		argv0 = p.Argv[0]
	}
	l.pending[key] = pendingExec{paths: []string{p.Path}, rules: []string{e.Rule}, argv: argv, argv0: argv0, seq: e.Seq}
	return nil
}

// maxChain bounds the attempts of one PATH search the learner keeps: a PATH of more directories than this keeps its
// first maxChain-1 and its last.
const maxChain = 64

// commitChain settles one process's run of identical command lines: the attempt that started a program is the one
// whose path is a program on this machine (Options.Executable), not under /proc. execvp stops at the first attempt
// that succeeds, so a search has one; the record's order alone cannot say which, because a record taken by an
// older supervisor could hold a later attempt before an earlier one, and the last attempt was then a miss
// (/usr/sbin/bash after the /usr/bin/bash that ran). Where several qualify (an attempt refused for another reason,
// a noexec mount) the last of them is taken, and where none does, the last attempt, which proposeExecs then leaves
// out as a path that does not exist.
func (l *Learner) commitChain(pe pendingExec) {
	at := len(pe.paths) - 1
	if len(pe.paths) > 1 {
		for i := len(pe.paths) - 1; i >= 0; i-- {
			if c := pe.paths[i]; !isProc(c) && l.executable(c) {
				at = i
				break
			}
		}
	}
	l.commitExec(pe.paths[at], pe.seq, pe.argv0, pe.rules[at])
}

// executable is Options.Executable, or the real file system's answer.
func (l *Learner) executable(p string) bool {
	if l.opts.Executable != nil {
		return l.opts.Executable(p)
	}
	return executable(p)
}

// isProc is whether an exec path is a /proc path, or reaches one through its links: compile refuses such an entry
// (exec-proc), since /proc/self/exe names the executable of whichever process opens it.
func isProc(p string) bool {
	if !path.IsAbs(p) {
		return false
	}
	_, ok := config.ThroughProc(p)
	return ok
}

// execStat is one program the run started: how many times, and the line of its first start.
type execStat struct {
	n   int
	seq uint64
	// argv0 and rule are the first line's: how the program was named when it was started, and the entry that admitted it
	// (execNames reads them).
	argv0, rule string
	// argv0s are the distinct names the program was started under, at most maxStartNames: GNU's one coreutils file runs
	// the program argv[0] names (ADR 0174 D18), so each is a program of its own there.
	argv0s []string
}

// maxStartNames bounds execStat.argv0s.
const maxStartNames = 64

// pendingExec is the last run of identical command lines a process made: every attempt's path in record order, of
// which a PATH search started one program (commitChain), and the line of the first.
type pendingExec struct {
	paths []string
	// rules is the rule of each attempt, in step with paths; argv0 is how the process named its program.
	rules []string
	argv  string
	argv0 string
	seq   uint64
}

func (l *Learner) commitExec(path string, seq uint64, argv0, rule string) {
	st := l.execs[path]
	if st == nil {
		if len(l.execs) >= maxDistinct {
			l.truncated = true
			return
		}
		st = &execStat{seq: seq, argv0: argv0, rule: rule}
		l.execs[path] = st
	}
	st.n++
	if !slices.Contains(st.argv0s, argv0) && len(st.argv0s) < maxStartNames {
		st.argv0s = append(st.argv0s, argv0)
	}
	if seq < st.seq {
		st.seq, st.argv0, st.rule = seq, argv0, rule
	}
}

// flushExecs commits every exec still pending: the process made no later exec that could say it failed.
func (l *Learner) flushExecs() {
	for k, pe := range l.pending {
		l.commitChain(pe)
		delete(l.pending, k)
	}
}

func (l *Learner) addNet(e *record.Event) error {
	var p record.NetPayload
	if err := e.DecodePayload(&p); err != nil {
		return fmt.Errorf("learn: net at seq %d: %w", e.Seq, err)
	}
	l.leakAddNet(e, &p)
	switch {
	case p.Op == "http_request":
		return nil // the forwarder's request policy, not a connection of the run's own
	case p.Op == "accept":
		return nil // a connection someone else made
	case isListenerOp(p.Op):
		l.addListener(e, &p)
		return nil
	case notDone(e):
		l.refused++
		return nil
	}
	l.openNet = l.openNet || e.Verdict == record.VerdictAllow && e.Rule == agent.UnmatchedRule
	k := netKey{p.Proto, p.Dst}
	l.bumpNet(k)
	if name := namedDst(e.Rule, p.Host); name != "" && l.names[k] == "" && len(l.names) < maxDistinct {
		l.names[k] = name
	}
	if _, kept := l.nets[k]; kept && e.Rule == syslookup.ResolverRule {
		l.resolverLines[k]++
	}
	if _, kept := l.nets[k]; kept && p.Op == record.NetOpSend && isRouteProbe(k) {
		l.probeSends[k] = true // a probe never sends
	}
	if _, kept := l.nets[k]; kept && e.Rule == syslookup.LookupProbeRule {
		l.probeLines[k]++
	}
	return nil
}

// machineResolver is whether the engine named every line to k a query to a resolver the run has (net.resolver): the
// machine's resolver, which tego allows itself in every tier (SEMANTICS §5) and which has no host name. Port 53 of
// an address the engine did not name so on some line is a connect like any other (syslookup.Resolver).
func (l *Learner) machineResolver(k netKey) bool {
	if ap, ok := destAddr(k); !ok || ap.Port() != 53 {
		return false // the engine writes net.resolver on port 53 only (decide.IsResolver)
	}
	n := l.resolverLines[k]
	return n > 0 && n == l.nets[k]
}

// namedDst is the host name a connect's line holds when a net.allow entry that names a host allowed it: the record
// then knows a name for the address, the one the contract's author wrote and the run's lookup of it returned this
// address for, and the proposal writes that name rather than an address of the day. A watched run's line has none
// (the record holds the address a program connected to, never the name it looked up); nor has one a literal address
// entry, the resolver or a grant the runtime made allowed.
func namedDst(rule, host string) string {
	if !strings.HasPrefix(rule, "net[") || !agent.HostFiltered(host) || !plain(host) {
		return ""
	}
	return host
}

// Open flags (Linux, asm-generic and x86-64): the access mode, and the two bits that make a read-only open
// change a file.
const (
	oAccMode = 0o3
	oCreat   = 0o100
	oTrunc   = 0o1000
)

func (l *Learner) addFS(e *record.Event) error {
	var p record.FSPayload
	if err := e.DecodePayload(&p); err != nil {
		return fmt.Errorf("learn: fs at seq %d: %w", e.Seq, err)
	}
	l.leakAddFS(e, &p)
	n := max(1, p.Count)
	switch {
	case notDone(e):
		if reason.BuiltInNameMove(e.Reason, e.Rule) {
			l.nameCoverageRename = true
			if p.Op == record.FSRename {
				l.moveArms[agent.NameMoveArmOf(e.Rule, p.Path, p.Path2)] = true
			}
		}
		l.refused++
		return nil
	case p.AlternateFor != "":
		l.alternates++
		return nil
	case p.Errno != 0:
		l.failed++
		return nil
	case !path.IsAbs(p.Path):
		l.unresolved++
		return nil
	case agent.IsRuntimeRule(e.Rule) && strings.HasPrefix(e.Rule, "fs."+agent.HarnessStateGrant+"["):
		l.hookState += n
		return nil
	case agent.IsRuntimeRule(e.Rule):
		l.runtime += n
		return nil
	case e.Rule == agent.BuiltinStandardDevices:
		return nil // every contract grants the standard data devices (ADR 0158): an allowed open of one needs no entry
	}
	file := path.Clean(p.Path)
	if p.Op == record.FSOpen && slices.Contains(writtenDevices, file) {
		l.devs[file] += n // a device opened for any access: tego needs the grant to open it for writing
		return nil
	}
	if p.Op == record.FSOpen && p.Flags&(oAccMode|oCreat|oTrunc) == 0 {
		l.reads += n
		return nil
	}
	// Every other operation changes the file system, and each names the directory it needs to write in.
	switch p.Op {
	case record.FSMkdir:
		// The directory made: tego creates a missing fs.write directory itself, so granting it is enough,
		// where granting its parent would widen the entry to everything beside it.
		l.dir(file, 1)
		l.touch(file)
	case record.FSRename, record.FSLink:
		l.dir(path.Dir(file), 1)
		l.touch(file)
		if path.IsAbs(p.Path2) {
			to := path.Clean(p.Path2)
			l.dir(path.Dir(to), 1)
			l.touch(to)
		}
	default:
		// open for writing, unlink, symlink (its path is the link made; path2 is only what it points at), chmod,
		// chown, truncate, xattr.
		l.dir(path.Dir(file), 1)
		l.touch(file)
	}
	return nil
}

func (l *Learner) dir(d string, n int) {
	l.bump(l.writeDirs, d, n)
}

func (l *Learner) touch(p string) {
	if len(l.touched) < maxDistinct {
		l.touched[p] = true
	} else {
		l.truncated = true
	}
}

func (l *Learner) bump(m map[string]int, k string, n int) {
	if _, ok := m[k]; !ok && len(m) >= maxDistinct {
		l.truncated = true
		return
	}
	m[k] += n
}

func (l *Learner) bumpNet(k netKey) {
	if _, ok := l.nets[k]; !ok && len(l.nets) >= maxDistinct {
		l.truncated = true
		return
	}
	l.nets[k]++
}

// stateConflict is why d may not be an fs.write entry, or "": it is, is inside or holds one of tego's own
// directories.
func (l *Learner) stateConflict(d string) string {
	for _, s := range l.opts.StateDirs {
		s = path.Clean(s)
		switch {
		case !path.IsAbs(s):
		case subpath.Within(d, s):
			return "inside tego's own state directory " + s
		case subpath.Within(s, d):
			return "it holds tego's own state directory " + s
		}
	}
	return ""
}

// plain is whether s can be written into the contract as it is: valid UTF-8 with nothing a terminal or a person
// reading the file could be misled by (record.Printable would escape it), and no pattern character, since a
// contract path is matched as a name and an entry with one would not mean the file seen. U+FFFD is refused too: the
// record is JSON, which cannot hold a byte that is not UTF-8, so the replacement character stands for a name that
// was not valid and is gone, and an entry made of it would name nothing.
func plain(s string) bool {
	return s != "" && record.Printable(s) == s && !strings.ContainsAny(s, "*?[\uFFFD")
}

// Proposal is what the events added so far say. Call it once the record is read: it settles the execs still pending,
// so an exec added after it is not compared with one added before.
func (l *Learner) Proposal() (*Proposal, error) {
	if l.start == nil {
		return nil, ErrNoRunStart
	}
	l.flushExecs()
	first := l.firstExec()
	ws, noWorkspace := l.opts.Workspace, ""
	if ws != "" && (!path.IsAbs(ws) || path.Clean(ws) == "/") {
		if path.IsAbs(ws) {
			return nil, errors.New("a workspace of / is every directory: name the directory the agent works in")
		}
		return nil, fmt.Errorf("the workspace %q is not an absolute path", ws)
	}
	if ws == "" {
		switch cwd := l.start.Cwd; {
		case cwd == "" || !path.IsAbs(cwd):
			noWorkspace = "the record names no working directory"
		case path.Clean(cwd) == "/":
			noWorkspace = "the run's working directory was /, which is every directory"
		default:
			ws = cwd
		}
	}
	if ws != "" {
		ws = path.Clean(ws)
	}
	p := &Proposal{
		NameCoverageRename: l.nameCoverageRename,
		NameMoveTakesName:  l.moveArms[agent.NameMoveTakesName], NameMoveBeneath: l.moveArms[agent.NameMoveBeneath], NameMoveLeaves: l.moveArms[agent.NameMoveLeaves],
		NoWorkspace: noWorkspace,
		Run:         l.run.id, Agent: l.run.agent, Started: l.run.ts, Cwd: l.start.Cwd,
		Workspace: ws, Reads: l.reads, Refused: l.refused, Failed: l.failed, SearchMisses: l.misses, Unresolved: l.unresolved,
		Alternates: l.alternates, RuntimeGranted: l.runtime, HarnessStateGranted: l.hookState, HarnessHookGranted: l.hookExecs, Truncated: l.truncated,
	}
	p.Name = contractName(l.run.agent)
	p.Command = append([]string(nil), l.start.Command...)
	if len(p.Command) == 0 {
		if first == "" {
			return nil, errors.New("the record holds neither the run's command nor a program it started")
		}
		p.Command = []string{first}
		p.CommandNote = "the run's whole command line was too long for the record; this is only the program it started"
	} else if slices.ContainsFunc(p.Command, func(w string) bool { return strings.TrimSpace(w) == "" }) {
		p.Command = p.Command[:1]
		p.CommandNote = "the run's command line had an empty word, which a contract cannot hold; this is only its program: add the words it needs"
	}
	p.proposeKeep()
	if l.end != nil {
		p.Ended, p.EndReason, p.ExitCode = true, l.end.Reason, l.end.ExitCode
		p.Ran = roundRan(l.ran())
		p.Limits = suggestLimits(l.end, l.ran())
	}
	l.proposeWrites(p, ws)
	l.proposeExecs(p, first)
	if err := l.proposeNet(p); err != nil {
		return nil, err
	}
	l.proposeListen(p)
	sortLeft(p.Left)
	p.Truncated = p.Truncated || l.leak.truncated
	return p, nil
}

// ran is how long the run lasted: on the monotonic clock, as tego measure says, since the wall clock can step during a
// run (NTP, a suspended laptop's correction) and the proposal then said "lasted -59m" or suggested a wall limit a day
// long. A ledger with no monotonic reading (E20) falls back on the wall clock.
func (l *Learner) ran() time.Duration {
	if l.run.mono > 0 && l.endMono > l.run.mono {
		return time.Duration(l.endMono - l.run.mono)
	}
	return l.endTS.Sub(l.run.ts)
}

// roundRan is how long the run lasted, for a person: to a tenth of a second, or to the hundredth under one second.
func roundRan(d time.Duration) time.Duration {
	if d < time.Second {
		return d.Round(10 * time.Millisecond)
	}
	return d.Round(100 * time.Millisecond)
}

// contractName is the contract name for the agent's: "learned-" and the agent name without a "watch-" prefix,
// within the schema's [a-z0-9-]{1,40}.
func contractName(agentName string) string {
	n := "learned-" + strings.TrimPrefix(agentName, "watch-")
	if len(n) > 40 {
		n = n[:40]
	}
	n = strings.TrimRight(n, "-")
	if _, err := identity.ParseAgentID(n); err != nil {
		return "learned"
	}
	return n
}

// proposeKeep decides env.keep: the sign-in variables of the agent the command's program is, as tego setup writes them
// for it. A program the agent table does not know gets none, and a wrapper that starts the agent (a shell, npx) is not
// looked through.
func (p *Proposal) proposeKeep() {
	program := path.Base(p.Command[0])
	if a := agentknow.ByProgram(program); a != nil {
		for _, e := range agentknow.SignIns(program) {
			p.Keep = append(p.Keep, Item{Value: e.Value, Note: e.Why})
		}
		if len(p.Keep) > 0 {
			p.KeepFor = a.Display
		}
	}
}

// proposeWrites decides fs.write: the directories under the workspace the run wrote in, collapsed to the
// outermost, and the devices it opened.
func (l *Learner) proposeWrites(p *Proposal, ws string) {
	var inside []string
	outside := map[string]int{}
	state := map[string]*Excluded{}
	for d, n := range l.writeDirs {
		switch why := l.stateConflict(d); {
		case why != "":
			ex := state[why]
			if ex == nil {
				ex = &Excluded{Section: "fs", What: "writes under " + dirName(d), Why: why}
				state[why] = ex
			}
			ex.Count += n
		case ws != "" && subpath.Within(d, ws):
			inside = append(inside, d)
		default:
			outside[d] = n
		}
	}
	keep := collapse(inside)
	if len(keep) > maxWriteDirs {
		keep, p.Collapsed = collapse(firstLevel(inside, ws)), "the first level under the workspace"
		if len(keep) > maxWriteDirs {
			keep, p.Collapsed = []string{ws}, "the workspace itself"
		}
	}
	counts := map[string]int{}
	for _, d := range inside {
		if k := owner(d, keep); k != "" {
			counts[k] += l.writeDirs[d]
		}
	}
	for _, k := range keep {
		if why := l.stateConflict(k); why != "" {
			// Merging made an entry that holds a state directory: dropped, not narrowed again.
			p.Left = append(p.Left, Excluded{Section: "fs", What: "writes under " + dirName(k), Why: why, Count: counts[k]})
			continue
		}
		if !plain(k) {
			p.Left = append(p.Left, Excluded{Section: "fs", What: "writes under " + dirName(k),
				Why: "the name is not a plain path (a control or pattern character in it)", Count: counts[k]})
			continue
		}
		p.Write = append(p.Write, Item{Value: dirName(k), Count: counts[k]})
	}
	for _, dev := range writtenDevices {
		if n := l.devs[dev]; n > 0 {
			p.Write = append(p.Write, Item{Value: dev, Count: n})
		}
	}
	for _, ex := range state {
		p.Left = append(p.Left, *ex)
	}
	if session := sessionFolder(outside); session != "" && l.projectTempFits(ws, p.Cwd, p.NoWorkspace) {
		p.TempFor = session
		p.Write = append(p.Write, Item{Value: tempFolder, Note: tempNote(session, len(p.Write) == 0)})
	}
	p.Left = append(p.Left, outsideLeft(outside, ws, p.NoWorkspace, p.TempFor != "")...)
}

// dirName is d as an fs.write entry: a directory, so with a trailing slash.
func dirName(d string) string {
	if d == "/" {
		return d
	}
	return d + "/"
}

// collapse drops every directory that has an ancestor in the set, and returns the rest sorted.
func collapse(dirs []string) []string {
	sorted := append([]string(nil), dirs...)
	sort.Strings(sorted)
	var out []string
	for _, d := range sorted {
		if owner(d, out) == "" { // out is sorted, as owner needs
			out = append(out, d)
		}
	}
	return out
}

// owner is the entry of set that is d or holds d, "" if none does.
func owner(d string, set []string) string {
	for a := d; ; a = path.Dir(a) {
		if i := sort.SearchStrings(set, a); i < len(set) && set[i] == a {
			return a
		}
		if a == "/" || a == "." {
			return ""
		}
	}
}

// firstLevel is each directory of dirs reduced to its first component under ws.
func firstLevel(dirs []string, ws string) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range dirs {
		r := d
		if d != ws {
			rest := strings.TrimPrefix(d, strings.TrimSuffix(ws, "/")+"/")
			first, _, _ := strings.Cut(rest, "/")
			r = path.Join(ws, first)
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// outsideLeft reports the writes outside the workspace: the outermost directories by how often they were written,
// the first maxOutside by name and the rest as one line.
func outsideLeft(outside map[string]int, ws, noWorkspace string, tempGiven bool) []Excluded {
	if len(outside) == 0 {
		return nil
	}
	dirs := make([]string, 0, len(outside))
	for d := range outside {
		dirs = append(dirs, d)
	}
	keep := collapse(dirs)
	counts := map[string]int{}
	for _, d := range dirs {
		counts[owner(d, keep)] += outside[d]
	}
	sort.Slice(keep, func(i, j int) bool {
		if counts[keep[i]] != counts[keep[j]] {
			return counts[keep[i]] > counts[keep[j]]
		}
		return keep[i] < keep[j]
	})
	why := "outside the workspace " + ws
	if ws == "" {
		why = "no workspace to allow writes under: " + noWorkspace + "; give --workspace"
	}
	var out []Excluded
	for i, d := range keep {
		if i == maxOutside {
			rest, n := 0, 0
			for _, r := range keep[i:] {
				rest++
				n += counts[r]
			}
			out = append(out, Excluded{Section: "fs", What: fmt.Sprintf("writes under %d more directories", rest), Why: why, Count: n})
			break
		}
		w := why
		if t := sharedTempWhy(d, tempGiven); t != "" {
			w = why + "; " + t
		}
		out = append(out, Excluded{Section: "fs", What: "writes under " + dirName(d), Why: w, Count: counts[d]})
	}
	return out
}

// sharedTempRoots are the folders every user may write (pkg/spec/agent's sharedWritable): a write entry for one of them
// admits every other program's files there.
var sharedTempRoots = []string{"/tmp", "/var/tmp", "/dev/shm"}

// tempFolder is the fs.write entry the proposal gives a run whose temporary files went to a session's folder, and
// tempVars the variables it points at it (ADR 0174 D15). The run makes the folder (agent.ProjectTempDir), and .tego
// above it when that is missing.
const tempFolder = "./.tego/tmp/"

var tempVars = []string{"TMPDIR", "TMP", "TEMP", "TEMPDIR"}

// sessionName is whether the folder name first, directly under a shared temporary root, is one a shell or a build makes for a
// single session. The rule: a name that begins nix-shell or nix-build (Nix's own: nix-shell.jwKfXm, nix-shell-1234-0,
// nix-build-hello.drv-0), or one that ends, after the last dot, dash or underscore, in a random part of mktemp's kind: six or
// more letters and digits that hold a digit, or an upper-case letter after the first character beside a lower-case one
// (tmp.Xy3kQ9aB, systemd-private-<hex>-foo.service-AbC123). A word (newroot, Backup), a user's folder (codex-daemon-1000)
// and a fixed name (pytest-of-tego) are not.
func sessionName(first string) bool {
	if strings.HasPrefix(first, "nix-shell") || strings.HasPrefix(first, "nix-build") {
		return true
	}
	i := strings.LastIndexAny(first, "._-")
	if i < 0 {
		return false
	}
	tok := first[i+1:]
	if len(tok) < 6 {
		return false
	}
	var digit, upperLater, lower bool
	for j, r := range tok {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'A' && r <= 'Z':
			upperLater = upperLater || j > 0
		case r >= 'a' && r <= 'z':
			lower = true
		default:
			return false
		}
	}
	return digit || (upperLater && lower)
}

// sharedTempWhy is what a reason for a write outside the workspace adds when d is in a folder every user can write: why an entry
// is not the cure, and, for a folder named as a session's own, what the proposal did (tempGiven) or what to do by hand.
// "" for any other folder. The record holds the folder the run wrote in, not the variable that named it (TMPDIR, TEMP,
// NIX_BUILD_TOP: a run's start line holds no environment's names), so learn cannot say that a program chose it as its
// temporary folder, only what to do if one did.
func sharedTempWhy(d string, tempGiven bool) string {
	for _, root := range sharedTempRoots {
		if d != root && !strings.HasPrefix(d, root+"/") {
			continue
		}
		why := "it is in " + root + ", which every user can write, so an entry for it would let the agent write over other programs' files there too"
		first, _, _ := strings.Cut(strings.TrimPrefix(d, root+"/"), "/")
		switch {
		case !sessionName(first):
			return why
		case tempGiven:
			return why + ". The name is one a shell or a build makes for a single session, so the next run's folder is another one. " +
				"The proposal gives the run " + tempFolder + " in its place: the fs.write entry above and TMPDIR, TMP, TEMP and TEMPDIR in env.set"
		}
		return why + ". The name is one a shell or a build makes for a single session, so the next run's folder is another one. " +
			"If a program chose it as its temporary folder (TMPDIR, TEMP or NIX_BUILD_TOP), give it a folder inside the project: " +
			"add the entry `" + tempFolder + "` to the fs.write list above (tego makes it, and .tego above it), and set TMPDIR, TMP, TEMP and TEMPDIR in the contract's env.set to " + tempValue
	}
	return ""
}

// tempValue is what the four variables are set to: the run's working directory and the folder, an absolute path once
// the run expands it (Nix requires one).
const tempValue = `"${TEGO_PROJECT_DIR}/.tego/tmp"`

// sessionFolder is the session folder under a shared temporary root that the most writes went to (the name a shell or
// a build makes for one session, sessionName), as /tmp/nix-shell.jwKfXm, or "" when no write went to one.
func sessionFolder(outside map[string]int) string {
	counts := map[string]int{}
	for d, n := range outside {
		for _, root := range sharedTempRoots {
			rest, ok := strings.CutPrefix(d, root+"/")
			if !ok {
				continue
			}
			if first, _, _ := strings.Cut(rest, "/"); sessionName(first) {
				counts[root+"/"+first] += n
			}
		}
	}
	best := ""
	for f, n := range counts {
		if best == "" || n > counts[best] || n == counts[best] && f < best {
			best = f
		}
	}
	return best
}

// underSharedTempRoot reports whether d is a shared temporary root or lies beneath one.
func underSharedTempRoot(d string) bool {
	return slices.ContainsFunc(sharedTempRoots, func(root string) bool { return subpath.Within(d, root) })
}

// projectTempFits reports whether the run's temporary folder can be proposed: the proposal has a workspace, and the run's
// working directory, where ./.tego/tmp/ is made, lies inside it, away from the shared temporary roots (a folder there
// is another user's to meddle with: the entry would be a write entry under /tmp by the way of the working directory),
// and not among tego's own state directories.
func (l *Learner) projectTempFits(ws, cwd, noWorkspace string) bool {
	if ws == "" || noWorkspace != "" || cwd == "" || !path.IsAbs(cwd) {
		return false
	}
	cwd = path.Clean(cwd)
	return subpath.Within(cwd, ws) && !underSharedTempRoot(cwd) && !underSharedTempRoot(ws) &&
		l.stateConflict(path.Join(cwd, ".tego", "tmp")) == ""
}

// tempNote is the remark on the entry tempFolder: why it is there, what it lets the agent write, and what it costs.
func tempNote(session string, only bool) string {
	note := "a folder for temporary files in place of " + session + "/, which is new every session; tego makes it, and .tego above it, as the agent when it is missing, with a .gitignore of * inside"
	if only {
		note += "; it is the only place in the project this entry lets the agent write"
	}
	return note + ". It keeps what programs leave in it between runs and grows until you empty it, its files count toward the 50000 entries " +
		"tego reads for .env files, and a socket made in it has a path of at most 107 bytes to fit"
}

// ownPrograms are the programs the contract's command already admits: the run's first and the grant of its command line.
func (l *Learner) ownPrograms() []string {
	var out []string
	if f := l.firstExec(); f != "" {
		out = append(out, f)
	}
	if g := l.start.RunCommandGrant; g != "" && l.execs[g] != nil && !slices.Contains(out, g) {
		out = append(out, g)
	}
	return out
}

// firstExec is the program the run started first: the agent itself, which the contract's command already admits.
func (l *Learner) firstExec() string {
	first, at := "", uint64(0)
	for p, st := range l.execs {
		if first == "" || st.seq < at {
			first, at = p, st.seq
		}
	}
	return first
}

// topologyTools are the programs that set up a mount or user namespace, which tiers 1 and 2 refuse (the list compile
// warns by, pkg/spec/agent's, kept in step by hand). Proposing one would propose a program that fails in the run.
var topologyTools = map[string]bool{"bwrap": true, "podman": true, "buildah": true, "unshare": true, "runc": true, "crun": true}

// proposeExecs decides exec.allow: every distinct program the run started, except the agent's own first one, which
// the contract's command already admits.
func (l *Learner) proposeExecs(p *Proposal, first string) {
	own := map[string]bool{first: true}
	if l.start.RunCommandGrant != "" {
		own[l.start.RunCommandGrant] = true
	}
	paths := make([]string, 0, len(l.execs))
	for e := range l.execs {
		paths = append(paths, e)
	}
	sort.Strings(paths)
	var keep []string
	for _, e := range paths {
		switch {
		case own[e]:
		case topologyTools[path.Base(e)]:
			p.Left = append(p.Left, Excluded{Section: "exec", What: e, Count: l.execs[e].n,
				Why: "it sets up a mount namespace, which a Landlock domain refuses, so it would fail inside the run: an agent's own sandbox (bubblewrap) probes it at start-up, and is better turned off in the agent when tego enforces the contract"})
		case !path.IsAbs(e) || !plain(e):
			p.Left = append(p.Left, Excluded{Section: "exec", What: e,
				Why: "not an absolute plain path (a relative name, or a control or pattern character in it)", Count: l.execs[e].n})
		case isProc(e):
			p.Left = append(p.Left, Excluded{Section: "exec", What: e, Count: l.execs[e].n,
				Why: "a /proc path names the executable of whichever process opens it (tego rules check refuses it, exec-proc): a program that re-executes itself this way is already admitted by its own entry"})
		case l.touched[e]:
			p.Left = append(p.Left, Excluded{Section: "exec", What: e, Count: l.execs[e].n,
				Why: "the run wrote this file itself, then started it: a run under rules cannot start a file it wrote (it is refused as written by the agent, at every tier), and an entry for it fails to compile on a tree where the file is not yet built; so it is not proposed. Build it before the run and name its path in exec.allow yourself, or build outside the contract"})
		case !l.executable(e):
			p.Left = append(p.Left, Excluded{Section: "exec", What: e, Count: l.execs[e].n,
				Why: "not a program on this machine now (tego rules check would refuse it, path-missing): a PATH search's miss, or a file the run removed"})
		default:
			keep = append(keep, e)
		}
	}
	if dirs, why, ok := l.execNamesWhy(); ok {
		var left []Excluded
		p.Exec, p.ExecNote, left = l.execNames(keep, dirs)
		p.Left = append(p.Left, left...)
		if len(p.Exec) == 0 {
			p.Exec = nil
		}
		return
	} else {
		p.ExecNote = why
	}
	for _, e := range keep {
		p.Exec = append(p.Exec, Item{Value: path.Clean(e), Count: l.execs[e].n})
	}
}

// proposeNet decides net.allow from the connections the run made. Its errors are a HostError, a name of
// Options.Hosts that the proposal cannot write, and Options.Hosts given with LeaveLeaksToCaller.
func (l *Learner) proposeNet(p *Proposal) error {
	var held map[netKey]*Leak
	l.tcpPorts = nil // made again from the lines added so far
	if !l.opts.LeaveLeaksToCaller {
		p.LeakChecked = true
		p.Leaks, p.LeakSecrets = l.leak.judge()
		p.Here, p.HereSecrets = l.leak.nextTo(syslookup.LocalSocket)
		held = l.leak.held(p.Leaks)
	}
	keys := make([]netKey, 0, len(l.nets))
	for k := range l.nets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := protoRank(keys[i].proto), protoRank(keys[j].proto); a != b {
			return a < b
		}
		return keys[i].dst < keys[j].dst
	})
	// Names first, then the withhold: an entry a name made is withheld like the address it replaced, and a name
	// whose answer holds a withheld address is refused outright (nameHosts).
	byHost, err := l.nameHosts(p, keys, held)
	if err != nil {
		return err
	}
	probes, probed, probePorts := 0, map[netip.Addr]bool{}, []uint16(nil)
	at, withheld := map[string]int{}, map[string]bool{}
	resolverCount := map[string]int{}
	hosts := map[string]*hostEntry{}
	_, picked := l.ipListeners()
	own, ownPorts := 0, []uint16(nil)
	for _, k := range keys {
		n := l.nets[k]
		entry, note, left := l.classify(k)
		switch {
		case ownOnPickedPort(picked, k):
			// One line for all of them: a test suite starts a server for each test.
			ap, _ := destAddr(k)
			own, ownPorts = own+n, append(ownPorts, ap.Port())
		case left != nil && left.Why == routeProbeWhy:
			// One line for all of them: a musl program makes one per address of every lookup, eight in one Codex start.
			probes += n
			if ap, ok := destAddr(k); ok {
				probed[ap.Addr()] = true
				probePorts = append(probePorts, ap.Port())
			}
		case left != nil:
			left.Section, left.Count = "net", n
			p.Left = append(p.Left, *left)
		case entry != "" && l.machineResolver(k):
			// The engine named every line to it a query to the run's resolver (net.resolver), which it allows before
			// any entry in every tier (decide.EvaluateIn, SEMANTICS §5): the run's next lookups need no entry, and an
			// address kept here would outlive the network it was the resolver of. Port 53 of an address with any other
			// line is proposed below like any connect. keepResolvers puts it back when no other TCP or UDP entry stays.
			// Two spellings of one resolver (an IPv4-mapped one) are one entry.
			if _, seen := resolverCount[entry]; !seen {
				p.resolvers = append(p.resolvers, entry)
			}
			resolverCount[entry] += n
		case entry != "":
			type candidate struct{ entry, note string }
			var cands []candidate
			if name := l.names[k]; name != "" {
				cands = append(cands, candidate{named(k, name), nameNote})
			}
			for _, h := range byHost[k] {
				e := named(k, h.Host)
				he := hosts[e]
				if he == nil {
					he = &hostEntry{answer: p.namedAnswer(h.Host, h.Port)}
					hosts[e] = he
				}
				if ap, ok := destAddr(k); ok && !slices.Contains(he.covered, ap.Addr()) {
					he.covered = append(he.covered, ap.Addr())
				}
				he.probe = he.probe || (k.proto == "udp" && note != "")
				if !slices.ContainsFunc(cands, func(c candidate) bool { return c.entry == e }) { // a name given twice, or the record's own
					cands = append(cands, candidate{e, ""})
				}
			}
			if len(cands) == 0 {
				cands = []candidate{{entry, note}}
			}
			for _, c := range cands {
				if _, err := agent.ParseEndpoint(c.entry); err != nil {
					p.Left = append(p.Left, Excluded{Section: "net", What: c.entry, Why: "tego would not accept it: " + err.Error(), Count: n})
					continue
				}
				if p.withhold(held, k, c.entry, n) {
					withheld[c.entry] = true
					continue
				}
				if i, ok := at[c.entry]; ok { // another address of the same name
					p.Net[i].Count += n
					continue
				}
				at[c.entry] = len(p.Net)
				p.Net = append(p.Net, Item{Value: c.entry, Count: n, Note: c.note})
			}
		}
	}
	// A name one of whose addresses the leak rule withheld is withheld whole: it would admit that address again.
	p.Net = slices.DeleteFunc(p.Net, func(it Item) bool { return withheld[it.Value] })
	p.keepResolvers(resolverCount)
	for i, it := range p.Net {
		if he := hosts[it.Value]; he != nil {
			p.Net[i].Note = he.note()
		}
	}
	if own > 0 {
		slices.Sort(ownPorts)
		ownPorts = slices.Compact(ownPorts)
		what := "the run's own server on " + portList(ownPorts)
		if len(ownPorts) > maxPorts {
			what = fmt.Sprintf("the run's own servers on %d ports", len(ownPorts))
		}
		p.Left = append(p.Left, Excluded{Section: "net", What: what, Why: ownPortWhy, Count: own})
	}
	if probes > 0 {
		slices.Sort(probePorts)
		p.Left = append(p.Left, Excluded{Section: "net", What: fmt.Sprintf("udp %s of %d addresses", portList(slices.Compact(probePorts)), len(probed)),
			Why: routeProbeWhy, Count: probes})
	}
	return nil
}

// ownPortWhy says why a connection to the run's own server on a port the system picked is not proposed.
const ownPortWhy = "the system picked the port, and the next run gets another one, which no entry here would name: write own_servers: true under net: if the run has to reach it, or give the server a fixed port"

// resolverKeptNote is the note of a machine's resolver entry keepResolvers kept.
const resolverKeptNote = "the machine's resolver when this run was recorded; kept as the only TCP or UDP entry:" +
	" with none, the Landlock rules of an older Tego may refuse a lookup the run sends over UDP from Linux 7.2"

// keepResolvers settles the machine's resolver entries proposeNet left out (count is the lines of each). One that
// net.allow holds anyway, from an address with another line, is no longer left out. When net.allow holds no other TCP
// or UDP entry, they are kept, for a Tego from before 2026-12-24, whose Landlock layer grants port 53 only beside a TCP
// or UDP entry; this one grants it wherever the run has its resolver (enforce-landlock R6, ADR 0179). A
// lookup the decision allows as net.resolver over TCP, or on a UDP socket it connects, is made by the supervisor on a
// duplicate of the socket, outside the run's Landlock domain (supervisor handleConnect, R7), so no ABI refuses it;
// guests at ABI 4 (Ubuntu 24.04) and ABI 6 (AlmaLinux 9.8) looked names up over TCP and UDP with an empty net.allow. An
// addressed UDP send the decision allows is continued, and the kernel checks it in the run's own domain: from ABI 10
// (Linux 7.2), which handles UDP, that older layer refuses it with no port 53 rule. The entry is kept for it.
func (p *Proposal) keepResolvers(count map[string]int) {
	p.resolvers = slices.DeleteFunc(p.resolvers, func(r string) bool {
		return slices.ContainsFunc(p.Net, func(it Item) bool { return it.Value == r })
	})
	if len(p.resolvers) == 0 {
		return
	}
	for _, it := range p.Net {
		if e, err := agent.ParseEndpoint(it.Value); err == nil && agent.IsIPProtocol(e.Proto) {
			return
		}
	}
	// Every entry left is a unix socket's, so the resolvers go first, in proposeNet's order (protoRank).
	p.resolversKept = map[string]bool{}
	kept := make([]Item, 0, len(p.resolvers))
	for _, r := range p.resolvers {
		kept = append(kept, Item{Value: r, Count: count[r], Note: resolverKeptNote})
		p.resolversKept[r] = true
	}
	p.Net, p.resolvers = append(kept, p.Net...), nil
}

// namedAnswer is the answer p.Named holds for the name host given with port.
func (p *Proposal) namedAnswer(host string, port int) []netip.Addr {
	for _, n := range p.Named {
		if n.Host == host && n.Port == port {
			return n.Answer
		}
	}
	return nil
}

// named is the entry for destination k by the host name the record holds for it: the address's protocol and port.
func named(k netKey, name string) string {
	ap, err := netip.ParseAddrPort(k.dst)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s://%s:%d", k.proto, name, ap.Port())
}

func protoRank(proto string) int {
	switch proto {
	case "tcp":
		return 0
	case "udp":
		return 1
	case "unix":
		return 2
	}
	return 3
}

// classify decides one observed destination: an entry to allow (with a remark), or something left out and why. It
// returns neither when the destination needs no entry.
func (l *Learner) classify(k netKey) (entry, note string, left *Excluded) {
	switch k.proto {
	case "tcp", "udp":
		ap, err := netip.ParseAddrPort(k.dst)
		if err != nil {
			if k.proto == "udp" && k.dst == "unspec" {
				return "", "", nil // a datagram socket disconnecting: no destination, so nothing to allow
			}
			return "", "", &Excluded{What: k.proto + " " + k.dst, Why: "not an address and port"}
		}
		addr := ap.Addr().Unmap().WithZone("")
		ap = netip.AddrPortFrom(addr, ap.Port())
		if ap.Port() == 53 && addr.IsLoopback() {
			// SEMANTICS §2 (UDP): the resolver in /etc/resolv.conf is allowed on port 53 in every tier.
			return "", "", nil
		}
		if isRouteProbe(k) && !l.probeSends[k] || l.probeLines[k] > 0 && l.probeLines[k] == l.nets[k] {
			return "", "", &Excluded{What: k.proto + " " + ap.String(), Why: routeProbeWhy}
		}
		if ap.Port() == 0 {
			return "", "", &Excluded{What: k.proto + " " + ap.String(), Why: "port 0 names no service"}
		}
		switch {
		case k.proto != "udp":
		case l.nets[netKey{"tcp", k.dst}] > 0:
			note = "possibly the C library's address-sorting probe, a UDP connect that sends nothing (glibc makes one to each address a lookup returns, on the service's port), which the record cannot tell from traffic: remove it unless the agent speaks UDP (QUIC) here"
		case l.tcpOnPort(ap.Port()):
			note = "possibly the C library's address-sorting probe of another address the same lookup returned (a UDP connect that sends nothing): then this run did not use it, and a later run may connect to it over TCP, which this file does not allow; allow the service by name instead"
		}
		return k.proto + "://" + ap.String(), note, nil
	case "unix":
		return l.classifyUnix(k.dst)
	case "raw":
		return "", "", &Excluded{What: "raw socket " + k.dst, Why: rawWhy(k.dst)}
	}
	return "", "", &Excluded{What: k.proto + " " + k.dst, Why: "not a TCP, UDP or unix connection"}
}

// tcpOnPort is whether the run connected over TCP to some address on port, from a set made once per proposal.
func (l *Learner) tcpOnPort(port uint16) bool {
	if l.tcpPorts == nil {
		l.tcpPorts = map[uint16]bool{}
		for k := range l.nets {
			if ap, err := netip.ParseAddrPort(k.dst); err == nil && k.proto == "tcp" {
				l.tcpPorts[ap.Port()] = true
			}
		}
	}
	return l.tcpPorts[port]
}

// isRouteProbe is whether k is a UDP connect to a port on which a name lookup connects a socket to each address it
// got, to learn the route and source address it would use (RFC 6724 destination address selection): 65535 is musl's, 9
// Go's, 0 glibc's when the caller names no service. Such a connect sends nothing. Codex is a static musl binary, and
// its record held eight such destinations in one start-up, so learn leaves these out rather than propose a grant the
// agent never used. The record does not show sends on a connected socket, so a program that really sends to such a port
// through one is added by hand; a datagram with a line of its own is no probe (probeSends).
func isRouteProbe(k netKey) bool {
	if k.proto != "udp" {
		return false
	}
	ap, err := netip.ParseAddrPort(k.dst)
	return err == nil && slices.Contains([]uint16{0, 9, 65535}, ap.Port())
}

// routeProbeWhy is why a route probe (isRouteProbe) is left out.
const routeProbeWhy = "a route probe: a name lookup connects a UDP socket to each address it got, to choose among them, and sends nothing; it needs no entry (add one by hand if a program really sends there)"

// portList names ports, given in ascending order: "port 9", "ports 0, 9 and 65535".
func portList(ports []uint16) string {
	words := make([]string, len(ports))
	for i, p := range ports {
		words[i] = fmt.Sprint(p)
	}
	if last := len(words) - 1; last > 0 {
		return "ports " + strings.Join(words[:last], ", ") + " and " + words[last]
	}
	return "port " + strings.Join(words, "")
}

// rawWhy names what a raw socket's family is: "family(16)" is the netlink family.
func rawWhy(dst string) string {
	switch dst {
	case "family(16)":
		return "a netlink socket (the kernel's routing and device interface): no net.allow entry names one, and a read-only route query needs none"
	case "family(17)":
		return "a packet socket (raw frames on an interface): no net.allow entry names one"
	}
	return "a raw socket: no net.allow entry names one"
}
