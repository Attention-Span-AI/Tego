// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/check/devnames"
	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/platform/startphase"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/registry"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/runtime/capture/uprobe"
	rtcgroup "github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/internal/runtime/enforce/cgroup"
	"github.com/attention-span-ai/tego/internal/runtime/limits"
	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/runstatus"
)

func init() { register(cmdRun) }

// cmdRun is `tego run <agent.yaml | name> [-v] [--tier T] [--record M] [--observe] [-- <cmd> [args]]` (R29); with no
// <cmd> it runs the contract's own command: (commandFor). A name is resolved in the registries.
// It owns the first step of a run — load the machine config, load and compile the contract, select
// the tier — and hands the rest to runtime.Run. Its exit code is the agent's own, or one of
// tego's (124, 125, 126, 127, 137, 143) as spec/identity/RUN-IDENTITY.md assigns them.
func cmdRun() Command {
	var (
		tier       string
		recordMode string
		observe    bool
		offline    bool
		verbose    bool
		noSummary  bool
		service    bool
		statusFile string
	)
	return Command{
		Name:         "run",
		CommandAfter: 1,
		Passthrough:  true,
		Supervises:   true,
		HoldsSecrets: true,
		Summary:      "run a command under a contract (opens a user scope when needed)",
		Usage:        "<agent.yaml | name> [--tier <t>] [--record <full|summary|off>] [--status-file <absolute-path>] [--no-summary] [--service] [--observe] [--offline] [-- <cmd> [args]]",
		Flags: func(fs *flag.FlagSet) {
			fs.StringVar(&tier, "tier", "", "pin the enforcement tier for this run ("+tierChoices()+")")
			fs.StringVar(&recordMode, "record", "", "override the contract's record mode (full|summary|off)")
			fs.StringVar(&statusFile, "status-file", "", "atomically write run teardown status in a fresh private directory")
			fs.BoolVar(&observe, "observe", false, "record only: no enforcement (never selected automatically)")
			fs.BoolVar(&offline, "offline", false, "an unresolvable host is a warning, not an error")
			fs.BoolVar(&verbose, "v", false, "print every compile note at the start, not only those that need you or mean less is enforced")
			fs.BoolVar(&verbose, "verbose", false, "same as -v")
			fs.BoolVar(&service, "service", false, "exit 143 after tego session stop, whatever ended the run in the end, so a service manager can suppress restart")
			fs.BoolVar(&noSummary, "no-summary", false, "print no summary when the agent exits (run id, tier, refusals, asks, files written, chain)")
		},
		// The agent owns stdout and stderr: they are passed to the child untouched, and tego's
		// own words go to the command's stderr writer.
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			// With no command after the contract the run execs the contract's own command:, which the
			// schema requires; only a missing contract is a usage error (R29).
			args := fs.Args()
			if len(args) < 1 || args[0] == "" {
				message(stderr, "", 0, 0, "tego run: <agent.yaml | name> [-- <command> [args]]", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			if len(args) > 1 && args[1] == "" {
				// An empty $AGENT after --: it reached the runtime as "invalid dependencies: no command", exit 125.
				message(stderr, "", 0, 0, "tego run: the command after the contract is an empty string; name a program, or give none to run the contract's command", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			if code := checkRunFlags(runOptions{tier: tier, record: recordMode, observe: observe, statusFile: statusFile}, stderr); code != identity.ExitOK {
				return code
			}
			if s, ok := agentForRun(fs, args); ok {
				return s.startHere(ctx, stdout, stderr)
			}
			if code, done := enterRunProject(args[0], stderr); done {
				return code
			}
			if code, done := rulesBeforeScope(runOptions{contract: args[0], command: args[1:], tier: tier, record: recordMode,
				observe: observe, offline: offline, verbose: verbose, service: service, statusFile: statusFile}, stderr); done {
				return code
			}
			if !service {
				if code, done := enterUserScope(ctx, stderr); done {
					return code
				}
			}
			return runRun(ctx, runOptions{
				contract: args[0], command: args[1:], tier: tier,
				record: recordMode, observe: observe, offline: offline, verbose: verbose, noSummary: noSummary, service: service, statusFile: statusFile,
			}, stderr)
		},
	}
}

// runOptions is what the flags and arguments resolved to.
type runOptions struct {
	// once holds the one probe of a run that probes while it compiles (autoSetForRun), for selectBackend to take; nil
	// for a path that has none (adopt, tests).
	once *probeOnce
	// cmd is the command the run path's own lines name ("tego watch: ..."); "" is tego run. tego watch and tego adopt
	// pass theirs, so a line names the command whose run path it is: the one the person typed, except under the guard
	// (tego agents --follow --adopt), whose adoptions' lines say tego adopt, as every other line of an adoption does.
	// It is passed down, not rewritten into the lines afterwards: watch's rewrite of every "tego run: " also changed
	// a path or a program's name that held the words, and would have missed a line written in two pieces.
	cmd string
	// contract is the contract's path, or an agent's name the registries resolve.
	contract string
	// registries is what the project's files called for before the agent ran (planRun), for the last line of a run of
	// saved rules (allowHint): a file the agent leaves there names nothing.
	registries []setup.Registry
	// generated says tego wrote the contract itself (watch's or adopt's with no --boundary): it is a path, and the
	// run records no contract_source, since no one named a file.
	generated bool
	// command is the command given after the contract, empty when none was: the run then execs the
	// contract's own command: (commandFor).
	command []string
	// given is command as the person gave it, kept when runRun puts the contract's own in its place: the end hint
	// repeats the command line as typed (runAgain).
	given   []string
	tier    string
	record  string
	observe bool
	offline bool
	// verbose prints every compile note at the start of the run, informational ones included (runNotices).
	verbose bool
	// resolver is a per-call compilation dependency; nil keeps the system resolver.
	resolver agent.Resolver
	// home is the home "~" and the built-in lists (deny_read's credentials, deny_write's startup files) compile
	// against; "" is the machine's, the invoking user's. An adoption passes its agent's owner's (prepareAdoption).
	home string
	// ownerUID is explicit during adoption, where the adopter and agent differ.
	ownerUID int
	ownerSet bool
	// adopted says the run governs a process already running (tego adopt, the guard): its environment is its own,
	// not this process's, and env: cannot change it, so compile is given no environment and checks no names for
	// secret-env.
	adopted bool
	// loaded is the contract already resolved and loaded (loadRunContract), which compileForRun compiles instead of
	// loading it again; nil loads it there. An adoption loads its boundary before it makes the owner's ~/.tego.
	loaded *loadedContract
	// watched says the run is tego watch's: its notice already says what is recorded and refused, so warnUnenforced
	// is not printed; a bounded watch still gets its --record off line (warnRecordOff).
	watched bool
	// noSummary turns off the end-of-run summary (runsummary.go): only the one line for a run that did not simply
	// exit is printed, as before the summary existed.
	noSummary  bool
	service    bool
	statusFile string
	// report, when set, is told the run's result once the run is over, with its end summary (nil with noSummary,
	// or for a run that never started), before the exit code is returned. A watched run's summary is printed by
	// report (watch's footer), not by the run path.
	report func(tegoruntime.Result, *endSummary)
	// noteWait, set by runRun, arms the note for a start that waits (startNote). The plan calls it before a probe of
	// its own; nil for a caller that plans without running (a test), which then arms no timer.
	noteWait func(backend.Tier)
}

// startOptions is what run_start records of the options tego run was given (record.RunStartPayload.StartOptions), or nil
// when the run is another command's, whose line a reader does not repeat. --status-file is left out: it names a new
// folder, which a second start cannot use. No option takes a secret; one that ever does must be left out here too.
func startOptions(o runOptions) *[]string {
	if o.cmd != "" {
		return nil
	}
	opts := []string{}
	if o.tier != "" {
		opts = append(opts, "--tier="+o.tier)
	}
	if o.record != "" {
		opts = append(opts, "--record="+o.record)
	}
	for _, f := range []struct {
		given bool
		flag  string
	}{
		{o.observe, "--observe"}, {o.offline, "--offline"}, {o.verbose, "--verbose"},
		{o.noSummary, "--no-summary"}, {o.service, "--service"},
	} {
		if f.given {
			opts = append(opts, f.flag)
		}
	}
	return &opts
}

// startNote is the one note for a start that waits (startupWait): armed before the run's first probe and ended by the
// run, on every return and before the agent has the terminal. Arming twice arms once; finishing twice is safe.
type startNote struct{ end func() }

func (n *startNote) arm(ctx context.Context, stderr io.Writer, cmd string, tier backend.Tier) {
	if n.end == nil {
		n.end = startupWait(ctx, stderr, cmd, tier)
	}
}

func (n *startNote) finish() {
	if n.end != nil {
		n.end()
	}
}

// cmdName is the command the run path's own lines name: o.cmd, or tego run.
func (o runOptions) cmdName() string {
	if o.cmd == "" {
		return "tego run"
	}
	return o.cmd
}

// runRun is the in-process body of run. Every failure before runtime.Run is exit 125 with a diagnostic code.
func runRun(ctx context.Context, o runOptions, stderr io.Writer) int {
	// The capture probes this run was the last to hold are removed once the run is over, off its path and with no
	// fanotify mark of this process left (uprobe.StartDetaches, ADR 0026 (7)).
	defer uprobe.StartDetaches()
	if code := checkRunFlags(o, stderr); code != identity.ExitOK {
		return code
	}
	var reserve descriptorReserve
	if !o.observe {
		reserve.holdFor(backend.Tier(o.tier)) // a pinned tier is known now; an auto one after selection
	}
	defer reserve.release()
	warnFlagsInEffect(o, stderr)
	// The note for a start that waits is armed once, before the run's first probe: the plan's own, when it takes one
	// (autoSetForRun calls o.noteWait), else the selection's, below.
	var note startNote
	defer note.finish()
	if !o.observe {
		o.noteWait = func(tier backend.Tier) { note.arm(ctx, stderr, o.cmdName(), tier) }
	}
	defer func() { o.once.sayNotes(stderr) }() // a run refused before its agent starts says them last
	p, code := planRun(ctx, &o, stderr)
	if p == nil {
		return code
	}
	if !o.observe {
		// A pinned tier is the one that prepares, whatever tier an auto table compiled to (--tier is applied at the
		// selection): a run pinned to landlock loads no root-tier program, and its wait must not say it does.
		waitTier := p.rt.Tier
		if t, what := tierPin(o.tier); what == "" && t != "" {
			waitTier = t
		}
		note.arm(ctx, stderr, o.cmdName(), waitTier)
	}
	// From here on rt is the table selectBackend returns, which names the tier the run got: the capture sources, the
	// kernel recorder and runtime.Run are all handed this one table.
	b, rt, rep, code := selectBackend(ctx, o, p.m, p.rt, stderr)
	if b == nil {
		return code
	}
	reserve.holdFor(b.Tier())
	return launchRun(ctx, o, p, selectedRun{b: b, rt: rt, rep: rep}, note.finish, stderr)
}

// selectedRun is the tier a run was given: the backend, the table it enforces and the report the choice came from.
type selectedRun struct {
	b   enforce.Backend
	rt  *agent.RuleTable
	rep *doctor.Report
}

// launchRun starts the agent on the selected tier and says how its run ended: it sweeps what an earlier run left,
// binds the capture sources, hands the runtime everything it needs and reports the end. finishWait ends the startup
// wait line once the agent has started.
func launchRun(ctx context.Context, o runOptions, p *plannedRun, sel selectedRun, finishWait func(), stderr io.Writer) int {
	m, b, rt := p.m, sel.b, sel.rt
	writeRunNotices(stderr, agent.ForTier(p.held, b.Tier()), o)
	o.once.sayNotes(stderr)
	writeNameNotice(ctx, stderr, o.cmdName(), m, rt, p.src)
	// R20: a crashed launcher's orphan is ended before this run competes with it; once per gc_interval gc's retention
	// pass runs too.
	sweepBeforeRun(ctx, m, o.cmdName(), stderr)
	retainBeforeRun(ctx, m, o.cmdName(), p.cds, stderr)
	status, code := openRunStatus(o, rt, stderr)
	if code != identity.ExitOK {
		return code
	}
	var writeStatus func(runstatus.Status) error
	if status != nil {
		defer func() { _ = status.Close() }() // the held output directory is released after the run
		writeStatus = status.Write
	}
	prices, priceGap := runPrices(m, rt, o.cmdName(), stderr)
	// p.rt is the table as compiled (selection builds a new one): its capture is what Compile resolved, before the run's
	// tier can lower it, and warnForwarderEnv speaks only where Compile kept a variable the forwarder then overrides.
	capture, code := bindCapture(o, m, rt, b, p.rt.Capture, stderr)
	if code != identity.ExitOK {
		return code
	}
	warnStdio(stderr, o.cmdName(), rt, p.stdio)
	started, askPending, stopNotice := askNoticesFor(rt, m, b.Tier(), o.cmdName(), stderr)
	defer stopNotice()
	quiet := quietRun(o, m, p.src, stderr)
	if o.cmd == "" { // tego run names its session; watch and adopt keep their lines
		started = sessionStarted(rt, stderr, quiet, started)
	}
	sigCh, quit, release := subscribeRunSignals(ctx)
	defer release()
	if interruptedBeforeStart(quit.context(ctx), o, stderr) {
		capture.stop()
		return identity.ExitLauncher
	}
	var early *earlySummary // the end summary's pass, begun with the run
	defer func() { early.stop() }()
	res, err := startRun(context.WithoutCancel(ctx), rt, o.command, tegoruntime.Deps{
		Config:       m,
		Enforce:      b,
		Build:        runBuild(),
		Stdio:        p.stdio,
		Signals:      sigCh,
		ContractYAML: p.yaml,
		AnchorPath:   p.anchor,
		ParentRun:    p.parent,
		Prices:       prices,
		PriceGap:     priceGap,
		Capture:      capture.sources,
		CaptureGaps:  capture.gaps,
		Extra:        capture.extra,
		// How the person learns an ask waits (ADR 0122): the answer line before the agent's first screen, and a
		// desktop notice per held request; both nil for a run that cannot ask or whose ask.notify turns them off.
		Started: startedHook(finishWait, func(s tegoruntime.StartedRun) error {
			early = beginSummary(ctx, m, p.anchor, s)
			if started == nil {
				return nil
			}
			return started(s)
		}),
		RunStatus:  writeStatus,
		AskPending: askPending,
		// The tier's own recorder cannot be built yet: its ring buffer is named by a hash the enforcement handle
		// computes during the run. The runtime calls this once it has one, and only for a tier that writes one.
		ObserveFactory: recorderFor(rt, ownLogger(m)),
		// Tego's own log, never the agent's stderr, which the child owns (OPERATIONS.md).
		Logger:           ownLogger(m),
		ContractSource:   p.src,              // the file the user named, which run_start records
		StartOptions:     startOptions(o),    // what a restart line repeats
		Harness:          harnessProvisioner, // ADR 0062
		OwnStateRestored: p.restored,         // recorded after run_start
		// ~/.tego, the config layer and tego.log: the run gives them back at its end, so a mode its agent took is not
		// left for the commands after it, which pass over a layer they cannot read.
		UserState:  userState(),
		StopNotice: stopKeyNotice(o, stderr),
		Warn:       startWarner(o, m, quiet, stderr),
	})
	if err != nil {
		return refuseStart(err, sel.rep, o, stderr)
	}
	// The end summary: after the agent's process tree is gone, from the run's own ledger and the record mode it ran
	// under. The same read of the record binds the receipt, which is kept in the run directory whether or not the
	// summary is printed (--no-summary silences the summary and nothing else; ADR 0159).
	kept := summarizeRunKeeping(ctx, stderr, m, p.anchor, res, rt.Record, true, early)
	if kept != nil {
		kept.mayWrite = devnames.MayWriteNo
		if rt.DevShellWritable {
			kept.mayWrite = devnames.MayWriteYes
		}
		if res.Reason == record.RunEndExit && res.ExitCode != 0 {
			kept.agentFailed, kept.envFiles = res.ExitCode, refusedEnvFiles(rt)
		}
	}
	keepReceipt(ctx, stderr, o.cmdName(), res, kept)
	var sum *endSummary
	if !o.noSummary {
		sum = kept
	}
	printRunEnd(o, rt, res, sum, quiet, stderr)
	if o.report != nil {
		o.report(res, sum)
	}
	return serviceExitCode(stderr, o.cmdName(), res, o.service)
}

// plannedRun is a run decided before the machine is asked for anything: the configuration, the compiled contract and
// what the caller put around it.
type plannedRun struct {
	m        *config.Machine
	cds      []config.Diagnostic // the configuration's own diagnostics, which the retention pass repeats
	restored []tegoruntime.ModeRestored
	rt       *agent.RuleTable
	held     []agent.Diagnostic // the compile findings that wait for the tier the run gets
	src      *record.ContractSource
	yaml     []byte // the contract as compiled, which the run directory keeps
	anchor   string
	parent   string // the run this one was started inside of, if any
	stdio    tegoruntime.Stdio
}

// planRun loads the machine, compiles the contract and makes every refusal that needs no tier: the contract's and
// the caller's own (preflight), and the chain anchor. It sets o.command to the command the run execs, and keeps the
// command as given in o.given. A nil plan is a refusal already printed, with its exit code.
func planRun(ctx context.Context, o *runOptions, stderr io.Writer) (*plannedRun, int) {
	o.once = &probeOnce{}
	if !o.generated {
		o.once.rules = o.contract
	}
	defer o.once.flushNotices()
	m, cds, restored, code := loadRunMachine(*o, stderr)
	if m == nil {
		return nil, code
	}
	rt, held, src, code := compileForRun(ctx, *o, m, stderr)
	if rt == nil {
		return nil, code
	}
	if code := refuseUnlaunchable(*o, rt, stderr); code != identity.ExitOK {
		return nil, code
	}
	o.given, o.command = o.command, commandFor(*o, rt)
	p := &plannedRun{m: m, cds: cds, restored: restored, rt: rt, held: held, src: src,
		parent: parentRunFrom(os.Getenv), stdio: tegoruntime.Stdio{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}}
	if code := preflightRun(*o, rt, tegoruntime.Deps{Config: m, Stdio: p.stdio, ParentRun: p.parent}, stderr); code != identity.ExitOK {
		return nil, code
	}
	// The probe an auto run takes comes after every refusal that needs no machine capability, the chain anchor's
	// included: nothing is loaded into the kernel for a run a cheap check refuses. The anchor's check makes ~/.tego and
	// an empty chain.log when they are missing, so a run the probe's recompile then refuses leaves them, as a run refused
	// for its tier at the selection always did.
	if p.anchor, code = probeChainAnchor(*o, m, stderr); code != identity.ExitOK {
		return nil, code
	}
	if code := refineForProbe(ctx, o, m, p, stderr); code != identity.ExitOK {
		return nil, code
	}
	rt = p.rt
	// The run directory keeps the contract as compiled, not as written: its sha256 is contract_hash and it needs no
	// profile to reload (contractCopy).
	var err error
	if p.yaml, err = contractCopy(rt); err != nil {
		message(stderr, o.contract, 0, 0, o.cmdName()+": contract copy: "+err.Error(), codeIO)
		return nil, identity.ExitLauncher
	}
	if wd, err := os.Getwd(); err == nil && registry.IsName(o.contract) {
		o.registries = setup.Registries(wd)
	}
	return p, identity.ExitOK
}

// startedHook is the runtime's Started hook: it ends the startup wait line, then calls next, the session and ask
// notices, when there are any.
func startedHook(finishWait func(), next func(tegoruntime.StartedRun) error) func(tegoruntime.StartedRun) error {
	return func(s tegoruntime.StartedRun) error {
		finishWait()
		if next != nil {
			return next(s)
		}
		return nil
	}
}

// subscribeRunSignals subscribes the run's signals (and SIGQUIT) before the check for an interrupt that landed after
// compileForRun's: during the probe, the sweep or the capture sources' construction a SIGINT or SIGTERM cancelled a
// context nothing reads again, and the agent started regardless (R29). The signals are handed to the runtime, which
// reads them once it prepares: notifyContext releases its own handler on the first signal, so one landing between the
// check and the runtime's own subscription would reach neither. A Ctrl-\ in that window is the same interrupt: the
// context main hands every command is cancelled by INT and TERM only, so the run reads QUIT itself.
func subscribeRunSignals(ctx context.Context) (sigs <-chan os.Signal, quit *quitWatch, release func()) {
	quit = watchQuit()
	sigs, unnotify, _ := scopeNotify(ctx)
	afterRunSubscribed(quit)
	return sigs, quit, func() { holdSignalsForExit(); unnotify(); quit.stop() }
}

// descriptorReserve holds back the descriptors a run at tier cgroup or bpflsm needs to tear down.
type descriptorReserve struct{ finish func() }

// holdFor starts the reservation when tier is cgroup or bpflsm, once.
func (r *descriptorReserve) holdFor(tier backend.Tier) {
	if r.finish == nil && (tier == backend.TierCgroup || tier == backend.TierBPFLSM) {
		r.finish = cgroup.StartDescriptorReservation(os.Stderr)
	}
}

func (r *descriptorReserve) release() {
	if r.finish != nil {
		r.finish()
	}
}

// runCapture is what is bound before the agent starts: the capture sources, and the MCP relay's servers.
type runCapture struct {
	sources []source.Source
	gaps    []source.Gap
	extra   []source.Source
}

// stop closes everything bound, for a run that will not start.
func (c runCapture) stop() {
	for _, s := range append(c.sources, c.extra...) {
		_ = s.Stop()
	}
}

// bindCapture builds the capture sources and the MCP relay (ADR 0126 §4) before the run, so their ports are admitted
// by the tier and the child's environment names their base URLs. A relay that cannot start is exit code, with the
// sources already built stopped.
func bindCapture(o runOptions, m *config.Machine, rt *agent.RuleTable, b enforce.Backend, compiled agent.CaptureMode, stderr io.Writer) (runCapture, int) {
	var c runCapture
	c.sources, c.gaps = captureFor(rt, m, b)
	warnForwarderEnv(stderr, rt, compiled, b.Tier(), c.sources)
	var code int
	if c.extra, code = mcpRelayFor(rt, ownLogger(m), o.cmdName(), stderr); code != identity.ExitOK {
		c.stop()
		return runCapture{}, code
	}
	return c, identity.ExitOK
}

// warnFlagsInEffect says an --observe or --record off that was probably passed by mistake (R29). tego watch says what
// it records in its own notice and its flags end at "--", so only a bounded watch's --record off is still said here. A
// contract's own record: off is no start notice: it weakens no rule (the quiet start, runNotices), and the run's end
// says it (endSummary.recordOff).
func warnFlagsInEffect(o runOptions, stderr io.Writer) {
	switch {
	case !o.watched:
		warnUnenforced(o, stderr)
	case !o.observe:
		warnRecordOff(o, stderr)
	}
}

// loadRunMachine restores Tego's own state, then loads the machine configuration twice: the first-use initialization
// between the loads can create the absent user layer's parent, and the snapshot the contract is compiled against must
// be current. A nil machine is a refusal already printed, with its exit code.
func loadRunMachine(o runOptions, stderr io.Writer) (m *config.Machine, cds []config.Diagnostic, restored []tegoruntime.ModeRestored, code int) {
	// ~/.tego and the config layer in it first: with either taken from its owner the config cannot be read.
	restored = restoreUserState("tego run", stderr)
	m, cds, err := loadMachine(config.TrustAbort)
	if err != nil {
		writeConfigDiagnostics(stderr, cds)
		configRefused(stderr, o.cmdName(), err)
		return nil, nil, nil, identity.ExitConfig // = 125 [config-untrusted]
	}
	restored = append(restored, restoreOwnState(m, stderr)...)
	makeOwnDirs(m)
	m, cds, err = loadMachine(config.TrustAbort)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		configRefused(stderr, o.cmdName(), err)
		return nil, nil, nil, identity.ExitConfig
	}
	warnUsersIgnored(stderr, o.cmdName(), m)
	noteOldLoginLine(m.Home, stderr)
	return m, cds, restored, identity.ExitOK
}

// preflightNoTable makes the refusals that need neither the compiled table nor a machine capability: the command line's
// own, today the --status-file's folder and destination. A run that must probe before its table exists makes them first,
// so nothing is loaded into the kernel for a run a cheap check refuses.
func preflightNoTable(o runOptions, stderr io.Writer) int {
	if o.statusFile == "" {
		return identity.ExitOK
	}
	w, err := openStatusDir(o.statusFile)
	if err != nil {
		message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), codeRun)
		return identity.ExitLauncher
	}
	_ = w.dir.Close() // eligibility only
	return identity.ExitOK
}

// refuseUnlaunchable is the exit code for a compiled contract this build cannot launch: one with business rules, or
// one whose baseline launch record cannot be made. ExitOK means launchable.
func refuseUnlaunchable(o runOptions, rt *agent.RuleTable, stderr io.Writer) int {
	if rt.BusinessRulesConfigured() {
		message(stderr, "", 0, 0, o.cmdName()+": "+agent.BusinessRulesUnavailable, codeRun)
		return identity.ExitLauncher
	}
	if err := tegoruntime.CheckBaselineLaunchRecord(rt); err != nil {
		message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), codeRun)
		return identity.ExitLauncher
	}
	return identity.ExitOK
}

// preflightRun makes the refusals that depend on the contract and the caller alone, before any machine capability is
// tried: the runtime's shared checks (which it repeats, then validates the backend it selects), and that the
// --status-file can be opened.
func preflightRun(o runOptions, rt *agent.RuleTable, deps tegoruntime.Deps, stderr io.Writer) int {
	if err := tegoruntime.Preflight(rt, o.command, deps); err != nil {
		message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), codeRun)
		return identity.ExitLauncher
	}
	status, code := openRunStatus(o, rt, stderr)
	if status != nil {
		// Eligibility only: the real writer is opened again, and revalidated, after selection.
		_ = status.Close()
	}
	return code
}

// openRunStatus opens the --status-file writer; nil with ExitOK when the flag is not set.
func openRunStatus(o runOptions, rt *agent.RuleTable, stderr io.Writer) (*runStatusWriter, int) {
	if o.statusFile == "" {
		return nil, identity.ExitOK
	}
	status, err := openRunStatusWriter(o.statusFile, rt)
	if err != nil {
		message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), codeRun)
		return nil, identity.ExitLauncher
	}
	return status, identity.ExitOK
}

// probeChainAnchor resolves the chain anchor and opens it for append (~/.tego and an empty chain.log are created if
// missing, nothing is written) before the run directory exists. An anchor the run could not extend at Close (no home
// and no absolute ledger_root, an unwritable home, a planted link) refuses the run here, not as ErrAnchorWrite, exit
// 125, after the agent already ran. The file can still fail later (a full disk at Close); that is E29's case.
func probeChainAnchor(o runOptions, m *config.Machine, stderr io.Writer) (string, int) {
	anchor, err := anchorPath(m)
	if err == nil {
		err = ledger.ProbeAnchor(anchor)
	}
	if err != nil {
		message(stderr, "", 0, 0, o.cmdName()+": chain anchor: "+err.Error(), codeRun)
		return "", identity.ExitLauncher
	}
	return anchor, identity.ExitOK
}

// startWarner is the runtime's Warn hook: it prints a condition the run records (a gap, run_start's best_effort) under
// its own code before the agent runs. The held-label disclosure and the list of directories a deny_read freezes are
// notes, not warnings: they say how the ruleset is decided, not that a rule was weakened. A terminal's quiet start
// leaves out those that ask nothing of the person, and -v says them.
func startWarner(o runOptions, m *config.Machine, quiet *runTerminal, stderr io.Writer) func(code, what string) {
	return func(code, what string) {
		lead := "warning: "
		if code == tegoruntime.WarnHeldLabelRoutine {
			if quiet != nil {
				return // not marked as shown: a later run that would print it still does
			}
			code = tegoruntime.WarnHeldLabel
		}
		if code == tegoruntime.WarnHeldLabel && !o.verbose {
			// Shown once for a machine state, not on every run: a kernel that lists a module with no policy behind it
			// (WSL's SELinux) printed it each time (heldnote.go).
			if root, err := ledgerRootOf(m); err == nil && heldNoteShown(root, kernelRelease(), what) {
				return
			}
		}
		if code == tegoruntime.WarnHeldLabel || code == tegoruntime.WarnDenyReadFrozen {
			if quiet != nil && code == tegoruntime.WarnDenyReadFrozen {
				return // only the ordinary frozen-directory note may stay quiet
			}
			lead = "note: "
		}
		messageWrapped(stderr, "", 0, 0, lead+o.cmdName()+": "+what, code)
	}
}

// refuseStart says why runtime.Run did not start the agent and returns the exit code: 125 for every failure before
// run_start (R2).
func refuseStart(err error, rep *doctor.Report, o runOptions, stderr io.Writer) int {
	// These three are the contract's or the machine's capture ceiling's doing, not the machine's probe answer, which is
	// kept: a capture that was to meter and could not, a declared budget nothing counts, a limits.window the ledgers
	// cannot establish.
	for _, known := range []struct {
		err  error
		code string
	}{
		{tegoruntime.ErrCaptureUnavailable, identity.CodeCaptureUnavailable},
		{tegoruntime.ErrBudgetUnmetered, identity.CodeBudgetUnmetered},
		{tegoruntime.ErrBudgetWindow, identity.CodeBudgetWindow},
		{tegoruntime.ErrAskRemember, identity.CodeAskRemember},
	} {
		if errors.Is(err, known.err) {
			message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), known.code)
			return identity.ExitLauncher
		}
	}
	// A run selected from a cached probe answer that then could not start may be a machine that no longer does what the
	// answer vouched for (a Prepare that cannot load a program, or make its fanotify group): the answer is dropped so
	// the next run probes afresh rather than failing the same way (R27 "What a run probes").
	startFailed(rep, err)
	message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), codeRun)
	if errors.Is(err, rtcgroup.ErrBesideSubtree) {
		// tego watch places its run where tego run does, and is refused from the same shell.
		outsideHint(stderr, "run this again there")
	} else if errors.Is(err, rtcgroup.ErrNoUserManager) {
		noManagerHint(stderr)
	}
	return identity.ExitLauncher // R2
}

// printRunEnd says how a run that started ended: the summary, or the one line a run with no summary gets, then the
// next step. A run whose record could not be completed gets no next step: that is Tego's own error, exit 125 [ledger].
// Last, at a terminal, that a refused sign-in goes before the run (signInHint) and how to go on under the same rules
// (goOnCommand).
func printRunEnd(o runOptions, rt *agent.RuleTable, res tegoruntime.Result, sum *endSummary, quiet *runTerminal, stderr io.Writer) {
	indent := ""
	defer func() {
		if res.RecordErr != nil {
			return
		}
		if hint := signInHint(context.Background(), sum); hint != "" { // the run's own context may have ended with it
			_, _ = fmt.Fprintf(stderr, "%s%s\n", indent, hint)
		} else if hint := allowHint(context.Background(), o, sum); hint != "" {
			_, _ = fmt.Fprintf(stderr, "%s%s\n", indent, hint)
		}
		if hint := signInsLeftHint(o, rt, sum); hint != "" {
			_, _ = fmt.Fprintf(stderr, "%s%s\n", indent, hint)
		}
		if command := goOnCommand(o, rt, sum); command != "" {
			// Not fitted to the terminal: a command broken at its words cannot be copied.
			_, _ = fmt.Fprintf(stderr, "%sTo go on under the same rules: %s\n", indent, command)
		}
	}()
	switch {
	case sum == nil:
		writeRunSummary(stderr, res)
	case quiet != nil && res.RecordErr == nil:
		name := ""
		if rt.Contract != nil {
			name = rt.Contract.Name
		}
		if quiet.ended(stderr, name, sum) {
			indent = "      " // beneath the closing lines
		} else {
			text, command := sum.runHint(o)
			writeHint(stderr, text, command)
		}
	case !o.watched:
		// The summary's two lines, then the reads line (a fact, whatever TEGO_HINTS says), then the next step.
		show := "tego session show"
		if o.cmd == "" {
			show = "tego receipt" // pipes and -v retain the base command's bytes
		}
		_, _ = io.WriteString(stderr, fitTerminal(stderr, sum.textWithMore(show)+sum.readsLineShown())) // an output failure never changes the run's exit
		if res.RecordErr == nil {
			text, command := sum.runHintWithShow(o, show)
			writeHint(stderr, text, command)
		}
	}
}

// runNotices is the compile findings a run prints before its agent starts. A run prints a notice only when it needs
// the person's action (an error) or when this run enforces less than the contract wrote (a warning about a rule);
// a note that only says how a rule applies (Diagnostic.Informational) is left to `tego compile` and `tego doctor`,
// unless the run is verbose (-v), which prints every one ("A quiet start").
func runNotices(ds []agent.Diagnostic, verbose bool) []agent.Diagnostic {
	if verbose {
		return ds
	}
	return slices.DeleteFunc(slices.Clone(ds), agent.Diagnostic.Informational)
}

// writeRunNotices prints a run's notices. In a terminal without -v, the notes on how exactly this protection level
// enforces the rules (agent.Diagnostic.LevelNote) become one line with their count (sayNotes), so the start reads at a
// glance. Every other finding is printed whole, and so is everything in piped output and under -v, but for a long run of
// warnings with one reason (agent.WriteDiagnostics).
func writeRunNotices(stderr io.Writer, ds []agent.Diagnostic, o runOptions) {
	ds = runNotices(ds, o.verbose)
	if !o.verbose && stderrIsTerminal() {
		all := len(ds)
		ds = slices.DeleteFunc(ds, agent.Diagnostic.LevelNote)
		counted := o.once
		if counted == nil {
			counted = &probeOnce{} // no later notices to count with
			defer counted.sayNotes(stderr)
		}
		counted.notes += all - len(ds)
	}
	_ = agent.WriteDiagnostics(stderr, ds)
}

// sayNotes is the one line for the notices a terminal's quiet start left out so far, once for all of a run's: they are
// found when the rules are loaded, when they are compiled and when the run has its protection level.
func (p *probeOnce) sayNotes(stderr io.Writer) {
	if p == nil || p.notes == 0 {
		return
	}
	read := "run with -v"
	if p.rules != "" {
		read = "tego rules check " + record.Printable(shellword.Quote(p.rules))
	}
	fmt.Fprintf(stderr, "! %d %s on how exactly this protection level enforces these rules. To read %s: %s\n",
		p.notes, pluralWord(p.notes, "note", "notes"), pluralWord(p.notes, "it", "them"), read)
	p.notes = 0
}

// commandFor is the command the run execs: the one given on the command line, or, with none, the contract's
// own command: (R29: `tego run a.yaml` was a usage error though the contract names its command). A command
// given on the command line is the launching user's choice, not the agent's, and compileForRun grants it as
// the run's own command for this run (agent.WithRunCommand).
func commandFor(o runOptions, rt *agent.RuleTable) []string {
	if len(o.command) > 0 || rt == nil || rt.Contract == nil {
		return o.command
	}
	return slices.Clone(rt.Contract.Command)
}

// checkRunFlags refuses a --record or --tier value no run takes, as a usage error (exit 2), before the
// machine config is read or the contract compiled: behind a contract that did not compile, a bad flag
// was reported as the contract's exit 125 and its own usage error never shown (R25).
func checkRunFlags(o runOptions, stderr io.Writer) int {
	if o.statusFile != "" && o.observe {
		message(stderr, "", 0, 0, o.cmdName()+": --status-file cannot be used with --observe", codeUsage)
		return identity.ExitUsage
	}
	if o.statusFile != "" && (!filepath.IsAbs(o.statusFile) || filepath.Clean(o.statusFile) != o.statusFile || o.statusFile == "/") {
		message(stderr, "", 0, 0, o.cmdName()+": --status-file requires an absolute clean file path", codeUsage)
		return identity.ExitUsage
	}
	if o.record != "" {
		if _, err := parseRecordMode(o.record); err != nil {
			message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), codeUsage)
			return identity.ExitUsage
		}
	}
	if _, what := tierPin(o.tier); what != "" {
		message(stderr, "", 0, 0, o.cmdName()+": "+what, codeUsage)
		return identity.ExitUsage
	}
	return identity.ExitOK
}

// tierPin is the tier --tier pins, "" for none, or the usage error that refuses the value. --tier auto is no
// pin, as tier: auto is in a contract; observe records without enforcing and is --observe, never a tier to
// select. The usage error named observe among the tiers --tier takes, and --tier observe then failed as
// exit 125 [tier-unavailable] while --tier auto was refused (R29). checkRunFlags and selectBackend share it,
// so the two refusals cannot drift apart.
func tierPin(tier string) (backend.Tier, string) {
	if tier == "" || tier == backend.Auto {
		return "", ""
	}
	t, err := backend.ParseTier(tier)
	switch {
	case t == backend.TierObserve:
		return "", "--tier observe: observe enforces nothing and is not a tier; run with --observe"
	case err != nil:
		return "", fmt.Sprintf("--tier %q is not auto, landlock, cgroup or bpflsm", tier)
	}
	return t, ""
}

// codeUnenforced tags the warning that a flag turned this run's enforcement or its ledger detail off.
const codeUnenforced = "unenforced"

// warnUnenforced says on stderr, every time, that --observe or --record off is in effect: passed by
// mistake (once, an agent's own argument parsed as tego's), either one ran the contract unenforced or
// its run unrecorded with no word said (R29).
func warnUnenforced(o runOptions, stderr io.Writer) {
	if o.observe {
		message(stderr, "", 0, 0, "warning: "+o.cmdName()+": --observe is in effect: this run enforces nothing, it only records", codeUnenforced)
	}
	warnRecordOff(o, stderr)
}

// warnRecordOff is R29's --record off half of warnUnenforced. tego watch --boundary prints it alone: its notice says
// whose rules apply, not what the record keeps.
func warnRecordOff(o runOptions, stderr io.Writer) {
	if o.record == string(agent.RecordOff) {
		message(stderr, "", 0, 0, "warning: "+o.cmdName()+": --record off is in effect: the ledger keeps only this run's refusals, no exec or allowed events", codeUnenforced)
	}
}

// configRefused prints why a command (cmd: tego run, watch, adopt, agents or gc) refused the machine config, with the
// fix compile and doctor already give for an untrusted layer: run's line named the file and mode and never said what
// to change, and it prefixed errors that name themselves ("machine config: machine config untrusted: ..."). An
// invalid layer's own errors are on the lines above it.
func configRefused(stderr io.Writer, cmd string, err error) {
	var ue *config.UntrustedError
	switch {
	case errors.As(err, &ue):
		fmt.Fprintln(stderr, identity.FormatMessage("", 0, 0, cmd+": "+ue.Error(), identity.CodeConfigUntrusted)+" "+ue.Fix())
	case errors.Is(err, config.ErrInvalid) && errors.Is(err, fs.ErrNotExist): // E13: a missing $TEGO_CONFIG printed nothing above
		message(stderr, "", 0, 0, cmd+": "+err.Error(), identity.CodeConfigUntrusted)
	case errors.Is(err, config.ErrInvalid):
		message(stderr, "", 0, 0, cmd+": "+err.Error()+" (its errors are above)", identity.CodeConfigUntrusted)
	default:
		message(stderr, "", 0, 0, cmd+": machine config: "+err.Error(), identity.CodeConfigUntrusted)
	}
}

// warnUsersIgnored is spec/config/v0's "tego run ignores it with a warning" for users:, the per-uid policy
// only tegod reads: an operator who wrote one and saw no word of it could take `tego run` to enforce it.
// Nothing is said when no layer sets it. cmd is the command that ignores it (tego run or tego watch).
func warnUsersIgnored(stderr io.Writer, cmd string, m *config.Machine) {
	if len(m.Users.Value) == 0 {
		return
	}
	writeConfigDiagnostics(stderr, []config.Diagnostic{{File: m.Users.Source.File, Line: m.Users.Source.Line,
		Code: config.CodeIgnored, Severity: config.SeverityWarning,
		Message: "users: is read by tegod only; " + cmd + " ignores it, so its contracts and max_runs bind no run started here"}})
}

// runExitCode is the code a run exits with, its line naming cmd (tego run or tego watch). The agent's own code,
// unless the run's record could not be completed: that failure is tego's, and 125 says so rather than letting a run
// whose ledger is incomplete, or complete but unanchored, read as the agent's exit. The summary
// above it still says what the agent did.
func runExitCode(stderr io.Writer, cmd string, res tegoruntime.Result) int {
	if res.StatusErr != nil {
		message(stderr, "", 0, 0, fmt.Sprintf("%s: run teardown status could not be written (%s): %v", cmd, res.RunID, res.StatusErr), codeRun)
		if res.RecordErr == nil {
			return identity.ExitLauncher
		}
	}
	if res.RecordErr == nil {
		return res.ExitCode
	}
	what := "the run's record is incomplete"
	if errors.Is(res.RecordErr, ledger.ErrAnchorWrite) {
		what = "the run is recorded, but its chain anchor was not written"
	}
	message(stderr, "", 0, 0, fmt.Sprintf("%s: %s (%s): %v", cmd, what, res.RunID, res.RecordErr), codeLedger)
	return identity.ExitLauncher
}

// startFailed is what a run that could not start does with the report it selected from, a variable so a test
// can see it called; doctor's own test holds DiscardCache to removing only the answer that report came from.
var startFailed = func(rep *doctor.Report, err error) { rep.DiscardCacheAfter(err) }

// quitWatch is the run's own subscription to SIGQUIT, taken beside the run's signals (scopeNotify): the context
// every command gets from main is cancelled by SIGINT and SIGTERM only, and the plane harness relies on the other
// commands dumping their goroutines on SIGQUIT, so the run reads the key itself.
type quitWatch struct {
	ch  chan os.Signal
	hit bool
}

func watchQuit() *quitWatch {
	q := &quitWatch{ch: make(chan os.Signal, 1)}
	signal.Notify(q.ch, syscall.SIGQUIT)
	return q
}

func (q *quitWatch) stop() { signal.Stop(q.ch) }

// context is ctx, cancelled when a SIGQUIT has arrived: what interruptedBeforeStart reads.
func (q *quitWatch) context(ctx context.Context) context.Context {
	select {
	case <-q.ch:
		q.hit = true
	default:
	}
	if !q.hit {
		return ctx
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	return done
}

// afterRunSubscribed is a test's hook, called once the run's signals are subscribed and before the interrupt check.
var afterRunSubscribed = func(*quitWatch) {}

// interruptedBeforeStart reports, once it has said so on stderr, whether a SIGINT or SIGTERM (or, for a run, a
// SIGQUIT: quitWatch) cancelled ctx
// before the agent started. Such a run is refused, exit 125 [run], and nothing is launched (R29). An adoption's
// agent was running before tego was, so its line says nothing was adopted.
func interruptedBeforeStart(ctx context.Context, o runOptions, stderr io.Writer) bool {
	if ctx.Err() == nil {
		return false
	}
	what := "interrupted before the agent started; nothing was run"
	if o.adopted {
		what = "interrupted before the adoption; nothing was adopted"
	}
	message(stderr, "", 0, 0, o.cmdName()+": "+what, codeRun)
	return true
}

// stopKeyNotice is the one line a person sees when their key starts a stop while the agent runs: that the run is
// stopping, how long the agent has (the run's own stop_grace) and that a second press of either key ends it at
// once. Only for standard error on a terminal, never into a pipe or a log, and only for Ctrl-C and Ctrl-\: the
// runtime calls it once, for the first stop signal when that is one of them (a SIGTERM or SIGHUP from a
// service manager or `tego stop` is not a key, and "press again" would not be true of it). The line starts on a
// new line because the terminal has echoed the key.
func stopKeyNotice(o runOptions, stderr io.Writer) func(syscall.Signal, time.Duration) {
	if !stderrIsTerminal() {
		return nil
	}
	return func(_ syscall.Signal, grace time.Duration) {
		fmt.Fprintf(stderr, "\n%s: stopping: the agent has %s to finish; press Ctrl-C or Ctrl-\\ again to end it at once\n",
			o.cmdName(), grace.Round(time.Millisecond))
	}
}

// codeRun is the diagnostic code of a launcher failure before the agent ever ran.
const codeRun = "run"

// codeLedger is the diagnostic code of a run whose record could not be completed.
const codeLedger = "ledger"

// The three consumers of the run's table, as variables so a test can see the table each is handed without
// starting an agent. The kernel recorder's is the one no other check covers: it judges every exec the
// tier-2 programs record in its table's tier (internal/runtime/observe, Evaluate at rt.Tier), and the
// runtime's own restamp of the table it enforces never reaches the table this closure holds.
var (
	startRun    = tegoruntime.Run
	captureFor  = selectCapture
	recorderFor = observeFactory
)

// runPrices loads the machine's price table once, before the run starts (§7): the run's cost ceiling (R2) needs it,
// and the one warning a missing, unreadable or wrong-version table produces has to be printed where the user is, which
// a launcher writing to tego.log cannot do.
//
// It does not fail the run. A table this binary declined is a nil table and the gap reason the runtime records after
// run_start, so the ledger says that no cost could be estimated (E15, R32). A cost_usd budget the contract declares is
// the exception: the runtime refuses that run, 125 [budget-unmetered], since the budget never trips. A table nobody
// installed (warn.Missing) is a fresh machine's normal state: with no cost_usd budget in force the run says nothing at
// the terminal (tego measure names the missing table where a cost is asked for). A table that is there and refused, or
// a missing one under a cost_usd budget (a machine ceiling alone can impose it, and the line then names it), is always
// said, on a line naming cmd.
func runPrices(m *config.Machine, rt *agent.RuleTable, cmd string, stderr io.Writer) (*limits.PriceTable, string) {
	table, warn := limits.FromMachine(m)
	if warn == nil {
		return table, ""
	}
	if warn.Missing && (rt == nil || !rt.Limits.Bounded(agent.BudgetCostUSD)) {
		return nil, warn.Why
	}
	message(stderr, "", 0, 0, cmd+": "+warn.Message+costBudgetUnseen(rt), codeNotFound)
	return nil, warn.Why
}

// costBudgetUnseen is what a missing price table means for the table's cost_usd budget, "" with none, and "" for
// one the contract declares, whose run is refused with its own message.
func costBudgetUnseen(rt *agent.RuleTable) string {
	if rt == nil || !rt.Limits.Bounded(agent.BudgetCostUSD) || (rt.Contract != nil && rt.Contract.Limits.CostUSD != nil) {
		return ""
	}
	return fmt.Sprintf(", so the cost_usd budget of %s never trips", strconv.FormatFloat(rt.Limits.CostUSD, 'f', -1, 64))
}

// codeOwnStateMode tags the warning that a run restored the mode of one of tego's own files or directories.
const codeOwnStateMode = "own-state-mode"

// restoreUserState gives the owner back the rights something took from ~/.tego, the per-user config layer in it and
// tego.log (userState); cmd names the command in its warnings. `tego run` and `tego gc` call it before they read the
// machine config: with ~/.tego or the layer taken, the read failed, so the run was refused [config-untrusted] before
// restoreOwnState ran, and so was every run after it, whoever took them (a root launcher's agent, which no root
// launcher restores; an agent whose launcher died; another run's), and gc, which skipped the layer, deleted by the
// built-in retention. The trust check still judges what it restored: it adds only the owner's
// bits, so a layer or a ~/.tego that group or others can write is still refused.
func restoreUserState(cmd string, stderr io.Writer) []tegoruntime.ModeRestored {
	return restoreState(cmd, userState(), stderr)
}

// userState is the user's own state of tego's that restoreUserState gives back, and a run gives back again at its end
// (tegoruntime.Deps.UserState): ~/.tego, the per-user config layer and tego.log in it, under the home tego keeps its
// own log under (ownLogHomeOf), the invoking user's passwd home, where config.Resolve reads the layer. None when there
// is no such home.
func userState() tegoruntime.OwnState {
	uid, _ := config.InvokingUID()
	home := ownLogHomeOf(uid)
	if home == "" {
		return tegoruntime.OwnState{}
	}
	return tegoruntime.OwnState{Home: home, Log: filepath.Join(home, ownLogDir, ownLogName)}
}

// restoreOwnState gives the owner back the rights something took from the rest of tego's own state: chain.log, the
// directory that holds it, the ledger root and its live index, and the runtime parent, $XDG_RUNTIME_DIR/tego
// (tegoruntime.RestoreOwnState). No Landlock ABI has a chmod right, so an earlier run's agent can chmod them, and with
// no rights on them the compile cannot place the anchor, and the run cannot make its runtime
// directory, create its run directory or append its anchor. It runs before makeOwnDirs and the compile.
func restoreOwnState(m *config.Machine, stderr io.Writer) []tegoruntime.ModeRestored {
	anchor, _ := anchorPath(m) // with none, the anchor probe below refuses the run and says why
	root, _ := ledgerRootOf(m) // likewise, with no ledger root, the run's own refusal
	return restoreState("tego run", tegoruntime.OwnState{Anchor: anchor, Root: root, RuntimeParent: tegoruntime.RuntimeParent()}, stderr)
}

// restoreState restores s's modes for cmd: each mode it restored is a warning, which a run also records after
// run_start. What it could not restore goes to tego's own log, and the step that needs the object then says what is
// wrong with it.
func restoreState(cmd string, s tegoruntime.OwnState, stderr io.Writer) []tegoruntime.ModeRestored {
	restored, err := tegoruntime.RestoreOwnState(s)
	if err != nil {
		logOwn("restore the modes of tego's own files: " + err.Error())
	}
	for _, r := range restored {
		message(stderr, "", 0, 0, fmt.Sprintf("warning: %s: %s had mode %04o, which kept tego out of its own files; "+
			"gave its owner back the rights tego needs: mode %04o (an agent can change the mode of the files its user owns)",
			cmd, record.Printable(r.Path), r.From, r.To), codeOwnStateMode)
	}
	return restored
}

// makeOwnDirs makes the ledger root and the chain anchor's directory before the contract is compiled:
// the read denies that keep tego's own files from the agent attach to directories that exist,
// and a machine's first run is when neither does yet. Made as MakeDirs makes
// them, a root launcher's handed to the user they belong to; a failure is left to the step that needs
// the directory (the sweep, the anchor probe, the run), which reports it.
func makeOwnDirs(m *config.Machine) {
	if root, err := ledgerRootOf(m); err == nil {
		_ = ledger.MakeDirs(root)
	}
	if anchor, err := anchorPath(m); err == nil {
		_ = ledger.MakeDirs(filepath.Dir(anchor))
	}
}

// compileRunContract lets tests supply a mount snapshot to the run-start compiler.
var compileRunContract = agent.Compile

// compileForRun loads and compiles the contract for this run (§4.1 step 1). A contract that does not
// compile never reaches the runtime. The findings that hold in one tier alone (agent.Diagnostic.Tier) are
// returned rather than printed: the run learns its tier only at selection, and an auto contract that lands
// at cgroup is not to be told what Landlock cannot enforce (ADR 0019); printTierFindings prints them then.
// A contract given by name is resolved first, and a refused name is exit 125, as a missing
// contract file is; "-", standard input, is a usage error (exit 2): it is compile's alone. src is the contract's source
// for run_start, nil for a generated contract.
func compileForRun(ctx context.Context, o runOptions, m *config.Machine, stderr io.Writer) (*agent.RuleTable, []agent.Diagnostic, *record.ContractSource, int) {
	l := o.loaded
	if l == nil {
		var code int
		if l, code = loadRunContract(o, m, stderr); l == nil {
			return nil, nil, nil, code
		}
	}
	c := l.contract
	// The saved sign-ins of the agent this run starts, put in the environment before it is read below: the harness
	// is the contract's, so this waits for the contract.
	loadRunSavedLogins(o, m.Home, runHarness(c, o.command), c.Env, stderr)
	if interruptedBeforeStart(ctx, o, stderr) {
		return nil, nil, nil, identity.ExitLauncher
	}
	if o.once != nil {
		o.once.l = l
	}
	makeHeldPlaces(ctx, c, stderr)
	// The tiers this binary builds, as compile passes them: auto resolves to the highest, never to a tier the run cannot
	// get, so the capture and the findings Compile derives from the tier are the run's (ADR 0019).
	available := autoSet()
	deferred := o.once != nil && autoProbeApplies(o, m, c, available)
	rt, held, src, code := compileLoaded(ctx, o, m, l, available, deferred, stderr)
	if code != errTierHeld {
		return rt, held, src, code
	}
	// The compile failed on a finding that holds in the tier it resolved auto to, a root tier: the probe may leave that
	// tier out, and the run then compiles at the tier it gets. This is the case that ran with sudo and was refused at
	// compile for a tier whose checks fail here. Nothing was printed yet. A probe that leaves nothing out compiles the
	// same again, and prints the refusal.
	if code := preflightNoTable(o, stderr); code != identity.ExitOK {
		return nil, nil, nil, code
	}
	if narrowed := autoSetForRun(ctx, o, m, c, stderr); len(narrowed.ProbeFailed) > 0 {
		available = narrowed
	}
	return compileLoaded(ctx, o, m, l, available, false, stderr)
}

// errTierHeld is compileLoaded's answer, instead of an exit code, for a compile that failed on findings held in a tier
// when the caller asked to hear of it (deferred): nothing has been printed.
const errTierHeld = -1

// tierHeldError reports an error finding that holds in the tier compile resolved auto to and may not hold in another:
// one that names a tier (agent.Diagnostic.Tier) or is an [unenforced] refusal such as fs.ask_read at a root tier. A
// refusal at every tier (HoldsAtEveryTier) settles it: no other tier's compile can succeed.
func tierHeldError(ds []agent.Diagnostic) bool {
	if slices.ContainsFunc(ds, agent.Diagnostic.HoldsAtEveryTier) {
		return false
	}
	return slices.ContainsFunc(ds, func(d agent.Diagnostic) bool {
		return d.IsError() && (d.Tier != "" || d.Code == agent.CodeUnenforced)
	})
}

// compileLoaded compiles the loaded contract for the tiers available, prints its findings and returns the table, the
// findings held for the tier the run gets and the contract's source. With deferred, a compile that fails on a finding
// held in a tier prints nothing and returns errTierHeld.
func compileLoaded(ctx context.Context, o runOptions, m *config.Machine, l *loadedContract, available doctor.AutoSet, deferred bool, stderr io.Writer) (*agent.RuleTable, []agent.Diagnostic, *record.ContractSource, int) {
	ref, c := l.ref, l.contract
	opts, code := compileOptions(ctx, o, m, available, stderr)
	if opts == nil {
		return nil, nil, nil, code
	}
	if !o.generated && !o.adopted {
		opts = append(opts, ref.otherWork(m))
	}
	if deferred {
		o.once.pending = nil
	}
	endCompile := startphase.Begin(nil, "compile")
	rt, ds, err := compileRunContract(c, m, opts...)
	endCompile()
	if interruptedBeforeStart(ctx, o, stderr) {
		return nil, nil, nil, identity.ExitLauncher
	}
	if deferred && err != nil && tierHeldError(ds) {
		return nil, nil, nil, errTierHeld
	}
	ds = pidNamespaceTierDiagnostics(rt, ds, available)
	label := ref.label()
	if o.generated {
		label, ds = agent.CommandLineFile, onCommandLine(ds)
	}
	// A run whose tier the probe has yet to settle prints its findings once, from the table it ends up with: a table
	// compiled for the root tiers says things a run that lands at landlock must not (flushNotices, from planRun).
	notices := func() { writeRunNotices(stderr, agent.ForTier(ds, ""), o) }
	if deferred && err == nil {
		o.once.pending = notices
	} else {
		notices()
	}
	if err != nil {
		if !agent.HasErrors(ds) {
			message(stderr, label, 0, 0, missingFileWhy(err, label), loadCode(err))
		}
		return nil, nil, nil, identity.ExitLauncher
	}
	if code := refuseAdjustableRun(rt, ref.label(), o.adopted, stderr); code != 0 {
		return nil, nil, nil, code
	}
	var held []agent.Diagnostic
	for _, d := range ds {
		if d.Tier != "" {
			held = append(held, d)
		}
	}
	var src *record.ContractSource
	if !o.generated {
		src = ref.source(rt)
	}
	return rt, held, src, identity.ExitOK
}

// refineForProbe is the second half of an auto run's one probe, made after the refusals that need no machine capability
// (preflightRun): a table that compiled for the preconditions' tiers is compiled again for the tiers the probe leaves,
// when it leaves a root tier out, and the refusals that depend on the table are made again on the new one. A non-zero
// result is an exit code, already printed. A run the probe does not apply to, or already took it, changes nothing.
func refineForProbe(ctx context.Context, o *runOptions, m *config.Machine, p *plannedRun, stderr io.Writer) (code int) {
	l := o.once.contract()
	if l == nil || o.once.probed || !autoProbeApplies(*o, m, l.contract, autoSet()) {
		return identity.ExitOK
	}
	narrowed := autoSetForRun(ctx, *o, m, l.contract, stderr)
	if len(narrowed.ProbeFailed) == 0 {
		return identity.ExitOK
	}
	// The command as the person gave it, not as the first compile granted it: the recompile differs from the first in
	// the tier set alone.
	again := *o
	again.command = o.given
	rt, held, src, code := compileLoaded(ctx, again, m, l, narrowed, true, stderr)
	if rt == nil {
		return code
	}
	if code := refuseUnlaunchable(*o, rt, stderr); code != identity.ExitOK {
		return code
	}
	o.command = commandFor(again, rt)
	if code := preflightRun(*o, rt, tegoruntime.Deps{Config: m, Stdio: p.stdio, ParentRun: p.parent}, stderr); code != identity.ExitOK {
		return code
	}
	p.rt, p.held, p.src = rt, held, src
	return identity.ExitOK
}

// compileOptions is what a run hands Compile besides the contract: the caller's facts (environment, home, command,
// resolver), the CLI's own overrides (--record, --observe, --tier) and the machine's anchor. A nil result is a usage
// error already printed, with its exit code.
func compileOptions(ctx context.Context, o runOptions, m *config.Machine, available doctor.AutoSet, stderr io.Writer) ([]agent.CompileOption, int) {
	opts := []agent.CompileOption{agent.WithContext(ctx), agent.WithPATH(os.Getenv("PATH")), agent.WithClock(time.Now), agent.WithTiers(available.Tiers...)}
	// A generated contract (watch's, adopt's with no --boundary) passes the whole environment because Tego chose to
	// observe everything, and its author cannot add the env.keep secret-env's fix names: compile checks no names for
	// it, as it prints none of an adoption's generated warnings (ADR 0067).
	if !o.adopted && !o.generated {
		opts = append(opts, agent.WithEnviron(launchEnviron()))
	}
	if o.generated {
		opts = append(opts, agent.WithWholeEnvironment())
	}
	if o.resolver != nil {
		opts = append(opts, agent.WithResolver(o.resolver))
	}
	home := m.Home
	if o.home != "" {
		home = o.home
	}
	if home != "" {
		opts = append(opts, agent.WithHome(home))
	}
	if o.ownerSet {
		opts = append(opts, agent.WithOwnerUID(o.ownerUID))
	}
	if o.adopted {
		opts = append(opts, agent.WithAdoption())
	}
	opts = append(opts, anchorCompileOptions(m)...)
	if o.offline {
		opts = append(opts, agent.Offline())
	}
	// The command given on the command line is the launching user's, granted as the run's own command.
	if len(o.command) > 0 {
		opts = append(opts, agent.WithRunArgv(o.command))
	}
	// --record is handed to Compile so the table's record mode is final before any finding is derived from it
	// (stall-reads-unseen, the record-off budgets), and the seccomp filter built from the table never disagrees with
	// it (I4).
	if o.record != "" {
		mode, err := parseRecordMode(o.record)
		if err != nil {
			message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), codeUsage)
			return nil, identity.ExitUsage
		}
		opts = append(opts, agent.WithRecord(mode))
	}
	// An --observe run installs tier landlock's filter, so what that filter does not see is said of it too.
	if o.observe {
		opts = append(opts, agent.WithObserve())
	}
	// --tier pins the run in the selection, after Compile; a fix that offers to pin another tier in the contract says
	// to drop the flag, since the selection refuses the two as a conflict.
	if t, what := tierPin(o.tier); what == "" && t != "" {
		opts = append(opts, agent.WithTierFlag(t))
	}
	return opts, identity.ExitOK
}

// onCommandLine is ds for a contract tego generated from what the person typed (tego watch -- <command>): they wrote a
// command line, and a finding at "/tmp/tego-watch-123/watch.yaml:4:7" names a file they never saw, gone by the time they
// read the line.
func onCommandLine(ds []agent.Diagnostic) []agent.Diagnostic {
	out := slices.Clone(ds)
	for i := range out {
		out[i].File, out[i].Line, out[i].Col = agent.CommandLineFile, 0, 0
	}
	return out
}

// loadedContract is a run's contract resolved and loaded: the reference it came from (a path, or a name's registry
// entry, whose bytes are the ones compiled) and the contract.
type loadedContract struct {
	ref      contractRef
	contract *agent.Contract
}

// loadRunContract is compileForRun's first step, which changes nothing: "-" refused (exit 2), a name resolved in the
// registries and the file loaded, its notices printed. A refused name, a missing file or one that does not load is
// exit 125, printed. nil is a refusal already printed, with its exit code.
func loadRunContract(o runOptions, m *config.Machine, stderr io.Writer) (*loadedContract, int) {
	if o.contract == stdinContract && !o.generated {
		return nil, refuseStdinContract(stderr)
	}
	ref, rerr := resolveContract(o.contract, o.generated, m)
	if rerr != nil {
		printRefusedName(stderr, o.cmdName(), o.contract, m, rerr)
		return nil, identity.ExitLauncher
	}
	c, ds, err := ref.load(profileSources(m))
	writeRunNotices(stderr, ds, o)
	if err != nil {
		if !agent.HasErrors(ds) {
			message(stderr, ref.label(), 0, 0, missingFileWhy(err, ref.label()), loadCode(err))
		}
		return nil, identity.ExitLauncher
	}
	return &loadedContract{ref: ref, contract: c}, identity.ExitOK
}

// rulesBeforeScope is every check of the rules file a run names that needs no run state, made before the command
// opens a user scope (ADR 0142): the name resolved in the registries, the file read through
// config.ReadRulesFile (a file system whose owner tego cannot rely on is refused there), parsed and loaded with what it
// extends, exactly as the run does (loadRunContract). A refused rules file is said and refused here, with the run's
// own words and exit code, so it never opens a scope and never prints "opened a user scope" for a run that does not
// start. It reads the machine config (read-only, config.Load) and writes nothing; it prints nothing when the file
// loads (the run prints its notices once, after the scope). A machine config that cannot be read is left to the run,
// which says why after restoring tego's own state.
func rulesBeforeScope(o runOptions, stderr io.Writer) (int, bool) {
	if o.generated || o.contract == "" || checkRunFlags(o, io.Discard) != identity.ExitOK {
		return 0, false // a flag the run refuses is its usage error, said by the run (runRun)
	}
	m, cds, err := loadMachine(config.TrustAbort)
	if err != nil {
		return 0, false
	}
	var said bytes.Buffer
	if _, code := loadRunContract(o, m, &said); code != identity.ExitOK {
		// What the run says before it loads the rules file comes first here too: the flag notices, the config's.
		switch {
		case !o.watched:
			warnUnenforced(o, stderr)
		case !o.observe:
			warnRecordOff(o, stderr)
		}
		writeConfigDiagnostics(stderr, cds)
		_, _ = stderr.Write(said.Bytes()) // the refusal is the result; a failed write leaves nothing more to say
		return code, true
	}
	return 0, false
}

// refuseStdinContract is the usage error (exit 2) for "-" as a run's or an adoption's contract. Standard input is
// compile's alone: a run's is the agent's, and a contract read from it names no file for run_start's contract_source,
// whose absence says tego generated the contract.
func refuseStdinContract(stderr io.Writer) int {
	message(stderr, "", 0, 0, "tego: \"-\" (standard input) is no contract for a run; give the contract's path "+
		"(./- for a file named -) or an agent's name", codeUsage)
	return identity.ExitUsage
}

// parseRecordMode validates --record.
func parseRecordMode(s string) (agent.RecordMode, error) {
	switch agent.RecordMode(s) {
	case agent.RecordFull, agent.RecordSummary, agent.RecordOff:
		return agent.RecordMode(s), nil
	}
	return "", fmt.Errorf("record mode %q is not full, summary or off", s)
}

// selectBackend runs §4.1 step 1's tier selection: the machine ceiling, the contract's pin and what
// this machine and this binary offer. A nil backend is exit 125 [tier-unavailable], decided here and
// never inside runtime.Run (invariant 10).
//
// It returns the table the run enforces with the backend: rt at the tier the run got, not the one Compile
// resolved auto to. Every reader of the table answers in its tier's semantics —
// the kernel recorder judges each exec with Evaluate at rt.Tier, so an auto contract left at bpflsm would
// have its tier-2 execs judged by basename with tier 3's unlisted-script rule (R15) — and the tier-2
// backend refuses a table naming another tier. Returning the stamped table, rather than leaving the stamp
// to the caller, keeps selection and stamp in one place a test can hold to each other. The report the
// selection came from is returned too, nil for --observe, for what the run does if it cannot start
// (startFailed).
func selectBackend(ctx context.Context, o runOptions, m *config.Machine, rt *agent.RuleTable, stderr io.Writer) (enforce.Backend, *agent.RuleTable, *doctor.Report, int) {
	if o.observe {
		return enforce.Observe(), rt, nil, identity.ExitOK
	}
	// --tier pins this run: the selection is offered only that tier, so an unavailable one fails with
	// [tier-unavailable], naming that tier and what doctor says it is missing, instead of silently running
	// at a lower tier. cmdRun refused a bad value already (checkRunFlags); a caller that did not is refused
	// here the same way.
	only, what := tierPin(o.tier)
	if what != "" {
		message(stderr, "", 0, 0, o.cmdName()+": "+what, codeUsage)
		return nil, nil, nil, identity.ExitUsage
	}
	endProbe := startphase.Begin(nil, "probe")
	reach := doctor.Reach(m, rt, only)
	rep, took, err := o.once.taken(reach)
	if !took {
		rep, err = probeMachine(ctx, m, reach)
	}
	endProbe()
	if err != nil && interruptedBeforeStart(ctx, o, stderr) {
		// The probe stopped because the user interrupted the run, not because a tier is missing: it is
		// reported as the interrupt it is, never as [tier-unavailable].
		return nil, nil, nil, identity.ExitLauncher
	}
	if err != nil {
		message(stderr, "", 0, 0, o.cmdName()+": "+err.Error(), backend.CodeTierUnavailable)
		return nil, nil, nil, identity.ExitLauncher
	}
	if note := rep.CacheNote(); note != "" {
		fmt.Fprintln(stderr, record.Printable(o.cmdName()+": note: the run-probe cache is unusable, so this run probed in full: "+note))
	}
	if note := rep.CoordinationNote(); note != "" {
		fmt.Fprintln(stderr, record.Printable(o.cmdName()+": note: this run could not wait for a concurrent run's probe, so it probed on its own: "+note))
	}
	notePlaneProbes(stderr, o.cmdName(), rep)
	endSelect := startphase.Begin(nil, "select")
	b, ds := rep.Select(m, rt, only)
	endSelect()
	for _, d := range ds {
		fmt.Fprintln(stderr, record.Printable(d.String()))
	}
	if b == nil {
		if rep.OutsideUserManager && landlockWillDo(rt, only) {
			// The refusal names the cgroup; the shell that is inside it is what this one lacks.
			outsideHint(stderr, "run this again there")
		} else if rep.NoUserManager && landlockWillDo(rt, only) {
			// No user manager runs for this user: what starts one is what this one lacks.
			noManagerHint(stderr)
		}
		return nil, nil, nil, identity.ExitLauncher // 125 [tier-unavailable]
	}
	if !rootLevels() && processEUID() == 0 && rt.Contract != nil && levelIsTheRuns(o, m, rt.Contract) {
		// A tego with every level gives such a run Plus or Max.
		fmt.Fprintln(stderr, o.cmdName()+": note: this Tego has the Basic level only: a run started as root gets Basic too")
	}
	return b, rt.AtTier(b.Tier()), rep, identity.ExitOK
}

// landlockWillDo reports whether tier landlock can be this run's tier: neither --tier (only) nor the contract's tier:
// names a tier above it. Only then does a shell in the user manager's cgroup, where tier landlock runs, cure a refusal
// for want of one.
func landlockWillDo(rt *agent.RuleTable, only backend.Tier) bool {
	if only != "" && only != backend.TierLandlock {
		return false
	}
	if rt == nil || rt.Contract == nil {
		return true
	}
	t := backend.Tier(rt.Contract.Tier)
	return t == "" || t == backend.TierAuto || t == backend.TierLandlock
}

// notePlaneProbes tells where a plane mode that two probes answered differently is not used (doctor.PlaneModeResult.
// Probes): tego.log keeps the rows that differed, and a run says so on stderr, since its tier is not the one the mode
// would have given. stderr nil logs only, which is what `tego doctor` does: its output already carries the same words.
func notePlaneProbes(stderr io.Writer, cmd string, rep *doctor.Report) {
	for _, note := range rep.PlaneNotes() {
		logOwn(cmd + ": " + note)
		if stderr != nil {
			fmt.Fprintln(stderr, record.Printable(cmd+": note: "+note))
		}
	}
}

// probeMachine is the tier derivation `tego doctor` reports (derive.go), over the checks of the tiers this run's
// selection can reach (doctor.Reach: the tier --tier, the contract or the machine config names, else the highest one
// root and this build allow under the ceiling): D1, D3, D4 and D5 for tier landlock; root, D2, D7's tier-2 rows and D8
// for tier cgroup; D6's LSM list and the plane's LSM mode for tier bpflsm (doctor.ForRun), and whether this binary can
// build each tier (enforce.Buildable). All of doctor.Run, tier 3's and capture's program loads included, would cost a
// root run about 3 s (measured in a KVM guest on a 6.8 kernel), enough for a run of `true` at tier landlock to fail its
// kill test. The machine config is passed so the report is the one `tego doctor` prints under the same config;
// Report.Probe is taken before any ceiling, which enforce.Select applies together with the contract's pin. The whole
// report is kept so a refused tier is explained in doctor's words (Report.Select). A variable so tests can describe
// another machine.
var probeMachine = doctor.ForRun

// sweepBeforeRun ends any run whose launcher died, killing what it left behind first (R20). It never
// fails the run that is starting: a sweep error is a warning, because the new run is independent of
// whatever the old one left. It sweeps the runs the ledger root's live index names, not every run the
// root holds (tegoruntime.SweepLive): a pass over the whole root cost every start about 73 µs per
// stored run, and that pass is `tego gc`'s. Its lines name cmd, the command starting the run.
func sweepBeforeRun(ctx context.Context, m *config.Machine, cmd string, stderr io.Writer) {
	root, err := ledgerRootOf(m)
	if err != nil {
		return
	}
	res, err := sweepLive(ctx, root, sweepOptions(m, tegoruntime.WithSweepLogger(ownLogger(m)))...)
	if err != nil {
		message(stderr, "", 0, 0, cmd+": sweep: "+err.Error(), codeIO)
		return
	}
	for _, e := range res.Errs {
		logOwn("sweep: " + e.Error())
	}
	if res.Orphaned > 0 {
		message(stderr, "", 0, 0,
			fmt.Sprintf("%s: ended %d orphaned run(s) left by a previous launcher", cmd, res.Orphaned), codeSweep)
	}
}

// codeSweep tags the one-line note a sweep prints when it ended an orphan.
const codeSweep = "sweep"

// codeStdio tags the warning about a standard stream that reaches the agent with access no rule gives.
const codeStdio = "stdio"

// warnStdio says which of the agent's standard streams give it access its contract does not: the agent
// keeps fds 0-2 whatever they are (runtime-launch invariant 4a), and Landlock checks
// a file's access only at open, so a socket reaches it as a live channel whatever net: says, and a file the
// caller opened beyond the stream's direction (stdin for writing, stdout or stderr for reading) outside every
// write entry is the agent's to use. run_start records every stream's kind either way. Each line names cmd.
func warnStdio(stderr io.Writer, cmd string, rt *agent.RuleTable, s tegoruntime.Stdio) {
	for _, st := range tegoruntime.StdioBeyondContract(rt, tegoruntime.DescribeStdio(s)) {
		what := st.Name + " is a socket: the agent reads and writes whatever holds its other end, whatever net: allows"
		if st.Kind == record.StdioFile {
			mode := "reading and writing"
			if !st.Readable {
				mode = "writing"
			} else if !st.Writable {
				mode = "reading"
			}
			what = fmt.Sprintf("%s is %s, open for %s, outside every write entry: the agent keeps that access "+
				"whatever fs: says", st.Name, record.Printable(st.Path), mode)
		}
		message(stderr, "", 0, 0, "warning: "+cmd+": "+what, codeStdio)
	}
}

// sweepLive is the sweep `run` and `stop` make, a variable so a test can see which one they call.
var sweepLive = tegoruntime.SweepLive

// runBuild is what run_start records about this binary.
// parentRunFrom is the run this tego run says it is nested in (Deps.ParentRun, run_start.parent_run, ADR 0073 D3):
// the enclosing run's TEGO_RUN_ID when the launcher's environment has one, since inside a governed agent
// TEGO_PARENT_RUN names that run's own parent (RUN-IDENTITY.md: the identity set passes the inherited value on), so
// reading it would record the grandparent; else the TEGO_PARENT_RUN an orchestrator handed it; "" for neither. Either
// is the environment's claim, which the runtime checks only for being a run id.
func parentRunFrom(getenv func(string) string) string {
	if id := getenv(identity.EnvRunID); id != "" {
		return id
	}
	return getenv(identity.EnvParentRun)
}

func runBuild() tegoruntime.Build {
	b := buildInfo(debug.ReadBuildInfo)
	kernel := ""
	if k, err := sys.Kernel(); err == nil {
		kernel = k.String()
	}
	parsers := map[string]string{}
	for _, p := range b.Parsers {
		parsers[p] = "1"
	}
	// A build without the objects has no hash, and run_start's field is then empty, not the word
	// "none". The runtime records the prepared tier's own hash in its place, and "" at tier 1.
	bpfHash := b.BPFHash
	if bpfHash == none {
		bpfHash = ""
	}
	return tegoruntime.Build{Version: b.Tego, Commit: b.Commit, BPFHash: bpfHash, Kernel: kernel, Parsers: parsers}
}

// writeRunSummary prints tego's own one-line verdict for a run that did not simply exit, so the
// reason never has to be inferred from an exit code alone (§7 "User sees").
func writeRunSummary(stderr io.Writer, res tegoruntime.Result) {
	how := endedHow(res.Reason)
	if how == "" {
		return
	}
	what := "run ended: " + how
	if res.Reason == record.RunEndStopped {
		what = "run stopped"
	}
	message(stderr, "", 0, 0, fmt.Sprintf("tego: %s (%s)", what, res.RunID), res.Reason)
	_, _ = io.WriteString(stderr, uncountedLines(res.Uncounted))
}

// endedHow is how a run that did not simply exit ended, in a few words ("out of memory", "stopped"); "" for a run
// that exited, or whose exec failed (the shell convention's own 126/127 and the child stage's message already said
// it).
func endedHow(reason string) string {
	switch reason {
	case record.RunEndExit, "", record.RunEndExecFailed:
		return ""
	case record.RunEndOOM:
		return "out of memory"
	case record.RunEndPids:
		return "process limit reached"
	case record.RunEndStopped:
		return "stopped"
	case record.RunEndLimit:
		return "a limit was reached"
	case record.RunEndSignal:
		return "signalled"
	}
	return reason
}

// Argument errors the run-side commands share; all are usage errors (R25, runRefUsage), never tego's own.
var (
	// errRunNotFound is a run id, or an abbreviation of one, that names no directory under the ledger root.
	errRunNotFound = errors.New("no such run")
	// errBadRunID is an argument that is neither a run id nor long enough to abbreviate one by its start or its end
	// (runIDArg, abbrevEnds), nor, for the commands that also take one (resolveRunDir), a run directory.
	errBadRunID = errors.New("is not a run id")
	// errNoSession is a session's name that no session under the ledger root has (sessionRefusal).
	errNoSession = errors.New("no session is named")
	// errAmbiguousRun is an abbreviation of a run id that more than one run under the ledger root has.
	errAmbiguousRun = errors.New("names more than one run")
)

// serviceExitCode is runExitCode for a service manager, whose RestartPreventExitStatus keeps an agent stopped on 143: a
// run a person asked to stop exits 143, also when a memory kill or a limit ended it before the stop did. A failure of
// tego's own, the record's included, keeps 125, and the ledger keeps what ended the run.
func serviceExitCode(stderr io.Writer, cmd string, res tegoruntime.Result, service bool) int {
	stopped := res.Reason == record.RunEndStopped || res.StopRequested && res.Reason != record.RunEndError
	if service && stopped && res.RecordErr == nil && res.StatusErr == nil {
		return identity.ExitStoppedTerm
	}
	return runExitCode(stderr, cmd, res)
}

// probeOnce is the machine probe a run took while it compiled: the report and the reach it was taken at. selectBackend
// takes it when its own reach is the same, so one answer decides both the tiers the contract is compiled for and the
// tier the run gets, and a probe that answers differently the second time cannot split them.
type probeOnce struct {
	reach backend.Tier
	rep   *doctor.Report
	// err is the failure of the probe taken at reach, kept so the selection reports it instead of probing again.
	err error
	// probed is that a probe was taken (autoSetForRun), whatever it answered.
	probed bool
	// l is the contract the run compiled, kept for the recompile after the probe; pending is the writing of the
	// findings of the table compiled last, held back until the probe has settled the run's tier (flushNotices).
	l       *loadedContract
	pending func()
	// notes counts the notices a terminal's quiet start left out and has not said yet (sayNotes); rules is the run's rules
	// file as the person named it, "" for rules Tego made itself.
	notes int
	rules string
}

func (p *probeOnce) contract() *loadedContract {
	if p == nil {
		return nil
	}
	return p.l
}

// flushNotices writes the findings held back, once.
func (p *probeOnce) flushNotices() {
	if p != nil && p.pending != nil {
		p.pending()
		p.pending = nil
	}
}

// taken is the answer of the probe taken at reach, its report or its failure; took is false when none was taken at
// that reach, or it gave no answer. Safe on a nil receiver.
func (p *probeOnce) taken(reach backend.Tier) (rep *doctor.Report, took bool, err error) {
	if p == nil || p.reach != reach || (p.rep == nil && p.err == nil) {
		return nil, false, nil
	}
	return p.rep, true, p.err
}

// autoProbeApplies reports whether the run's tier is decided by the probe alone: the contract says auto, there is no
// --tier, no machine ceiling and no --observe, a probe slot, and a root tier in the set (so a normal user is never probed).
func autoProbeApplies(o runOptions, m *config.Machine, c *agent.Contract, set doctor.AutoSet) bool {
	return o.once != nil && len(set.Tiers) >= 2 && levelIsTheRuns(o, m, c)
}

// levelIsTheRuns reports that nobody named the run's tier: no --tier, no machine ceiling, no tier in the contract. A run
// under --observe has none to choose.
func levelIsTheRuns(o runOptions, m *config.Machine, c *agent.Contract) bool {
	ceiling := m.Tier.Bounded && !m.Tier.Value.Auto && m.Tier.Value.Tier != ""
	t := backend.Tier(c.Tier)
	return !o.observe && o.tier == "" && !ceiling && (t == "" || t == backend.TierAuto)
}

// autoSetForRun is the tiers an auto contract is compiled for in the run of c: the preconditions' set (autoSet), and, only
// for a run whose tier nothing else decides (the contract says auto, no --tier, no machine ceiling, no --observe) and
// whose set holds a root tier, that set narrowed by the run's own probe, taken here once for selectBackend to reuse
// (o.once). Every other run, a pinned one above all, loads no probe program at compile. A root tier left out by its
// probe is said once on stderr, with doctor's reason.
func autoSetForRun(ctx context.Context, o runOptions, m *config.Machine, c *agent.Contract, stderr io.Writer) doctor.AutoSet {
	set := autoSet()
	if !autoProbeApplies(o, m, c, set) {
		return set
	}
	reach := doctor.Reach(m, nil, "")
	o.once.probed = true
	if o.noteWait != nil {
		o.noteWait(set.Tiers[len(set.Tiers)-1])
	}
	rep, err := probeMachine(ctx, m, reach)
	if err != nil {
		// The selection reports the interruption or the failure, from this answer: it does not probe a second time.
		o.once.reach, o.once.err = reach, err
		return set
	}
	if rep == nil {
		return set // no answer: the run's own selection probes
	}
	o.once.reach, o.once.rep = reach, rep
	set = set.WithProbe(rep.Probe())
	if len(set.ProbeFailed) > 0 {
		why := rep.WhyNot(set.ProbeFailed[0])
		if why != "" {
			why = ": " + why
		}
		fmt.Fprintln(stderr, record.Printable(fmt.Sprintf("%s: note: tier %s left out of this run, which lands at tier %s, the highest "+
			"whose checks passed%s (tego machine check shows each check)", o.cmdName(), tierList(set.ProbeFailed),
			set.Tiers[len(set.Tiers)-1], why)))
	}
	return set
}
