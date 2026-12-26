// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// Resolver is the DNS lookup Compile uses; *net.Resolver satisfies it and a
// test injects a fake.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Compile tunables.
const (
	// DefaultDNSTimeout is the per-host lookup budget (§9).
	DefaultDNSTimeout = 3 * time.Second
	// DefaultDNSParallel bounds concurrent lookups (§9: a channel of 8).
	DefaultDNSParallel = 8
	// DefaultDNSTTL is the re-resolution interval handed to the launcher; the
	// standard resolver does not expose record TTLs.
	DefaultDNSTTL = 60 * time.Second
	// MinDNSTTL floors a TTL so a CDN's 0s never drives the launcher's loop (E19).
	MinDNSTTL = 5 * time.Second
	// DefaultMountInfo is where mount metadata for the compile print comes from.
	DefaultMountInfo = "/proc/self/mountinfo"
)

// CompileOption tunes one Compile call; every option is additive to the
// normative Compile(c, m) signature (§11).
type CompileOption func(*compileOptions)

type compileOptions struct {
	caller             *config.CallerContext
	ctx                context.Context
	plannedDirectories []string
	madeAtStart        func(cwd, path string) bool
	offline            bool
	deferMissing       bool
	deferPaths         bool
	resolver           Resolver
	path               string
	pathSet            bool
	cwd                string
	home               string
	chainAnchor        string
	// ownBinaries says WithOwnBinaries was given, and ownExe is the running tego it named, "" for none.
	ownBinaries bool
	ownExe      string
	// installDirs are where ownBinaries looks for an installed tego beside the running one and PATH's
	// (defaultInstallDirs when installDirsSet is false); a test names its own.
	installDirs    []string
	installDirsSet bool
	// runtimeParents are tego's runtime parents, <XDG_RUNTIME_DIR>/tego for each base WithRuntimeDir named, cleaned
	// and without duplicates; none when none was given.
	runtimeParents []string
	mountInfo      string
	// mountInfoSet says WithMountInfo was given, so its "" disables the probe instead of meaning the default.
	mountInfoSet bool
	now          func() time.Time
	ttl          time.Duration
	dnsTimeout   time.Duration
	dnsParallel  int
	// socketRoot and socketUID are where R19's host-socket probe looks: "" and the invoking uid on a real
	// machine; a test re-roots them (withHostSocketProbe in export_test.go). socketSet says socketUID was given.
	socketRoot string
	socketUID  int
	socketSet  bool
	// nsswitch is the file nameServiceEntries reads the name-service sources from: "" is /etc/nsswitch.conf, a test names its own.
	nsswitch string
	// tiers are the enforcement tiers this binary builds (WithTiers); tiersSet says they were given.
	tiers    []backend.Tier
	tiersSet bool
	// predictNames compiles root-tier name entries for an offline prediction, independent of launch reach.
	predictNames              bool
	namePredictionUnavailable func(NameCut)
	// rootTiersOnly says the table answers root-tier predictions alone (RootTiersOnly).
	rootTiersOnly bool
	// runCommand is the command `tego run` was given after the contract (WithRunCommand), "" for none.
	runCommand string
	// runArgv retains the complete command supplied by a launcher for baseline command checks.
	runArgv []string
	// record is the record mode `tego run --record` gives in place of the contract's (WithRecord), "" for none.
	record RecordMode
	// observe says the table is compiled for a `tego run --observe` (WithObserve).
	observe bool
	// tierFlag is the tier `tego run --tier` pins (WithTierFlag), "" for none.
	tierFlag backend.Tier
	// envNames are the names of the launcher's environment (WithEnviron), never their values.
	envNames []string
	// envVariableNames excludes inherited entries without '=': those are not variables.
	envVariableNames []string
	// envCredentialValues are the names whose value has a credential's shape (credshape.Value), never the values.
	envCredentialValues []string
	// wholeEnvironment says the contract is one Tego generated, whose run passes every variable (WithWholeEnvironment).
	wholeEnvironment bool
	ownerUID         int
	ownerSet         bool
	// adopted says the table is an adoption's (WithAdoption).
	adopted bool
	// wsl is WSL's facts as a test gives them (withWSLFacts in export_test.go); nil reads this machine's, once
	// (compiler.wsl).
	wsl       *wslFacts
	otherWork func() []WorkPlace // WithOtherWork
	// fileID is the device and inode a path reaches as a test gives them (withFileIdentity in export_test.go), so a
	// bind's two names can be modelled as one file; nil asks stat(2) (compiler.fileIdentity).
	fileID func(string) (dev, ino uint64, err error)

	// scanGuard replaces scanGuardTime, the scans' wall clock, where nonzero: a test of a count budget sets it far
	// out, and a test of the guard sets it already over, so neither depends on how fast the machine is. scanClock,
	// where set, is asked for the clock of each scan by its name (scanGlob and the rest; nil is the wall clock): a
	// test gives one scan a clock that runs out after so many readings, which is the middle of its walk on any
	// machine. Nothing but a test sets either.
	scanGuard time.Duration
	scanClock func(scan string) func() time.Time
	// placeWork, where a test sets it, counts what the place indexes look at.
	placeWork *placeWork
}

// WithOwnerUID names the governed agent's uid, including another-owner adoption.
// WithHome must name the same owner's passwd home.
func WithOwnerUID(uid int) CompileOption {
	return func(o *compileOptions) { o.ownerUID, o.ownerSet = uid, true }
}

// WithAdoption marks the table an adoption's (tego adopt): its agent is a process already running, which tego cannot
// give no_new_privs (ADR 0055), so a setuid program it starts gains that program's ids, root's included, whatever uid
// it runs as (agentMayBeRoot). WithOwnerUID cannot say it: a replay names the recorded owner's uid too.
func WithAdoption() CompileOption { return func(o *compileOptions) { o.adopted = true } }

// WithCallerContext supplies process facts selected by the caller of an offline helper.
// The compiler does not consult its own environment or passwd identity for these facts.
func WithCallerContext(c config.CallerContext) CompileOption {
	return func(o *compileOptions) { o.caller = &c }
}

// WorkPlace is a folder that agents under the rules called Rules may change, links followed.
type WorkPlace struct{ Rules, Dir string }

// WithOtherWork gives the folders that agents under other rules may change. A link in one of them is one an agent may
// have made, though these rules let theirs change nothing there (ADR 0207). places is asked once, when there is a link.
func WithOtherWork(places func() []WorkPlace) CompileOption {
	return func(o *compileOptions) { o.otherWork = places }
}

// WithRecord gives the run's record mode in place of the contract's: `tego run --record`, the launching user's
// choice for that run. RuleTable.Record is then mode, and every finding that depends on the record mode is
// derived from it, so the run is warned about the record it makes, not the one the contract names. The contract hash
// is unaffected. mode must be full, summary or off; the CLI validates it.
func WithRecord(mode RecordMode) CompileOption {
	return func(o *compileOptions) { o.record = mode }
}

// WithObserve compiles the table for a `tego run --observe`, which installs tier landlock's seccomp filter and
// enforces nothing (SEMANTICS §7): a finding about what that filter does not see holds in TierObserve too. It
// changes no rule of the table.
func WithObserve() CompileOption { return func(o *compileOptions) { o.observe = true } }

// WithTierFlag names the tier `tego run --tier` pins for the run. Compile does not apply it: the selection does,
// after Compile (enforce.Only), and refuses a contract that pins another tier as a --tier conflict. It changes no rule
// of the table; it tells a fix that offers to pin a tier in the contract that the flag must go too.
func WithTierFlag(t backend.Tier) CompileOption { return func(o *compileOptions) { o.tierFlag = t } }

// ReadAggregationWindow is how often a root tier's recorder flushes the reads it aggregates under record: summary
// (internal/runtime/observe.DefaultFlushInterval is this value): a read reaches the record, and the stall check, up
// to this long after it happened (stallReadsUnseen).
const ReadAggregationWindow = 5 * time.Second

// WithRunCommand names the program `tego run` was given on its command line (argv[0]), which the run
// execs in place of the contract's command. That command is the launching user's choice, not the agent's,
// and is granted as the run's own command for that run: an implicit exec entry beside the contract's
// command, with its loader and a script's #! interpreter, as the contract's command gets (R8). A name
// that resolves nowhere adds nothing and is no diagnostic: the run passes it to execve unchanged and ends
// with exit 127, as it always has. The contract hash is unaffected, so the rule it adds is
// RuleTable.RunCommandGrant, an absolute path, which run_start records; the grant covers every exec of that
// file in the run, not only the first.
func WithRunCommand(name string) CompileOption {
	return func(o *compileOptions) { o.runCommand, o.runArgv = name, nil }
}

// WithRunArgv gives the complete command the launcher will run. It preserves
// WithRunCommand's image grant and lets baseline checks inspect its arguments.
func WithRunArgv(argv []string) CompileOption {
	command := slices.Clone(argv)
	return func(o *compileOptions) {
		o.runArgv = slices.Clone(command)
		o.runCommand = ""
		if len(command) > 0 {
			o.runCommand = command[0]
		}
	}
}

// Offline makes an unresolvable host a warning instead of an error; the
// launcher resolves at run start (E18, §7).
func Offline() CompileOption { return func(o *compileOptions) { o.offline = true } }

// DeferMissingPrograms makes a program not on the run's PATH (exec-not-on-path) a warning instead of an error, so
// rules can be saved before the program they name is installed: tego rules import, tego setup's rules step and tego
// rules edit pass it. tego run and tego rules check never do, so a run still refuses until the program is there.
func DeferMissingPrograms() CompileOption { return func(o *compileOptions) { o.deferMissing = true } }

// DeferMissingPaths makes a path the rules name that does not exist (path-missing) a warning instead of an error, for
// rules checked away from their project: tego rules import passes it, and what looks at saved rules before anybody knows
// where they run (nextrun.Context.Unplaced). tego setup checks the paths again in the project it links.
func DeferMissingPaths() CompileOption { return func(o *compileOptions) { o.deferPaths = true } }

// pathMissing reports a missing path: an error, or a warning under DeferMissingPaths.
func (k *compiler) pathMissing(pos Pos, format string, args ...any) *Diagnostic {
	if k.o.deferPaths {
		return k.ds.warnf(pos, CodePathMissing, format, args...)
	}
	return k.ds.errorf(pos, CodePathMissing, format, args...)
}

// WithResolver injects the DNS resolver (tests use a zero-latency fake).
func WithResolver(r Resolver) CompileOption { return func(o *compileOptions) { o.resolver = r } }

// WithContext cancels DNS work and stops scheduling further lookups when ctx ends.
// Compile waits for all started lookups before returning ctx.Err(); a custom Resolver
// must honor its context. The default is context.Background().
func WithContext(ctx context.Context) CompileOption {
	return func(o *compileOptions) { o.ctx = ctx }
}

// WithPATH supplies the PATH the launcher inherits. Compile derives the run's
// effective PATH from it through env.pass/deny/set (I8); it never reads
// os.Getenv itself. Without this option no basename can resolve.
func WithPATH(p string) CompileOption {
	return func(o *compileOptions) { o.path, o.pathSet = p, true }
}

// WithPlannedDirectories is for a setup preview only: these exact fs.write
// directories will be made, with all missing parents, before publication. It skips
// only the missing-parent error; every R10 and protection check still runs. Runtime
// compiles must never use it.
func WithPlannedDirectories(paths []string) CompileOption {
	return func(o *compileOptions) { o.plannedDirectories = slices.Clone(paths) }
}

// WithMadeAtStart is for a check of rules no run is about to start: made says of a path, in the working directory cwd,
// whether a run makes it before it compiles, so an fs.deny_write entry there that is not there yet keeps its row
// (FSRule.Missing) and is not held as a name nobody makes. A run's own compile never passes it: what it could not make
// is then held by its name, or reported (denyWriteNotHeld).
func WithMadeAtStart(made func(cwd, path string) bool) CompileOption {
	return func(o *compileOptions) { o.madeAtStart = made }
}

// WithCwd sets the directory relative fs and exec entries resolve against
// (E28); default os.Getwd at the time of the call.
func WithCwd(dir string) CompileOption { return func(o *compileOptions) { o.cwd = dir } }

// WithHome sets the home directory "~" expands to; default is the process's
// cached real-uid home, checked against passwd, never $HOME or SUDO_UID. CLI callers supply their selected owner home.
func WithHome(dir string) CompileOption { return func(o *compileOptions) { o.home = dir } }

// WithChainAnchor names the chain.log the run will anchor its head in (the
// launcher's AnchorPath), which R10 keeps out of every write entry; default
// ~/.tego/chain.log under the compile's home.
func WithChainAnchor(path string) CompileOption {
	return func(o *compileOptions) { o.chainAnchor = path }
}

// WithOwnBinaries keeps tego's own binaries out of every write entry (R10): exe, the running tego, the tego-control
// beside it, and the tego and tego-control the compile's PATH finds, and warns about a write entry over a PATH directory
// searched before them. exe is "" where the process cannot name it (tego-control runs from a sealed copy), which leaves
// the PATH. The caller passes exe so this package stays free of os.Executable and a test can name any file. With no such
// option a compile, as a library's, knows of no binary and refuses none.
func WithOwnBinaries(exe string) CompileOption {
	return func(o *compileOptions) { o.ownBinaries, o.ownExe = true, exe }
}

// WithRuntimeDir names the XDG_RUNTIME_DIR bases under which the invoking user's runs keep their private directories,
// <base>/tego/<run id> (a generated CODEX_HOME, a last-refusal mirror): R10a keeps every write and ask entry off
// tego's runtime parent under each, <base>/tego, and out of every run's directory there. The CLI and the dashboard
// name the user's logind directory, /run/user/<uid>, whatever their environment says, and $XDG_RUNTIME_DIR when that
// names another (config.RuntimeDirBases, the list the launcher checks): a launcher whose environment lacks the
// variable (plain sudo, cron, ssh without pam_systemd) still protects the directory where the same user's other runs
// keep theirs. "" and a relative path name none; each call adds to the bases already named.
func WithRuntimeDir(bases ...string) CompileOption {
	return func(o *compileOptions) {
		for _, b := range bases {
			if !filepath.IsAbs(b) {
				continue
			}
			if p := filepath.Join(b, RuntimeDirName); !slices.Contains(o.runtimeParents, p) {
				o.runtimeParents = append(o.runtimeParents, p)
			}
		}
	}
}

// RuntimeDirName is tego's directory under $XDG_RUNTIME_DIR, the parent of every run's private directory.
const RuntimeDirName = "tego"

// WithMountInfo sets the mountinfo file the compile print reads; "" disables
// the mount probe.
func WithMountInfo(path string) CompileOption {
	return func(o *compileOptions) { o.mountInfo, o.mountInfoSet = path, true }
}

// WithClock injects the clock NetRule.ResolvedAt is stamped from after a successful lookup.
func WithClock(now func() time.Time) CompileOption { return func(o *compileOptions) { o.now = now } }

// WithDNSTTL sets the TTL handed to the launcher; floored at MinDNSTTL.
func WithDNSTTL(d time.Duration) CompileOption { return func(o *compileOptions) { o.ttl = d } }

// WithTiers names the enforcement tiers this binary can construct (internal/runtime/enforce.Buildable), which
// the composition root knows and this package cannot (ADR 0019). tier: auto then resolves to the highest of
// them the machine ceiling allows, never to a tier the binary does not contain, and RuleTable.Reach lists
// every one of them an auto run may land at. Without it, auto resolves to the ceiling, and Reach holds that
// tier alone.
func WithTiers(tiers ...backend.Tier) CompileOption {
	return func(o *compileOptions) { o.tiers, o.tiersSet = append([]backend.Tier(nil), tiers...), true }
}

// WithNamePrediction includes name entries for offline root-tier predictions even when
// the caller cannot launch at those tiers. It leaves the launch reach and selected tier unchanged.
// Launchers must use their ordinary reach (ADR 0043).
// onUnavailable reports each place whose permissions prevent constructing that prediction, with how far what lies
// behind it can reach (NameCut).
func WithNamePrediction(onUnavailable func(NameCut)) CompileOption {
	return func(o *compileOptions) {
		o.predictNames = true
		o.namePredictionUnavailable = onUnavailable
	}
}

// RootTiersOnly says the table answers root-tier predictions alone (compile --test --tier cgroup,bpflsm run by a normal
// user), beside WithNamePrediction: a deny_read pattern's folder of another account's that this user may not list,
// and root lists, is the prediction's unknown, not an error of this user's own landlock run.
func RootTiersOnly() CompileOption { return func(o *compileOptions) { o.rootTiersOnly = true } }

// compiler holds one Compile call's state; nothing outlives the call.
type compiler struct {
	// mt is the mount table, read once per compile and shared by every check that reads it (mountTable).
	mt   *mountTable
	c    *Contract
	m    *config.Machine
	o    compileOptions
	ds   diags
	rt   *RuleTable
	top  string
	cpos Pos // a position for findings that have no field: the contract file, line 1
	// nestedWrite is the write entry that covers each deny_read target at or beneath one, by the target's path
	// (unenforced), which heldReads turns into RuleTable.Reads.Nested.
	nestedWrite map[string]writePath
	// agentsLink is the first link on a path's way that lies in a folder an agent may write, and which agent, "" for none:
	// it may make the link lead elsewhere (ADR 0207). Set by fs (fsBuilder.findAgentsLinks).
	agentsLink func(path string) (link, whose string)
	// envTemplates are the template names the .env scan found, which both built-in name entries' users except: the
	// plane's rows and held reads (BuiltInEnvEntries).
	envTemplates []string
	// buildCapped says tier: auto resolved below the machine's ceiling because this binary builds no
	// higher tier (WithTiers): tier landlock is then this build's limit, not what the contract or the
	// machine config asked for.
	buildCapped bool
	// askScope derives protected targets without granting write authority.
	askScope bool
	// askDenyWrite is the fs.deny_write entries only an fs.ask scope covers (compileDenyWrite): fsAsk adds them to
	// RuleTable.AskDenyWrite, so no approval opens them.
	askDenyWrite []FSRule
	// linked is what the linked-file search beneath the deny_write directory targets met (searchDenyWriteLinked), which
	// keyDenyWriteLinked decides on once every fs entry is in the table.
	linked *linkSearch
	// execHelpers are the helper images exec() granted for a row with a helper closure (ADR 0048 (2)).
	execHelpers []string
	// uutils are the files execIdentities recognised as the Rust core tools, by identity, which ExecCommands.Uutils
	// carries to the matcher.
	uutils map[execmatch.ID]execmatch.UutilsFile
	// contractWalked is the contract file's path as Load opened it, made absolute and never cleaned (asWalked): R10
	// walks it for every name on the way to the contract (RuleTable.ContractPath is the file it names).
	contractWalked string
	// written is the contract as the author wrote it, kept by compileLive when it swaps c for a copy with the fence merged
	// in: the exec.deny and exec.ask lists a wrapper walk compares a derived file with are these, never the copy's, from
	// which a fence entry took a deny out (ADR 0125 decision 2). nil when no fence was merged.
	written *Contract
	// fenceHeld are the exec fence entries held as the store file they lead to (liveExecStore), which exec() walks for
	// the files their wrappers start.
	fenceHeld []fenceHeld
	// acc is who the compile walks for (newAccess), which tells a permission refusal of the agent's from the tree's.
	acc *access
	// probeErrs are the first probes of a path the kernel did not answer (probeFailed), at most maxProbeRefusals, each of
	// another path, which refuse the compile before its table is returned (probeRefusal).
	probeErrs []*probeError
	// heldTargets are the deny_write targets, built in and declared, that hold names (FSRule.Names), which heldNamesFit
	// fits into the plane's map once the listeners and the built-in refusals' names are known.
	heldTargets []denyTarget
	// declaredDW is the contract's own fs.deny_write entries (compileDenyWrite), for the ones giveWay leaves out.
	declaredDW *declaredDenyWrites
	// harnessUnheld is the harness places not made yet at the root of each write entry that is neither a repository nor
	// the working folder, by the entry's resolved path, which startAgainWritable names.
	harnessUnheld map[string][]heldPlace
}

// Compile turns a loaded contract and the machine ceilings into a RuleTable:
// limits clamped (R11), tier and capture resolved (R14), env rules applied
// (R12), fs entries resolved with their implicit companions (R6, R7, R9,
// R10), exec entries resolved on the run's PATH with their loaders (R8), and
// hosts resolved through a bounded pool (§9). err is nil iff every diagnostic
// is a warning; the table is nil on error. Hash is taken before any clamp so
// it is the same on every machine (R13, I3).
func Compile(c *Contract, m *config.Machine, opts ...CompileOption) (*RuleTable, []Diagnostic, error) {
	return compileContractHiding(c, m, nil, opts...)
}

// compileContractHiding is compileContract and, when the machine's $TEGO_CONFIG value is not a place (config.EnvPlace), hides the
// value in every message the compile made: the R10 findings about the machine config's layer file name its path, and
// a value with a control character or a ".." in it is never printed (pkg/spec/identity's envtext.go, rule (b)).
func compileContractHiding(c *Contract, m *config.Machine, replay *BaselineReplay, opts ...CompileOption) (*RuleTable, []Diagnostic, error) {
	rt, list, err := compileContract(c, m, replay, opts...)
	if m == nil || m.Sources == nil || m.Sources.EnvFile == "" || config.EnvPlace(m.Sources.EnvFile) {
		return rt, list, err
	}
	value := m.Sources.EnvFile
	for i := range list {
		list[i].Message = config.HideUnplaced(list[i].Message, value)
		list[i].Fix = config.HideUnplaced(list[i].Fix, value)
	}
	if err != nil {
		if text := config.HideUnplaced(err.Error(), value); text != err.Error() {
			err = &hiddenValueError{err: err, text: text}
		}
	}
	return rt, list, err
}

// hiddenValueError is an error whose text is text, not its wrapped error's (compileContract).
type hiddenValueError struct {
	err  error
	text string
}

func (e *hiddenValueError) Error() string { return e.text }
func (e *hiddenValueError) Unwrap() error { return e.err }

func compileContract(c *Contract, m *config.Machine, replay *BaselineReplay, opts ...CompileOption) (*RuleTable, []Diagnostic, error) {
	if c == nil || !c.loaded {
		return nil, nil, fmt.Errorf("agent: Compile: %w", ErrNotLoaded)
	}
	if c.materialized {
		return nil, nil, errors.New("agent: Compile: an effective contract cannot be materialized again; compile its source contract")
	}
	if m == nil {
		return nil, nil, errors.New("agent: Compile: nil machine")
	}
	if replay == nil && !m.BaselineKnown() {
		var reasons []string
		for _, layer := range m.LayerSources() {
			if layer.State == config.LayerUnknown {
				reasons = append(reasons, layer.Layer.String()+" layer "+layer.File+": "+layer.Reason)
			}
		}
		var ds diags
		ds.errorf(Pos{}, CodeBaselineUnknown, "machine baseline is UNKNOWN and cannot decide agent rules: %s", strings.Join(reasons, "; ")).
			fix("repair the unreadable or untrusted config layers, then load them successfully before compiling")
		return nil, ds.list, firstError(ds.list)
	}
	k := &compiler{c: c, m: m, top: c.file, cpos: Pos{File: c.file, Line: 1}}
	for _, opt := range opts {
		opt(&k.o)
	}
	if replay != nil && replay.known && replay.snapshot != nil {
		k.o.home = replay.snapshot.Owner.Home
		k.o.ownerUID, k.o.ownerSet = replay.snapshot.Owner.UID, true
	}
	k.acc = newAccess(&k.o)
	if err := k.defaults(); err != nil {
		return nil, nil, err
	}
	if err := k.o.ctx.Err(); err != nil {
		return nil, nil, err
	}
	hash, err := c.Hash()
	if err != nil {
		return nil, nil, err
	}
	// The contract file is where Load's open of its path landed: the path as given, never cleaned lexically, which R10
	// walks for every name on the way (walkTarget), and the file it names, which run_start records and the .env scan starts beside.
	// k.abs cleaned it, and <dir>/lnk/../agent.yaml, which Load read beside lnk's target, became <dir>/agent.yaml, a
	// file that does not exist: an entry over the one read compiled, and the run rewrote its own contract (RS5-2).
	k.contractWalked = k.asWalked(c.file)
	place, ok, err := k.acc.walkedPath(k.contractWalked)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: Compile: the kernel did not answer where the contract path %s leads (%w); compile again", k.contractWalked, err)
	}
	if !ok {
		return nil, nil, fmt.Errorf("agent: Compile: the contract path %s cannot be placed as the kernel walks it (a link "+
			"before a \"..\" that does not resolve); give the contract's path without \"..\"", k.contractWalked)
	}
	k.rt = &RuleTable{Hash: hash, EffectiveHash: hash, Contract: c, EffectiveContract: c, Profiles: c.Profiles(), ContractPath: place, Home: k.o.home, Cwd: k.o.cwd,
		agentUID: k.acc.agent, adopted: k.o.adopted}
	var baselineErr error
	if replay != nil {
		baselineErr = k.materializeReplay(replay)
	} else {
		baselineErr = k.materializeBaseline()
	}
	if baselineErr != nil {
		return nil, k.ds.list, baselineErr
	}
	if k.rt.Baseline != nil && k.rt.Baseline.Applied {
		validateExec(&k.ds, k.c)
	}
	k.limits()
	k.tierAndCapture()
	k.businessRules()
	k.gateConfig()
	k.askConfig()
	k.http()
	k.proxyPolicy()
	k.budgetsUnseenUnderRecordOff()
	k.forwarderOnly()
	k.budgetsUnmetered()
	k.budgetsUncounted()
	k.modelBypassLowered()
	k.env()
	k.secretEnv()
	k.devShellUnderSudo()
	k.cargoTargetMissing()
	k.ownState()
	// ADR 0125: an Adjustable contract's fence becomes ordinary allow entries before any fs, net or exec table is
	// built, so every kernel layer compiles the contract plus the fence. With no live: key it changes nothing.
	live := k.compileLive()
	k.builtInDenyReadPatterns()
	k.fs()
	if c.FS != nil && c.FS.AppArmorAssumeRootNamespace {
		k.ds.warnf(k.pos("fs.apparmor_assume_root_namespace"), CodeUnenforced, "best effort (%s): %s; run_start.best_effort records this opt-in", BestEffortAppArmorNamespace, bestEffortWhy[BestEffortAppArmorNamespace]).
			fix("leave this false unless the container administrator accepts the risk and establishes root AppArmor policy-namespace visibility")
	}
	k.fsAsk()
	k.fsAskRead()
	k.builtinRefusals() // after contract entries: no contract can remove these
	k.builtinFIFOs()
	k.mountAliases() // after every pass that adds an fs entry, before those that read them
	k.heldReads()    // after the fs.ask_read entries, which may replace a built-in deny_read, and before the exec grants
	k.reasonReads()  // after heldReads and before stallReadsUnseen, which asks what the filter notifies
	// After every pass that adds an fs entry: the plane keys one row per file.
	k.keyDenyWriteLinked()
	k.stallReadsUnseen() // after the fs entries: what the filter notifies depends on the gate and the ask entries
	k.nameAskWarnings()
	k.exec()
	k.execResolved()
	k.execAnonymousOptOut()
	k.denyReadUnderExecDirs()
	k.execInsideDenyRead()
	k.execLinks()
	k.denyLinks()
	k.askReadEnforced()
	k.otherNamesEnforced() // after heldReads and the exec grants, which settle what refuses each other name
	k.execUnderWrite()
	k.execSharedWritable()
	k.execOverRuntimeDir()
	k.execMulticall()
	k.execMapNative()
	k.execCommands()
	k.devShellWritable() // ADR 0174 D12 condition 9: every contract, with or without a package: entry
	k.nixConfigWritable()
	k.startAgainWritable()
	k.execAssurance()
	k.net()
	k.unixLinks()
	k.warnModelUnreached()
	k.dnsPolicy()
	k.listenerControl()
	k.ownServers()
	k.networkControlTier()
	if err := k.o.ctx.Err(); err != nil {
		return nil, k.ds.list, err
	}
	k.builtinContainerAliases()
	k.builtinPeerNames()
	k.heldNamesFit() // after every name the plane keys beside the deny_write set's: the listeners and the built-in refusals'
	k.containerSocketWarning()
	k.daemonSocketEscape()
	k.nameServiceEntries()
	k.storePathWarnings()
	k.storeDenyReadWarnings()
	wslRefused := k.wslLauncherRefused() // on WSL, before builtinRefusedAllows, which leaves its entries alone
	k.builtinRefusedAllows(wslRefused)   // after builtinContainerAliases: ADR 0113's built-ins always win over net.allow
	k.hostSocketsReachable()
	k.harness()
	k.credentialsAndRelayTier() // ADR 0126: after tierAndCapture, which resolved the run's capture
	k.modelRoutesTier()         // ADR 0127, as credentials
	k.relayAttachConflict()
	k.relayServerWritable()
	k.markLive(live)
	k.baselineEnvConflicts()
	if replay == nil {
		k.baselineTopology()
	}
	k.baselineConflicts()
	k.baselineRules()
	k.denyWriteThrough() // after every pass that adds a deny_write row, the baseline's (keepBaselineDenyWrite) included
	// ADR 0033: no_new_privs is set at every tier, and `setuid: true` is a root tier's opt-out of it. Tier 1
	// runs unprivileged, where the flag is what lets it install Landlock and seccomp at all.
	// A contract or machine config that holds the run at landlock contradicts setuid: true; an auto contract
	// that may land there (a non-root run, or a build with no root tier) keeps no_new_privs at that tier, and
	// the launcher does not honor the opt-out there either (internal/runtime childSpec).
	if c.Setuid {
		switch {
		case k.rt.Tier == backend.TierLandlock && !k.buildCapped:
			k.ds.errorf(k.pos("setuid"), CodeSchema, "setuid: true needs a root tier: at tier landlock no_new_privs is mandatory").
				fixByLevels("pin tier: cgroup, or drop setuid:", "drop setuid:")
		case k.rt.Tier != backend.TierLandlock:
			k.ds.warnf(k.pos("setuid"), CodeUnenforced, "setuid: true lets a setuid binary inside the run gain root, and a root agent keeps every root power Landlock and the filter do not mediate (setns, perf_event_open, ioperm); under a net: section it never holds CAP_NET_ADMIN, so `sudo ip route add` and the like fail").
				fix("drop setuid: unless the agent must run sudo or another setuid program")
		}
		if k.mayLand(backend.TierLandlock) && (k.rt.Tier != backend.TierLandlock || k.buildCapped) {
			k.ds.warnf(k.pos("setuid"), CodeUnenforced, "setuid: true has no effect in the landlock tier, where no_new_privs is always set").
				fixByLevels("pin a root tier, or drop setuid:", "drop setuid:").ofLevel().only(backend.TierLandlock)
		}
	}
	if c.IOUring && k.mayLand(backend.TierLandlock) {
		k.ds.warnf(k.pos("io_uring"), CodeIOUring, "io_uring: true has no effect in the landlock tier; io_uring stays refused (ENOSYS)").
			fixByLevels("pin a root tier or drop io_uring:", "drop io_uring:").only(backend.TierLandlock)
	}
	k.probeRefusal() // last, so every stage's probes are in
	SortDiagnostics(k.ds.list, k.top)
	if err := firstError(k.ds.list); err != nil {
		return nil, k.ds.list, err
	}
	return k.rt, k.ds.list, nil
}

// Preserve user.Current's process-cached identity and error, while refusing its
// pure-Go USER/HOME fallback. SUDO_UID chooses config discovery's owner, not a
// library compile's implicit home. Once established, the compiler must not move
// protections to another home after a passwd or process-credential change.
var currentUser = compilerUserLookup(user.Current, os.Getuid, config.LookupPasswd)

func compilerUserLookup(current func() (*user.User, error), realUID func() int, lookup func(int) (*user.User, error)) func() (*user.User, error) {
	return sync.OnceValues(func() (*user.User, error) {
		u, err := current()
		if err != nil {
			return nil, err
		}
		uid := realUID()
		if u == nil || u.Uid != strconv.Itoa(uid) {
			return nil, fmt.Errorf("cached process user differs from real uid %d; pass WithHome explicitly", uid)
		}
		trusted, err := lookup(uid)
		if err != nil {
			return nil, err
		}
		if trusted == nil || trusted.Uid != u.Uid || trusted.HomeDir != u.HomeDir {
			return nil, fmt.Errorf("cached process home differs from the passwd entry for uid %d; pass WithHome explicitly", uid)
		}
		// Do not retain a mutable pointer supplied by a lookup implementation.
		result := *u
		return &result, nil
	})
}

func (k *compiler) defaults() error {
	o := &k.o
	if o.ctx == nil {
		o.ctx = context.Background()
	}
	if o.cwd == "" && o.caller != nil {
		if o.caller.CwdError != "" {
			return fmt.Errorf("agent: Compile: the current directory cannot be named (deleted? cd to one that exists): %s", o.caller.CwdError)
		}
		o.cwd = o.caller.Cwd
	}
	if o.cwd == "" && o.caller == nil {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("agent: Compile: the current directory cannot be named (deleted? cd to one that exists): %w", err)
		}
		o.cwd = wd
	}
	if o.caller != nil && o.home == "" {
		if o.caller.HomeError != "" {
			return fmt.Errorf("agent: Compile: looking up the invoking uid: %s", o.caller.HomeError)
		}
		o.home = o.caller.Home
	}
	if o.home == "" && o.caller == nil {
		u, err := currentUser()
		if err != nil {
			return fmt.Errorf("agent: Compile: home directory of the invoking user: %w", err)
		}
		if u.HomeDir == "" {
			return fmt.Errorf("agent: Compile: the passwd database names no home directory for uid %s; give the user one there (a library caller passes WithHome)", u.Uid)
		}
		o.home = u.HomeDir
	}
	if o.chainAnchor == "" {
		if o.home != "" {
			o.chainAnchor = filepath.Join(o.home, ".tego", "chain.log")
		} else if root := k.m.LedgerRoot.Value; root != "" && root != "~" && !strings.HasPrefix(root, "~/") {
			// Match the launcher's no-home anchor beside the selected ledger root.
			o.chainAnchor = filepath.Join(filepath.Dir(k.abs(root)), "chain.log")
		}
	}
	if !o.mountInfoSet {
		o.mountInfo = DefaultMountInfo
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.ttl == 0 {
		o.ttl = DefaultDNSTTL
	}
	if o.ttl < MinDNSTTL { // E19
		o.ttl = MinDNSTTL
	}
	if o.dnsTimeout == 0 {
		o.dnsTimeout = DefaultDNSTimeout
	}
	if o.dnsParallel == 0 {
		o.dnsParallel = DefaultDNSParallel
	}
	if !o.socketSet {
		o.socketUID = -1
	}
	if o.resolver == nil {
		o.resolver = net.DefaultResolver
	}
	return nil
}

// pos returns the position of a contract field, or the file's first line.
func (k *compiler) pos(key string) Pos {
	if p, ok := k.c.origins[key]; ok {
		return p
	}
	return k.cpos
}

// abs resolves "~/", relative paths against the run's cwd (E28) and cleans.
// It is purely lexical: use resolve for anything that has to agree with the
// inode the kernel will pin.
func (k *compiler) abs(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if k.o.home == "" {
			k.ds.errorf(k.cpos, CodePathMissing, "path %q needs a home directory, but the invoking uid has no passwd home", p).
				fix("use an absolute path; for ledger_root, set an absolute path in TEGO_CONFIG; or give the uid a passwd home (library callers pass WithHome)")
			return ""
		}
		p = filepath.Join(k.o.home, p[1:])
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(k.o.cwd, p)
	}
	return filepath.Clean(p)
}

// asWalked is p made absolute as the kernel's walk of it is (a relative path against the run's cwd, a "~" as the name
// of a directory there: a shell expands it, an open does not) and never cleaned, for a path a loader opens as given
// (the contract file, the user registry): the walk takes a ".." after a link from the link's target, where
// filepath.Clean removes the link's name. R10 walks it as that open did (walkTarget), and
// WalkedPath spells the place it names.
func (k *compiler) asWalked(p string) string {
	if !filepath.IsAbs(p) {
		return strings.TrimSuffix(k.o.cwd, "/") + "/" + p
	}
	return p
}

// resolve follows every symlink in an absolute path so a containment check
// compares the subtree the rule governs. The run opens each entry O_PATH with
// no O_NOFOLLOW, which follows the link and pins its target (E8), so a
// lexical comparison of declared names answers a different question from the
// one the kernel will: a write entry that is a symlink into the ledger root,
// or one whose target encloses a deny_read entry, escapes an unresolved R10
// or unenforced check entirely.
//
// A path that does not exist yet (the write directory run creates) resolves
// through its parent, the same shape the landlock backend's resolveTarget
// uses, and one whose parent is missing too where the walk lands once the
// missing directories are made (placePath). A path no walk
// places falls back to itself; R10, which must keep every entry off its
// targets, refuses such a target instead (writeTarget.placed). The walk is
// the kernel's (resolvePath), since many of these paths lie where the agent
// writes: filepath.EvalSymlinks
// re-walked the path from the root at every component. One kernel walk still
// follows up to 40 links of up to 4095 bytes each, so a chain the agent
// planted makes one call cost tens of milliseconds; the number of calls is
// the contract's, and the .env scan, whose results the agent can multiply,
// resolves at most envScanMaxLinks links and refuses a tree with more (builtIn,
// I6), with its guard as the backstop (scanGuardTime).
//
// In an offline root-tier prediction a walk a permission failure stops is one root's walk finishes, perhaps
// elsewhere: walkCut reports it (compiler.namePredictionUnavailable), whichever stage asked (a write entry, an exec
// entry, a built-in, Tego's own state). A walk the kernel did not answer refuses the compile (place).
func (k *compiler) resolve(p string) string {
	k.walkCut(p)
	return k.place(p)
}

// place is where the kernel's walk of p leads (placePath), or p itself when no walk places it, for a stage that
// compares the place and reports no cut to a prediction. A probe the kernel did not answer is kept (probeFailed), and
// the answer is placePath's fallback, which the refusal keeps out of any table.
func (k *compiler) place(p string) string {
	r, _, err := k.acc.placePath(p)
	k.probeFailed(err)
	return r
}

// walked is WalkedPath for a compile: a read of its placement the machine failed refuses the compile (probeFailed).
func (k *compiler) walked(p string) (string, bool) {
	w, ok, err := k.acc.walkedPath(p)
	k.probeFailed(err)
	return w, ok
}

// walkTarget is walkTarget for a compile: a read of the walk the machine failed refuses the compile (probeFailed).
func (k *compiler) walkTarget(p string) targetWalk {
	w := k.acc.walkTarget(p)
	k.probeFailed(w.failed)
	return w
}

// look is the file type at path (statMode) for a compile stage that decides whether a rule exists by it, stat's when
// follow is set, else lstat's: a failure that is not the path's own answer refuses the compile (probeFailed), and the
// stage goes on as if nothing were there.
func (k *compiler) look(path string, follow bool) (uint32, error) {
	mode, err := statMode(path, follow)
	op := "lstat"
	if follow {
		op = "stat"
	}
	k.probeFailed(k.acc.failure(op, path, err))
	return mode, err
}

// maxProbeRefusals is how many failed probes, each of another path, the refusal names (probeRefusal): a tree an earlier
// run filled with such places is then cleared a few at a time, not one compile per place.
const maxProbeRefusals = 4

// probeFailed keeps err when it is a probe the kernel did not answer (probeError), of a path none kept before it names
// and, for a place of the agent's own, of a place none kept before it names (four built-ins beneath one locked folder
// are one refusal), while fewer than maxProbeRefusals are kept. The stage that met it goes on with the answer it fell
// back to; probeRefusal refuses the compile before any table is returned.
func (k *compiler) probeFailed(err error) {
	var pe *probeError
	if !errors.As(err, &pe) || len(k.probeErrs) == maxProbeRefusals {
		return
	}
	if slices.ContainsFunc(k.probeErrs, func(e *probeError) bool {
		return e.path == pe.path || (pe.locked != "" && e.locked == pe.locked)
	}) {
		return
	}
	k.probeErrs = append(k.probeErrs, pe)
}

// probeRefusal refuses the compile when probes of a path went unanswered (probeFailed), one error for each kept. The
// stage that met one fell back to an answer the failure made, the link itself where the walk leads elsewhere or nothing
// where something is, so its table would hold a rule where this machine's state put it, not where the tree's walk
// leads: the same tree must give the same table, or the same refusal. A failure of the machine (ENOMEM, a full
// descriptor table, a disk's or a server's error) is refused with the advice to compile again; a place /proc/self/fd
// cannot name, a place of the agent's own whose mode takes its owner's read or search away (access.refused) and a value
// through a link of the walking process (opMagic), which the tree makes at every compile, with what ends each.
func (k *compiler) probeRefusal() {
	for _, e := range k.probeErrs {
		k.refuseProbe(e)
	}
}

// refuseProbe is probeRefusal's error for the one failed probe e.
func (k *compiler) refuseProbe(e *probeError) {
	if e.unnamed() {
		k.ds.errorf(k.cpos, CodeUnenforced, "the walk of %s reaches a place spelled with %d bytes or more, which /proc/self/fd "+
			"does not name, so the contract is not compiled: a rule is held at the place the kernel names, and this one has none", strconv.Quote(e.path), pathMax).
			fix("remove the link that leads there, or move what it leads to nearer to /; the refusal comes back at every compile until then")
		return
	}
	if e.op == opMagic {
		k.ds.errorf(k.cpos, CodeUnenforced, "%s holds %s, whose walk passes a link that leads where the process walking it "+
			"stands (/proc/self, /proc/<pid>, /dev/fd), so the contract is not compiled: git walks it from where git stands, "+
			"which compile cannot place", strconv.Quote(e.path), strconv.Quote(e.value)).
			fix("replace the value in %s with the path it should name, or remove it; the refusal comes back at every compile until then", e.path)
		return
	}
	if e.locked != "" {
		k.refuseLocked(e)
		return
	}
	if e.unconfirmed {
		k.ds.errorf(k.cpos, CodeUnenforced, "the walk of %s answered %q (%s), and a second look at it did not, so the contract is "+
			"not compiled: the tree changed between compile's two looks, and an answer made of the first would leave out what "+
			"lies there", strconv.Quote(e.path), e.err.Error(), e.op).
			fix("compile again; an answer that comes back at every compile is a file system's or a security module's that gives " +
				"it to one look alone: find which and change it")
		return
	}
	if e.unpinned && e.unmapped != "" {
		k.ds.errorf(k.cpos, CodeUnenforced, "the walk of %s was refused (%s: %v) at %s, whose owner this FUSE or network file "+
			"system shows as a uid it gives an owner it cannot map (the overflow uid, /proc/sys/fs/overflowuid; 65534; 4294967294; "+
			"nobody's): the owner the mount shows is not the account its server checks, so the contract is not compiled: compile "+
			"cannot tell a place of another account's from one of the agent's there",
			strconv.Quote(e.path), e.op, e.err, strconv.Quote(e.unmapped)).
			fix("fix the mount's uid mapping so it shows each file's owner (NFSv4: one idmap domain on the client and the server; " +
				"a FUSE mount: its uid mapping option, such as sshfs's -o idmap=user), or keep the files the rules protect on a " +
				"local file system; the refusal comes back at every compile until then")
		return
	}
	if e.unpinned {
		why, causes := "a second walk found no folder or mode that explains it", ","
		if e.changed != "" {
			why = strconv.Quote(e.changed) + ", " + e.changedAs + ", changed while the compile ran"
		}
		if e.upFrom != "" {
			// The walk takes ".." without reading the folder it leaves, whose search the kernel's walk asks.
			why += " (the walk leaves " + strconv.Quote(e.upFrom) + " by \"..\", whose search the second walk does not ask)"
			causes = ", the search of " + e.upFrom + ", which the walk leaves by \"..\","
		}
		d := k.ds.errorf(k.cpos, CodeUnenforced, "the walk of %s was refused (%s: %v), and %s, so the contract is not compiled: the tree "+
			"changed between compile's two looks, or the walk passes more names or links than compile follows",
			strconv.Quote(e.path), e.op, e.err, why)
		if strings.HasPrefix(e.changedAs, "another account's") {
			// Its owner working in it changes it: a compile passes once it has been quiet for accessSince's two seconds.
			d.fix("compile again once %s has been quiet for two seconds: another account's place that its owner works in "+
				"changes while a compile runs", e.changed)
			return
		}
		d.fix("compile again; a refusal that comes back at every compile is a security module that refuses a look at the last name "+
			"of %s%s or a link on its way whose text spells more than %d names: find which and change it", e.path, causes, unixPlaceNames)
		return
	}
	if e.leased() {
		k.ds.errorf(k.cpos, CodeUnenforced, "a process holds a lease or a lock on %s, a file of this user's that compile reads to "+
			"say which rules hold, so the contract is not compiled: compile cannot read it while the lease lasts", strconv.Quote(e.path)).
			fix("compile again once the process that holds it has let go; one an earlier run left behind holds it until it is ended")
		return
	}
	k.ds.errorf(k.cpos, CodeUnenforced, "the kernel did not answer where the walk of %s leads (%s: %v), so the contract is not "+
		"compiled: an answer made of the failure would put a rule where this machine's state put it, not where the walk leads",
		strconv.Quote(e.path), e.op, e.err).
		fix("compile again; if it is refused again, find what keeps the kernel from answering for that path: a FUSE mount whose " +
			"daemon has ended answers ENOTCONN (unmount it), a security module EPERM, and memory, open files, a disk's or a network " +
			"file system's errors the rest")
}

// refuseLocked is refuseProbe's error for a place of the agent's own that refused e's look (access.refused): a folder
// whose search or listing its owner's mode takes away, or a file whose read it does, or, to a compile that runs as
// another uid (a root tier), whatever its bits, and there another account's place too whose other bits, or group bits
// of a group of the agent's, let in what was refused. Only the owner or root can give it back, so the fix says how,
// and that nothing else ends the refusal.
func (k *compiler) refuseLocked(e *probeError) {
	what, hides, give := "folder", "what lies beneath that folder", "read and search on it: chmod u+rx %s (it changes only the owner's own bits)"
	if e.lockedFile {
		what, hides, give = "file", "what that file says", "read on it: chmod u+r %s (it changes only the owner's own bit)"
	}
	if e.notOwner {
		others := "chmod o+rx %s"
		if e.lockedFile {
			others = "chmod o+r %s"
		}
		whose := "a " + what + " of the agent's that refuses this compile, which runs as another uid than its owner"
		switch {
		case e.ownerUnread:
			whose = "a " + what + " that refuses this compile the look at its owner too, and the compile runs as another uid than the agent's"
		case e.othersIn:
			whose = "a " + what + " of another account's whose bits for others, or for its group where the agent is in that group, " +
				"may let the agent in, which refuses this compile, and the compile runs as another uid than the agent's"
		}
		d := k.ds.errorf(k.cpos, CodeUnenforced, "the walk of %s meets %s, %s (a home exported with root_squash judges root as another "+
			"account, and a FUSE mount without allow_root refuses it), so the contract is not compiled: compile cannot see %s, "+
			"so it cannot say which rules hold there", strconv.Quote(e.path), strconv.Quote(e.locked), whose, hides)
		if e.othersIn {
			// Another account's place is not the person's to open: a mode that let other accounts in would open it to all.
			d.fix("%s belongs to another account: ask its owner, or leave it out of the write entries and of the folder the run "+
				"starts in (the .env scan walks both); the refusal comes back at every compile until then", e.locked)
			return
		}
		d.fix("export the home without root_squash, mount it with allow_root, or let other accounts in ("+others+"); the refusal "+
			"comes back at every compile until then", e.locked)
		return
	}
	where := strconv.Quote(e.locked) + " is a " + what + " of this user's that its owner may not "
	if e.path != e.locked {
		where = "the walk of " + strconv.Quote(e.path) + " passes " + strconv.Quote(e.locked) + ", a " + what + " of this user's that its owner may not "
	}
	may := "search or list"
	if e.lockedFile {
		may = "read"
	}
	k.ds.errorf(k.cpos, CodeUnenforced, "%s%s, so the contract is not compiled: compile cannot see %s, so it cannot say which rules hold there",
		where, may, hides).
		fix("give its owner back "+give+"; the refusal comes back at every compile until then", e.locked)
}

// limits applies R11: each contract value is kept when at or below the machine ceiling, else the ceiling
// stands with a limit-above-machine warning; an unset field inherits the ceiling. An unbounded ceiling is
// nil, never a zero value, so an operator can set a ceiling of exactly 0 and have it enforced (E12).
//
// Each field also records in ResolvedLimits.Set whether anyone asked for a budget at all, because the
// resolved number cannot say so on its own: a ceiling of exactly 0 resolves to the same 0 as "nobody set
// this", and every consumer downstream would read the tightest budget as no budget (E16).
func (k *compiler) limits() {
	l, ceil := k.c.Limits, k.m.Limits
	r := &k.rt.Limits
	// mark records that this dimension was asked for, whatever number it resolved to.
	mark := func(key BudgetSet, present bool) {
		if present {
			r.Set |= key
		}
	}

	cpu, ok := clampCPU(k, l.CPU, cpuCeiling(ceil.CPU))
	r.CPU = cpu
	mark(BudgetCPU, ok)

	weight, ok := clamp(k, "cpu_weight", l.CPUWeight, ceilPtr[int, int](ceil.CPUWeight))
	r.CPUWeight = weight
	mark(BudgetCPUWeight, ok)

	mem, ok := clamp(k, "memory", l.Memory, ceilPtr[config.ByteSize, ByteSize](ceil.Memory))
	r.MemoryB = int64(mem)
	mark(BudgetMemory, ok)

	high, ok := clamp(k, "memory_high", l.MemoryHigh, ceilPtr[config.ByteSize, ByteSize](ceil.MemoryHigh))
	r.MemoryHigh = int64(high)
	mark(BudgetMemoryHigh, ok)

	// memory_high is a throttle point and can never sit above the resolved memory cap; a memory ceiling of
	// exactly 0 is a real cap, so the comparison uses the presence of a cap, not its value.
	if r.Bounded(BudgetMemory) && r.MemoryHigh > r.MemoryB {
		// Three ways to get here. The contract wrote memory_high: Load refuses one above the contract's own
		// memory, so the cap is the machine's memory ceiling, and the message names that layer, as R11's does.
		// The contract did not: memory_high is the machine's memory_high ceiling, and the cap is either the
		// contract's own memory (kept under the memory ceiling) or, both being the machine's, its memory
		// ceiling. Neither is the contract's memory_high, so the warning says whose value is whose.
		high, capB := ByteSize(r.MemoryHigh).String(), ByteSize(r.MemoryB).String()
		switch {
		case l.MemoryHigh != nil:
			k.ds.warnf(k.pos("limits.memory_high"), CodeLimitAboveMachine, "limits.memory_high %s is above the memory ceiling %s from %s; kept at %s",
				high, capB, k.limitSource("memory"), capB).
				fix("lower limits.memory_high to %s or below, or raise the machine's memory ceiling", capB)
		case l.Memory != nil && (!ceil.Memory.Bounded || int64(*l.Memory) <= int64(ceil.Memory.Value)):
			k.ds.warnf(k.pos("limits.memory"), CodeLimitAboveMachine, "the machine's memory_high ceiling %s from %s is above this contract's limits.memory %s; throttling at %s",
				high, k.limitSource("memory_high"), capB, capB).
				fix("set limits.memory_high to %s or below, or lower the machine's memory_high ceiling", capB)
		default:
			k.ds.warnf(k.pos("limits.memory"), CodeLimitAboveMachine, "the machine's memory_high ceiling %s from %s is above its memory ceiling %s from %s; throttling at %s",
				high, k.limitSource("memory_high"), capB, k.limitSource("memory"), capB).
				fix("lower the machine's memory_high ceiling to %s or below, or raise its memory ceiling", capB)
		}
		r.MemoryHigh = r.MemoryB
	}

	k.warnBelowStart(l)

	pids, ok := clamp(k, "pids", l.Pids, ceilPtr[int, int](ceil.Pids))
	r.Pids = pids
	mark(BudgetPids, ok)
	if l.Pids != nil && *l.Pids < minStartPids {
		k.ds.errorf(k.pos("limits.pids"), CodeLimitBelowStart, "limits.pids %d cannot start a run: tego's own stage holds at least %d tasks in the run's cgroup before the agent exists, and below that it dies with a Go stack dump", *l.Pids, minStartPids).
			fix("set limits.pids to %d or more, and count the agent's own processes and threads on top", minStartPids)
	}
	k.warnCeilingBelowStart(l)

	tokens, ok := clamp(k, "tokens", l.Tokens, ceilPtr[int64, int64](ceil.Tokens))
	r.Tokens = tokens
	mark(BudgetTokens, ok)

	cost, ok := clamp(k, "cost_usd", l.CostUSD, ceilPtr[float64, float64](ceil.CostUSD))
	r.CostUSD = cost
	mark(BudgetCostUSD, ok)

	wall, ok := clamp(k, "wall", l.Wall, ceilPtr[time.Duration, Duration](ceil.Wall))
	r.Wall = time.Duration(wall)
	mark(BudgetWall, ok)
	if l.Wall != nil && l.StallAfter == nil {
		k.ds.warnf(k.pos("limits.wall"), CodeWallHardCap, "limits.wall %s is a hard cap on the run's whole time: it ends the run at that mark even while the agent is working or the person is typing", l.Wall).
			fix("for an interactive session set limits.stall_after (the person's typing counts as activity) and keep wall for a bound on the whole job").plainNote()
	}

	stall, ok := clamp(k, "stall_after", l.StallAfter, ceilPtr[time.Duration, Duration](ceil.StallAfter))
	r.StallAfter = time.Duration(stall)
	mark(BudgetStallAfter, ok)

	repeats, ok := clamp(k, "repeats", l.Repeats, ceilPtr[int, int](ceil.Repeats))
	r.Repeats = repeats
	mark(BudgetRepeats, ok)

	k.resolveWindow(l, r)
	k.warnUnbounded(r)
}

// warnUnbounded says so when nothing, the contract or a machine ceiling, caps the run's processes or its memory. A
// run that only records (observe) applies no limit, so it has nothing to say.
func (k *compiler) warnUnbounded(r *ResolvedLimits) {
	if k.o.observe || r.Bounded(BudgetPids) || r.Bounded(BudgetMemory) {
		return
	}
	k.ds.warnf(k.pos("limits"), CodeLimitsUnbounded, "this contract sets neither limits.pids nor limits.memory: a process tree that keeps multiplying, or a program that eats the machine's memory, is bounded only by the machine").
		fix("add a limits: block with pids and memory (`tego setup` writes pids: 4096 and three quarters of the machine's memory), or set a ceiling in the machine config").info()
}

// MinWindow and MaxWindow bound limits.window: a window under a minute is finer than the minute buckets the watcher
// counts in, and one over 30 days (the default retention) makes every launch read a month of ledgers (ADR 0165).
const (
	MinWindow = time.Minute
	MaxWindow = 30 * 24 * time.Hour
)

// resolveWindow reads limits.window. It is the contract's own value (a machine ceiling does not set one), kept only
// where there is something for it to count: with neither tokens nor cost_usd bounded it does nothing, and a limit
// that silently does nothing is what compile exists to name.
func (k *compiler) resolveWindow(l Limits, r *ResolvedLimits) {
	if l.Window == nil {
		return
	}
	if !r.Bounded(BudgetTokens) && !r.Bounded(BudgetCostUSD) {
		k.ds.warnf(k.pos("limits.window"), CodeRedundantRule, "limits.window %s counts tokens and cost_usd across restarts, and neither is set, so it limits nothing", l.Window).
			fix("set limits.tokens or limits.cost_usd, or remove limits.window")
		return
	}
	r.Window = time.Duration(*l.Window)
}

// The least a run's own start takes in the run's cgroup, before the agent exists: the child stage is a Go process and
// is under the limits from its first instruction. At tier landlock: pids 5 fails every time and
// 6 passes, memory 4 MiB fails and 6 MiB passes. A pids limit below it never starts, so it is an error. How much memory
// is charged depends on what the page cache holds, so a memory limit below it is a warning; memory_high is the same
// floor, where the stage is throttled and the start never ends. These hold what the contract writes: a machine ceiling
// of 0 is enforced as written (R11).
const (
	minStartPids   = config.MinStartPids
	minStartMemory = config.MinStartMemory
)

// warnCeilingBelowStart warns of a resolved limit below a run's start (minStartPids, minStartMemory) that the
// machine ceiling set, where the contract's own value, if any, was not: a ceiling of pids 3 compiled every contract
// clean and every run died. A warning, not an error: the ceiling is enforced as written (E12), and it is the
// operator's to raise.
func (k *compiler) warnCeilingBelowStart(l Limits) {
	r := &k.rt.Limits
	warn := func(key, value, floor string) {
		k.ds.warnf(k.pos("limits."+key), CodeLimitBelowStart, "the machine's %s ceiling %s from %s is below what a run's start takes (%s): tego's own stage is under it before the agent exists, so no run may start",
			key, value, k.limitSource(key), floor).
			fix("raise the machine's %s ceiling to %s or more", key, floor)
	}
	if r.Bounded(BudgetPids) && r.Pids < minStartPids && (l.Pids == nil || *l.Pids >= minStartPids) {
		warn("pids", strconv.Itoa(r.Pids), strconv.Itoa(minStartPids))
	}
	floor := ByteSize(minStartMemory).String()
	if r.Bounded(BudgetMemory) && r.MemoryB < minStartMemory && (l.Memory == nil || int64(*l.Memory) >= minStartMemory) {
		warn("memory", ByteSize(r.MemoryB).String(), floor)
	}
	if r.Bounded(BudgetMemoryHigh) && r.MemoryHigh < minStartMemory && (l.MemoryHigh == nil || int64(*l.MemoryHigh) >= minStartMemory) &&
		!(r.Bounded(BudgetMemory) && r.MemoryHigh == r.MemoryB && r.MemoryB < minStartMemory) {
		warn("memory_high", ByteSize(r.MemoryHigh).String(), floor)
	}
}

// belowStart says whether v, a ceiling on limits.<key>, is below what a run's own start takes.
func belowStart[R limitValue](key string, v R) bool {
	switch x := any(v).(type) {
	case int:
		return key == "pids" && x < minStartPids
	case ByteSize:
		return (key == "memory" || key == "memory_high") && int64(x) < minStartMemory
	}
	return false
}

// warnBelowStart warns of a memory limit the contract wrote that a run's start may not get through (minStartMemory).
func (k *compiler) warnBelowStart(l Limits) {
	below := func(key string, b *ByteSize) {
		if b == nil || int64(*b) >= minStartMemory {
			return
		}
		k.ds.warnf(k.pos("limits."+key), CodeLimitBelowStart, "limits.%s %s may not start a run: tego's own stage needs about %s in the run's cgroup before the agent exists",
			key, b.String(), ByteSize(minStartMemory).String()).
			fix("set limits.%s to at least %s, with the agent's own memory on top", key, ByteSize(minStartMemory).String())
	}
	below("memory", l.Memory)
	below("memory_high", l.MemoryHigh)
}

// ceilPtr converts a machine ceiling into the nil-means-unbounded form clamp consumes, preserving the
// difference between "no ceiling" and "a ceiling of exactly zero" that config.Ceiling.Bounded carries.
func ceilPtr[C comparable, R limitValue](c config.Ceiling[C]) *R {
	p := c.Ptr()
	if p == nil {
		return nil
	}
	var out R
	switch v := any(*p).(type) {
	case int:
		out = R(v)
	case int64:
		out = R(v)
	case float64:
		out = R(v)
	case config.ByteSize:
		out = R(v)
	case time.Duration:
		out = R(v)
	default:
		return nil
	}
	return &out
}

// cpuCeiling renders the cores ceiling as the CPUCores string clampCPU compares; nil when unbounded.
func cpuCeiling(c config.Ceiling[float64]) *string {
	p := c.Ptr()
	if p == nil {
		return nil
	}
	s := strconv.FormatFloat(*p, 'f', -1, 64)
	return &s
}

// limitValue is a numeric limit type.
type limitValue interface {
	~int | ~int64 | ~float64
}

// clamp resolves one limit field: a nil contract value inherits the ceiling (zero when unbounded); a value
// above a present ceiling keeps the ceiling and warns (R11). The result is expressed in R's type.
//
// The second return is the presence the resolved number loses: true when the contract named the field or
// the machine set a ceiling on it, false only when neither did. Without it a resolved 0 reads as unbounded
// downstream, which inverts a zero ceiling into no ceiling (E16).
func clamp[T limitValue, R limitValue](k *compiler, key string, v *T, ceiling *R) (R, bool) {
	if v == nil {
		if ceiling == nil {
			var zero R
			return zero, false
		}
		return *ceiling, true
	}
	got := R(*v)
	if ceiling != nil && got > *ceiling {
		k.aboveCeiling(key, limitString(*ceiling), limitString(got), belowStart(key, *ceiling))
		return *ceiling, true
	}
	return got, true
}

// limitString renders a limit in its YAML spelling.
func limitString[R limitValue](v R) string {
	switch x := any(v).(type) {
	case ByteSize:
		return x.String()
	case Duration:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// clampCPU is clamp for the cores string, with the same presence second return.
func clampCPU(k *compiler, v *CPUCores, ceiling *string) (string, bool) {
	if v == nil {
		if ceiling == nil {
			return "", false
		}
		return *ceiling, true
	}
	if ceiling != nil && v.Quota() > CPUCores(*ceiling).Quota() {
		k.aboveCeiling("cpu", *ceiling, string(*v), false)
		return *ceiling, true
	}
	return string(*v), true
}

// aboveCeiling is R11's warning, `ceiling <key>=<value> kept from <file>:<line>`: the layer that set the
// machine ceiling, which the message named only as "machine config", so the operator could not tell
// /etc/tego/config.yaml from their own ~/.tego/config.yaml or $TEGO_CONFIG. A ceiling below what a run's start takes
// (underStart) is not a value to lower the contract to, so the fix is the ceiling alone.
func (k *compiler) aboveCeiling(key, ceiling, got string, underStart bool) {
	d := k.ds.warnf(k.pos("limits."+key), CodeLimitAboveMachine, "ceiling %s=%s kept from %s; the contract asked for %s", key, ceiling, k.limitSource(key), got)
	if underStart {
		d.fix("raise the machine's %s ceiling: at %s no run may start", key, ceiling)
		return
	}
	d.fix("lower limits.%s to %s or raise the machine ceiling", key, ceiling)
}

// limitSource is the file:line of the machine config layer that set the ceiling on limits.<key>.
func (k *compiler) limitSource(key string) string {
	l := &k.m.Limits
	var p config.Provenance
	switch key {
	case "cpu":
		p = l.CPU.Source
	case "cpu_weight":
		p = l.CPUWeight.Source
	case "memory":
		p = l.Memory.Source
	case "memory_high":
		p = l.MemoryHigh.Source
	case "pids":
		p = l.Pids.Source
	case "tokens":
		p = l.Tokens.Source
	case "cost_usd":
		p = l.CostUSD.Source
	case "wall":
		p = l.Wall.Source
	case "stall_after":
		p = l.StallAfter.Source
	case "repeats":
		p = l.Repeats.Source
	default:
		return "the machine config"
	}
	return p.String()
}

// tierAndCapture applies R14 and SEMANTICS §8: auto resolves to the highest
// value the machine ceiling allows; a pin above the ceiling keeps the
// ceiling with a warning, never an error.
//
// Under auto with WithTiers, the ceiling is also capped at the highest tier the binary builds, so a table is
// never compiled for a tier its own run cannot get (ADR 0019): an auto contract compiled at bpflsm, a tier no
// build contains, and compile --test certified that tier's refusals while the run at landlock allowed them.
// A machine config naming a concrete tier pins it, as enforce.Select reads it.
func (k *compiler) tierAndCapture() {
	ceiling := backend.Tier(k.m.Tier.Value.String())
	machinePin := k.m.Tier.Bounded && ceiling != "" && ceiling != backend.TierAuto
	if !machinePin {
		ceiling = backend.TierBPFLSM
	}
	pin := backend.Tier(k.c.Tier)
	auto := pin == "" || pin == backend.TierAuto
	switch {
	case auto && !machinePin:
		k.rt.Tier = k.highestBuilt(ceiling)
		k.buildCapped = k.rt.Tier != ceiling
	case auto:
		k.rt.Tier = ceiling
	case pin.Rank() > ceiling.Rank():
		k.ds.warnf(k.pos("tier"), CodeLimitAboveMachine, "ceiling tier=%s kept from %s; the contract pinned %s", ceiling, k.m.Tier.Source, pin).
			fix("pin tier: %s or raise the machine ceiling", ceiling)
		k.rt.Tier = ceiling
	default:
		k.rt.Tier = pin
	}
	k.pinnedNotBuilt(auto, machinePin)
	k.rt.Reach = []backend.Tier{k.rt.Tier}
	if auto && !machinePin && k.o.tiersSet {
		k.rt.Reach = nil
		for _, t := range backend.Tiers() {
			if t.AtOrBelow(k.rt.Tier) && k.built(t) {
				k.rt.Reach = append(k.rt.Reach, t)
			}
		}
	}

	// uprobe capture needs BPF, so a landlock run tops out at the forwarder.
	tierMax := CaptureUprobe
	if k.rt.Tier == backend.TierLandlock {
		tierMax = CaptureForwarder
	}
	capCeiling := CaptureMode(k.m.Capture.Value.String())
	if !k.m.Capture.Bounded {
		capCeiling = ""
	}
	if capCeiling == "" || capCeiling == CaptureAuto || capCeiling.Rank() > tierMax.Rank() {
		capCeiling = tierMax
	}
	want := k.c.Capture
	switch {
	case want == "" || want == CaptureAuto:
		k.rt.Capture = capCeiling
	case want.Rank() > capCeiling.Rank():
		// Named by where the ceiling came from: the machine config's capture: line, or the tier, which caps a
		// landlock run at the forwarder whatever the config says.
		from := fmt.Sprintf("tier %s, which runs no uprobes", k.rt.Tier)
		if k.buildCapped {
			from = fmt.Sprintf("tier %s, the highest this tego builds, which runs no uprobes", k.rt.Tier)
		}
		if k.m.Capture.Bounded && CaptureMode(k.m.Capture.Value.String()) == capCeiling {
			from = k.m.Capture.Source.String()
		}
		k.ds.warnf(k.pos("capture"), CodeLimitAboveMachine, "ceiling capture=%s kept from %s; the contract asked for %s", capCeiling, from, want).
			fix("set capture: %s or raise the ceiling", capCeiling)
		k.rt.Capture = capCeiling
	default:
		k.rt.Capture = want
	}
	k.rt.Record = k.c.Record
	if k.o.record != "" {
		k.rt.Record = k.o.record
	}
	if k.rt.Record == "" {
		k.rt.Record = RecordSummary
	}
	k.recordOffNote()
	k.recordOffCapture()
}

// recordOffNote notes, at the record: key that set it (a profile's line when the contract extends it), a contract
// whose own record: off is the run's record mode: the ledger then keeps the run's refusals and no program it ran or
// file, connection or other action the contract allowed, so what tego receipt, tego drift and the dashboard show of
// the run is its refusals. It is what the author wrote and weakens no rule, so it is a note (Informational): `tego
// compile` prints it, and a run only under -v, since a run's start speaks only when the person must act or the run
// enforces less than the contract wrote; the run's end says "record off" ("A quiet
// start"). A record mode the run gives (WithRecord, `tego run --record`) is the launching user's choice: --record off
// has R29's own warning, and a --record that raises the record leaves the contract's off unused.
func (k *compiler) recordOffNote() {
	if k.o.record != "" || k.c.Record != RecordOff {
		return
	}
	k.ds.warnf(k.pos("record"), CodeRecordOff, "record: off keeps only a run's refusals in its ledger: no program it runs, "+
		"and no file it opens or connection it makes that the contract allows").
		fix("set record: summary (the default) or full to record what the agent does; tego run --record summary records one run so").info()
}

// recordOffCapture lowers an auto contract's uprobe capture to the forwarder under record: off. The uprobe source
// captures nothing under record: off (the capture programs keep nothing of the run's calls), so such a run captures
// with the forwarder alone, the one capture.Select starts beside the probes, and the table says so. Its mode is
// what every component reads: as forwarder, GuardedModels guards the models: endpoints, so a direct connection to
// the model host is refused at every tier, as it is at tier landlock, and the forwarder is the agent's only route
// to its model. Compiled as uprobe the table guarded nothing, since the probes read a direct connection's TLS only
// when they run, so a direct connection was neither captured nor refused and a tokens, cost_usd or repeats budget
// was spent past by any agent that ignored the forwarder's base URL. A contract that pins capture:
// uprobe keeps its mode: it asked for no forwarder, and a budget it declares is refused (budgetsUnseenUnderRecordOff).
// The record mode is the run's (WithRecord), so `tego run --record off` lowers it the same way.
//
// Rejected: guarding the endpoints under a uprobe mode whenever the record mode is off (GuardedModels, the
// supervisor's guard, decide and the run's environment would each repeat the condition, and the table would still
// name a capture the run does not have); refusing the run (it can be metered whole, as this does); and lowering only
// when a model budget is bounded (the table's capture would then turn on its limits, and measure's token totals
// would still miss a direct connection).
func (k *compiler) recordOffCapture() {
	if k.rt.Record == RecordOff && k.rt.Capture == CaptureUprobe && !k.rt.PinsUprobe() {
		k.rt.Capture = CaptureForwarder
	}
}

// modelBudgets are the run's bounded tokens, cost_usd and repeats budgets, by their contract names, split into
// the ones the contract (or a profile it extends) declares and the ones a machine ceiling alone imposes.
func (k *compiler) modelBudgets() (declared, imposed []string) {
	l := k.c.Limits
	for _, b := range []struct {
		set      BudgetSet
		name     string
		declared bool
	}{{BudgetTokens, "tokens", l.Tokens != nil}, {BudgetCostUSD, "cost_usd", l.CostUSD != nil}, {BudgetRepeats, "repeats", l.Repeats != nil}} {
		switch {
		case !k.rt.Limits.Bounded(b.set):
		case b.declared:
			declared = append(declared, b.name)
		default:
			imposed = append(imposed, b.name)
		}
	}
	return declared, imposed
}

// budgetsUnseenUnderRecordOff reports that record: off with capture: uprobe leaves the model-traffic budgets
// nothing to count. The uprobe source captures nothing under record: off (it places the probes only for a stall
// budget's activity stamp), since the capture programs keep nothing of the run's calls, so no ssl_response reaches
// the watcher. Only a contract that pins capture: uprobe gets here: an auto
// contract is compiled to the forwarder under record: off (recordOffCapture), which records the exchanges it relays
// whatever the record mode and is budgetsUnmetered's when it has no models: endpoint to listen for. A pinned
// capture: uprobe runs no forwarder, so its declared budget is reported [budget-unmetered], as the run is refused
// for it (runtime.ErrBudgetUnmetered), and one a machine ceiling alone imposes [unenforced], the run's gap
// why=budget-unmetered naming it.
//
// The record mode is the run's (WithRecord), and the finding names what made it off:
//   - `tego run --record off` over a contract that does not say off: the flag, at the first unseen budget the contract
//     declares rather than at a record: key it may not have, and the fix is to run without the flag, not to write the
//     record: summary the contract may already say;
//   - the contract's record: off, which the flag may repeat: the record: key, and the fix is record: summary, with
//     --record summary when the flag was given, since running without a flag that repeats the contract changes nothing.
//
// A budget the contract does not set, which only the machine's ceiling imposes, is named as the ceiling's, with the
// layer that set it. Under a blamed flag over a contract that declares none of the budgets, the finding sits at the
// contract's first line (k.cpos), for want of a key; the message, not the position, says where the budget came from.
func (k *compiler) budgetsUnseenUnderRecordOff() {
	if k.rt.Record != RecordOff || k.rt.Capture != CaptureUprobe {
		return
	}
	declared, imposed := k.modelBudgets()
	if len(declared)+len(imposed) == 0 {
		return
	}
	at, record, summary, under := k.pos("record"), "record: off", "set record: summary", "record: off"
	switch {
	case k.o.record != "" && k.c.Record != RecordOff:
		at, record, summary, under = k.cpos, "--record off", "run without --record off (or with --record summary)", "--record off"
		if len(declared) > 0 {
			at = k.pos("limits." + declared[0])
		}
	case k.o.record != "":
		record, summary = "record: off, which --record off repeats,", "run with --record summary and set record: summary"
	}
	fixRecord := fmt.Sprintf("%s, or capture: forwarder, which records the exchanges it relays under %s", summary, under)
	if len(k.c.Models) == 0 {
		fixRecord = summary + ", or capture: forwarder with a models: endpoint"
	}
	if len(declared) > 0 {
		k.ds.warnf(at, identity.CodeBudgetUnmetered, "%s with capture: uprobe records no model traffic, so the %s budget sees none of it and never trips, and a run that captures with uprobes is refused",
			record, strings.Join(declared, ", ")).
			fix("%s", fixRecord)
	}
	if len(imposed) > 0 {
		k.ds.warnf(at, CodeUnenforced, "%s with uprobe capture records no model traffic, so the %s budget, which the machine config's ceiling sets (%s), sees none of it and never trips",
			record, strings.Join(imposed, ", "), k.limitSource(imposed[0])).
			fix("%s", fixRecord)
	}
}

// budgetsUnmetered reports that a tokens, cost_usd or repeats budget never trips because nothing meters the
// run's model traffic: capture is off (the contract's capture: off, or a machine ceiling that lowers it
// there), or the contract declares no models: endpoint where the run captures with the forwarder, which
// binds a listener only for a declared endpoint and so never starts (capture.Select, gap why=no-models), which
// includes an auto contract under record: off at every tier (recordOffCapture). Such a
// run is refused at launch, 125 [budget-unmetered] (runtime.ErrBudgetUnmetered);
// exiting 0 with only a gap and a warning tagged [unenforced] would be a limit that silently does nothing. The
// finding is [budget-unmetered] and a warning, as compile reports a pinned tier the build lacks
// [tier-unavailable]: compile answers for the contract on this machine, while the refusal is the run's, decided
// on the capture that actually starts. The uprobe source reads the agent's own TLS by host, so a run that lands
// where it runs is metered without models:. Only a budget the contract (or a profile it extends) sets is
// reported, at its own line: one a machine ceiling alone imposes is not the contract author's to fix, is not
// refused, and the run's gap what=record why=budget-unmetered names it (internal/runtime).
func (k *compiler) budgetsUnmetered() {
	unmetered, _ := k.modelBudgets()
	if len(unmetered) == 0 {
		return
	}
	at := k.pos("limits." + unmetered[0])
	budgets := "limits." + strings.Join(unmetered, ", limits.")
	noun, trips := "budget", "never trips"
	if len(unmetered) > 1 {
		noun, trips = "budgets", "never trip"
	}
	switch {
	case k.rt.Capture == CaptureOff: // forwarderOnly's, one finding for each
	case len(k.c.Models) > 0:
	case k.rt.Capture == CaptureForwarder:
		k.ds.warnf(at, identity.CodeBudgetUnmetered, "%s %s %s: no models: endpoint is declared, so the forwarder capture does not run and no model traffic is metered, and every run of this contract is refused",
			budgets, noun, trips).
			fix("declare the model endpoint under models: (provider, host, port), or remove the %s", noun)
	case k.mayLand(backend.TierLandlock):
		k.ds.warnf(at, identity.CodeBudgetUnmetered, "%s %s %s where the run lands at tier landlock: no models: endpoint is declared, and there capture is the forwarder alone, which does not run without one, so a run that lands there is refused",
			budgets, noun, trips).
			fix("declare the model endpoint under models: (provider, host, port), or remove the %s", noun)
	}
}

// budgetsUncounted warns, once per models: entry, that a limits.tokens or limits.cost_usd the contract (or a profile it
// extends) sets cannot count the answers of an entry whose provider declares an API style Tego does not read: the run
// would end at that model's first answer (reason error, exit 125), because a budget that cannot be counted is never
// silently ignored. The contract knows the style by the entry's provider, as the capture parsers are chosen (R25); a
// provider it has no reading for is any other value, so the warning names the styles that are counted. Only where
// capture meters model traffic: capture off and a missing endpoint are budgetsUnmetered's, and a machine ceiling alone
// is not the contract author's to fix.
func (k *compiler) budgetsUncounted() {
	declared, _ := k.modelBudgets()
	var budgets []string
	for _, b := range declared {
		if b == "tokens" || b == "cost_usd" {
			budgets = append(budgets, "limits."+b)
		}
	}
	if len(budgets) == 0 || k.rt.Capture == CaptureOff {
		return
	}
	for i, m := range k.c.Models {
		if BudgetCounts(m.Provider) {
			continue
		}
		k.ds.warnf(k.pos("models."+strconv.Itoa(i)), CodeBudgetUncounted,
			"%s counts only answers in these API styles: %s; models: provider %q is not one, so the run would end at that model's first answer (exit 125): a budget that cannot be counted is never silently ignored",
			strings.Join(budgets, " and "), CountedAPIWords(), m.Provider).
			fix("remove %s, or declare a model API whose usage Tego reads", strings.Join(budgets, " and "))
	}
}

// stallReadsUnseen warns that a stall_after the contract sets does not count a read, or counts it late, where the run
// can land, so an agent busy only reading is ended as stalled. Only a stall_after the contract (or a profile it
// extends) sets is warned: one a machine ceiling alone imposes is not the contract author's to fix. The record mode
// is the run's (WithRecord). The stall check is not given a source that would see reads instead (SEMANTICS §8).
//
// Under record: summary and full the stall check counts the run's lines; under off it counts, at every tier, each
// notification the supervisor answers (internal/runtime's supervisor Activity hook) and, at a root tier, each sample
// the kernel recorder writes and the run's activity stamp. What is unseen is therefore what the run's seccomp filter
// does not notify and the recorder neither writes nor stamps, and a read gate changes both: it, or an fs.ask_read
// entry, has the filter notify every read-open, at every tier and in an
// --observe run (RuleTable.NotifiesReads), so under off each read is answered by the supervisor, activity; under
// summary a read the gate scores is its own line at every tier (the supervisor's at landlock, the recorder's
// gate-scored read, which skips the aggregate, at a root tier), while one an fs.ask_read entry alone notifies gets none
// (quietRead).
//
// At tier landlock, and in an --observe run, which installs the same filter (WithObserve), under record: summary or
// off a read-open never reaches the supervisor (SEMANTICS §7), so a read is neither a line nor activity (14 s
// of reads ended at 6 s of stall_after: 5s, while record: full ran it to its own end).
//
// At a root tier under record: off nothing is warned: trace_proc writes no sample for an allowed open, path change,
// regular-file create or connect under off, and for a run a stall_after bounds it stamps the run's slot of
// tego_activity instead, which the stall check pulls once a tick, so a
// read, and a write-open or path change the decision plane decides in the kernel, is activity at once there. Before
// the stamp they were none, and that was warned at the root tiers; the landlock warning under off now offers a root
// tier as it is, where it offered one only with
// record: summary.
//
// At a root tier under record: summary a read reaches the record, and so the stall check, only in the aggregate the
// recorder flushes every ReadAggregationWindow, up to that long after it happened (record: full records each read). A
// stall_after under twice the window is warned there: one at or under the window ends a pure reader
// between two flushes, and one under twice the window leaves a pause shorter than the window enough to end a reader.
// Each warning holds in its own tiers alone (Diagnostic.Tier), so `tego run` prints the one for the tier the run
// lands at.
//
// Each fix offers only what changes the run it is printed for: a root tier is no
// way out of an --observe run, which installs tier landlock's filter whatever tier is pinned, so a warning that holds
// only there offers record: full and a longer stall_after alone, and one that holds at landlock too offers a root tier
// outside --observe and without `tego run --tier landlock` (WithTierFlag), which refuses a contract's other pin as a
// conflict, and only a root tier this binary builds and the machine's tier ceiling admits
// (rootTiersPinnable); under record: summary a root tier is a way out only with a stall_after of at least twice the
// window, and under off it is one as it is, its kernel stamping each allowed open; and a mode that came from --record
// is changed with --record.
func (k *compiler) stallReadsUnseen() {
	if k.c.Limits.StallAfter == nil || !k.rt.Limits.Bounded(BudgetStallAfter) || k.rt.Record == RecordFull {
		return
	}
	stall := k.rt.Limits.StallAfter
	off := k.rt.Record == RecordOff
	// readsSeen: every read is a line (summary, a read gate scores it) or a notification the supervisor answers (off).
	// Reason reads (ADR 0077) notify at tier landlock alone, never in an --observe run.
	readsSeen := k.rt.Gate.Has(gate.FSRead) || off && k.rt.NotifiesReads()
	observeSeen := k.rt.Gate.Has(gate.FSRead) || off && k.rt.notifiesReadsEverywhere()
	if readsSeen && (observeSeen || !k.o.observe) {
		return
	}
	record, full := "record: "+string(k.rt.Record), "set record: full"
	if k.o.record != "" {
		record, full = "--record "+string(k.rt.Record), "run with --record full"
	}
	window, floor := Duration(ReadAggregationWindow).String(), Duration(2*ReadAggregationWindow).String()
	aggregates := fmt.Sprintf("whose recorder counts reads in aggregates it flushes every %s", window)
	var unseen []backend.Tier
	where := "at tier landlock"
	if k.mayLand(backend.TierLandlock) && !readsSeen {
		unseen = append(unseen, backend.TierLandlock)
	}
	if k.o.observe && !observeSeen {
		unseen = append(unseen, backend.TierObserve)
		where = "in an --observe run (tier landlock's filter)"
		if len(unseen) > 1 {
			where = "at tier landlock and in an --observe run"
		}
	}
	if len(unseen) > 0 {
		root := ""
		if pins := k.rootTiersPinnable(); unseen[0] == backend.TierLandlock && len(pins) > 0 {
			pin := "pin tier: " + string(pins[0])
			if len(pins) > 1 {
				pin = "pin a root tier (cgroup or bpflsm)"
			}
			// A root tier pinned in the contract is no way out while a flag keeps the run at landlock's filter:
			// --observe installs it whatever tier is pinned, and --tier landlock refuses another pin as a conflict.
			var while []string
			if k.o.observe {
				while = append(while, "outside --observe")
			}
			if k.o.tierFlag == backend.TierLandlock {
				while = append(while, "without --tier landlock")
			}
			if len(while) > 0 {
				pin = strings.Join(while, " and ") + ", " + pin
			}
			root = fmt.Sprintf(", or %s with a stall_after of at least %s, %s", pin, floor, aggregates)
			if off {
				root = fmt.Sprintf(", or %s, where the kernel stamps each allowed open as activity at once", pin)
			}
		}
		k.ds.warnf(k.pos("limits.stall_after"), CodeStallReadsUnseen, "limits.stall_after counts only what the run records, and %s under %s a read is not recorded: an agent that does nothing but read for %s is ended as stalled",
			where, record, Duration(stall).String()).
			fix("%s, under which every read is a line%s; or raise stall_after past the longest stretch of reading", full, root).
			only(unseen...)
	}
	// Under off a root tier stamps each allowed open, path change and connect as the run's activity: nothing to warn.
	if off {
		return
	}
	var roots []backend.Tier
	for _, t := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
		if k.mayLand(t) {
			roots = append(roots, t)
		}
	}
	if len(roots) == 0 || stall >= 2*ReadAggregationWindow {
		return
	}
	names := make([]string, len(roots))
	for i, t := range roots {
		names[i] = string(t)
	}
	k.ds.warnf(k.pos("limits.stall_after"), CodeStallReadsUnseen, "limits.stall_after counts only what the run records, and at tier %s under %s a read is recorded in an aggregate flushed every %s, up to that long after it happened: an agent that does nothing but read can be ended as stalled under a stall_after of %s, less than twice that window",
		strings.Join(names, " or "), record, window, Duration(stall).String()).
		fix("raise stall_after to at least %s, or %s, under which every read is a line", floor, full).
		only(roots...)
}

// rootTiersPinnable is the root tiers a contract that pins one is run at on this machine by this binary: those it
// builds (WithTiers, when given), at or below the machine config's tier, which pins every run and lowers a higher pin
// (tierAndCapture). A fix offers to pin only these: on a landlock-only build a pinned root tier is
// refused [tier-unavailable] (pinnedNotBuilt), and under a landlock ceiling it is lowered to landlock.
func (k *compiler) rootTiersPinnable() []backend.Tier {
	ceiling := backend.TierBPFLSM
	if v := backend.Tier(k.m.Tier.Value.String()); k.m.Tier.Bounded && v != "" && v != backend.TierAuto {
		ceiling = v
	}
	var out []backend.Tier
	for _, t := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
		if t.AtOrBelow(ceiling) && (!k.o.tiersSet || k.built(t)) {
			out = append(out, t)
		}
	}
	return out
}

// pinnedNotBuilt warns that the tier the table was compiled for is pinned, by the contract or by the machine
// config, and this binary does not build it (WithTiers): every run of it is refused [tier-unavailable], and
// compile said nothing while its table and compile --test answered in that tier. An
// auto contract left to the machine is never compiled for a tier the binary lacks (highestBuilt).
func (k *compiler) pinnedNotBuilt(auto, machinePin bool) {
	if !k.o.tiersSet || k.built(k.rt.Tier) || (auto && !machinePin) {
		return
	}
	pos, by := k.pos("tier"), "the contract pins it"
	if auto || backend.Tier(k.c.Tier) != k.rt.Tier {
		pos, by = k.cpos, "the machine config pins it at "+k.m.Tier.Source.String()
	}
	d := k.ds.warnf(pos, backend.CodeTierUnavailable, "tier %s is not built into this tego, and %s: every run of this contract is refused", k.rt.Tier, by)
	if !backend.RootLevelsHere() {
		d.fix("%s", backend.NotBuiltFix())
		return
	}
	d.fix("pin a tier this tego builds (tego doctor lists them), use a build with tier %s, or leave tier: auto", k.rt.Tier)
}

// highestBuilt is the highest tier at or below ceiling this binary builds, when WithTiers said which; the
// ceiling itself otherwise, and when the binary builds none of them (Select then refuses the run).
func (k *compiler) highestBuilt(ceiling backend.Tier) backend.Tier {
	if !k.o.tiersSet {
		return ceiling
	}
	tiers := backend.Tiers()
	for i := len(tiers) - 1; i >= 0; i-- {
		if tiers[i].AtOrBelow(ceiling) && k.built(tiers[i]) {
			return tiers[i]
		}
	}
	return ceiling
}

// built reports whether WithTiers named t.
func (k *compiler) built(t backend.Tier) bool {
	return slices.Contains(k.o.tiers, t)
}

// heldAt reports whether every run of the table is given tier t: the table's tier is t, and the contract pins it
// or the machine config holds it, rather than auto choosing it from what the machine offers.
func (k *compiler) heldAt(t backend.Tier) bool {
	if k.rt.Tier != t {
		return false
	}
	if pin := backend.Tier(k.c.Tier); pin != "" && pin != backend.TierAuto {
		return true
	}
	ceiling := backend.Tier(k.m.Tier.Value.String())
	return k.m.Tier.Bounded && ceiling != "" && ceiling != backend.TierAuto
}

// mayLand reports whether a run of the table can be given tier t (RuleTable.Reach).
func (k *compiler) mayLand(t backend.Tier) bool {
	return slices.Contains(k.rt.Reach, t)
}

// modelBypassLowered reports a net.allow entry that cannot grant direct model access when the machine
// lowers pinned uprobe capture to a forwarder. A run that stays at uprobe needs that direct allowance.
func (k *compiler) modelBypassLowered() {
	if !k.rt.PinsUprobe() || k.c.Tier == TierPin(backend.TierLandlock) {
		return
	}
	if k.rt.Capture != CaptureForwarder {
		if backend.TierCgroup.AtOrBelow(backend.Tier(k.c.Tier)) {
			return // a pinned tier that runs uprobes: no forwarder, nothing to bypass
		}
		for _, m := range modelAllows(k.c) {
			k.ds.warnf(m.at, CodeModelDirectBypass, "net.allow %q is the agent's own route to the %s model host, which capture: uprobe reads at tier cgroup or above; a run at a lower tier captures through the forwarder instead, and direct model access stays refused", m.raw, m.provider).
				fixByLevels("keep it for uprobe capture and pin tier: cgroup so the run never falls to a lower tier, or set capture: forwarder and remove it",
					"set capture: forwarder and remove it")
		}
		return
	}
	why := "this machine's capture ceiling is forwarder"
	switch {
	case k.rt.Tier == backend.TierLandlock && k.buildCapped:
		why = "the tiers this run can get stop at landlock (this tego builds no other, or a root tier's checks failed here: tego machine check says which), which runs no uprobes"
	case k.rt.Tier == backend.TierLandlock:
		why = "the machine's tier ceiling is landlock, which runs no uprobes"
	}
	for _, m := range modelAllows(k.c) {
		k.ds.warnf(m.at, CodeModelDirectBypass, "net.allow %q cannot grant direct access to the %s model under the forwarder guard: "+
			"%s, so the contract's capture: uprobe runs the forwarder", m.raw, m.provider, why).
			fix("remove it from net.allow; the forwarder reaches the model host on the run's behalf")
	}
}

// RuntimeReservedPrefix starts the environment names the runtime owns (SEMANTICS §9, R12). Compile drops them from
// env.pass and the launcher drops them from an inherited environment.
const RuntimeReservedPrefix = "TEGO_"

var proxyVars = map[string]bool{"HTTPS_PROXY": true, "HTTP_PROXY": true, "ALL_PROXY": true}

// env applies R12: the pass list minus deny and minus runtime-reserved names
// (warned), env.set kept whole with the same warnings, proxy variables
// flagged (SEMANTICS §5), and the run's effective PATH derived for R8 (I8).
func (k *compiler) env() {
	e := k.c.Env
	denied := make(map[string]bool, len(e.Deny))
	for _, n := range e.Deny {
		denied[n] = true
	}
	// The forwarder sets its variables wherever it runs: capture: forwarder, and uprobe reached through auto.
	// A contract that pins uprobe runs no forwarder where the tier runs uprobes, so its ANTHROPIC_BASE_URL is
	// its own there (PinsUprobe). The run's tier can still be lower than the one resolved here, and there the
	// forwarder runs after all: `tego run` warns then, when it knows (PinsUprobe's comment).
	forwarding := k.rt.Capture == CaptureForwarder || (k.rt.Capture == CaptureUprobe && !k.rt.PinsUprobe())
	if e.Pass != nil {
		k.rt.Env = make([]string, 0, len(e.Pass))
		for i, n := range e.Pass {
			if denied[n] {
				continue
			}
			if k.reserved(n, forwarding, "env.pass."+strconv.Itoa(i), "pass") {
				continue
			}
			k.rt.Env = append(k.rt.Env, n)
		}
	}
	for i, n := range e.Keep {
		if denied[n] || k.reserved(n, forwarding, "env.keep."+strconv.Itoa(i), "keep") {
			continue
		}
		k.rt.EnvKeep = append(k.rt.EnvKeep, n)
	}
	k.rt.EnvWhole = k.o.wholeEnvironment
	k.rt.Deny = append([]string(nil), e.Deny...)
	if e.Set != nil {
		k.rt.Set = make(map[string]string, len(e.Set))
		keys := make([]string, 0, len(e.Set))
		for n := range e.Set {
			keys = append(keys, n)
		}
		sort.Strings(keys)
		for _, n := range keys {
			k.reserved(n, forwarding, "env.set."+n, "set")
			k.rt.Set[n] = strings.ReplaceAll(e.Set[n], ProjectDirToken, k.o.cwd)
		}
	}
	k.rt.PATH = k.effectivePATH(denied)
}

// reserved warns on a runtime-reserved or proxy variable; true means the name
// is runtime-owned and must leave the pass or keep list.
func (k *compiler) reserved(name string, forwarding bool, key, verb string) bool {
	switch {
	case strings.HasPrefix(name, RuntimeReservedPrefix):
		participle := map[string]string{"pass": "passed", "keep": "kept", "set": "set"}[verb]
		k.ds.warnf(k.pos(key), CodeEnvRuntimeReserved, "env.%s %s is set by the runtime and cannot be %s by the contract", verb, name, participle).
			fix("remove %s; the run sets it", name)
		return true
	case forwarding && name == identity.EnvCodexHome:
		// The launcher reads the contract's CODEX_HOME to find the user's config.toml it copies into the run's
		// own (internal/runtime codexhome.go), so it stays in the pass list.
		k.ds.warnf(k.pos(key), CodeEnvRuntimeReserved, "env.%s %s is replaced by the run's own when the capture forwarder (capture: %s) serves an openai model; the contract's value only names the Codex config.toml the run copies", verb, name, k.rt.Capture).
			fix("keep %s only to name that config, or set capture: off", name).info()
	case forwarding && identity.ForwarderVar(name):
		// identity.ForwarderVar recognizes the fixed forwarder-owned variables (R7).
		k.ds.warnf(k.pos(key), CodeEnvRuntimeReserved, "env.%s %s is set by the capture forwarder (capture: %s) and the contract's value is overridden", verb, name, k.rt.Capture).
			fix("remove %s or set capture: off", name)
		return true
	case proxyVars[strings.ToUpper(name)]:
		k.ds.warnf(k.pos(key), CodeProxyEnv, "env.%s %s changes the effective destination of every connect; net.allow is matched on the proxy", verb, name).
			fix("allow the proxy's host:port in net.allow and expect NO_PROXY to gain 127.0.0.1,localhost")
	}
	return false
}

// effectivePATH is the PATH the run will see: env.set wins, then the
// inherited value when env.pass admits it (or there is no pass list) and
// env.deny does not remove it.
func (k *compiler) effectivePATH(denied map[string]bool) string {
	if v, ok := k.rt.Set["PATH"]; ok {
		return v
	}
	if denied["PATH"] || !k.o.pathSet {
		return ""
	}
	if k.c.Env.Pass == nil || slices.Contains(k.c.Env.Pass, "PATH") || slices.Contains(k.c.Env.Keep, "PATH") {
		return k.o.path
	}
	return ""
}
