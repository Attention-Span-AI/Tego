// SPDX-License-Identifier: AGPL-3.0-only

package nextrun

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/offlinecompile"
	"github.com/attention-span-ai/tego/internal/profilesrc"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Context is what a contract is compiled for: the run it will next govern, as the newest run of it recorded. A rule
// write is refused when Compile refuses the new text in this context, so it must be the context tego compiles in, or
// a write path refuses what tego runs or writes what tego then refuses.
type Context struct {
	// Caller is selected process context for an offline helper; nil uses local defaults.
	Caller *config.CallerContext
	// PlannedDirectories are setup-generated directories made before a new contract is published.
	PlannedDirectories []string

	// Replay is supplied only for historical reconstruction. Current validation leaves it nil.
	Replay *agent.BaselineReplay
	// Contract is the contract file's absolute path: where relative profile and fs entries are placed from.
	Contract string
	// Cwd is the run's working directory (run_start.cwd), which relative entries are read from; empty, the contract's
	// folder.
	Cwd string
	// Unplaced says that nobody knows the run's folder yet: rules saved by name, linked to no project and used by no run.
	// They are compiled as tego rules import checks them, away from any project (noFolder) and not in the folder the
	// saved copy lies in, which ./ would hold: a path they name that is not there is no error. Cwd is not read.
	Unplaced bool
	// Tier is the tier the run ran at (run_start.tier): an auto contract resolves to it, not to the highest tier the
	// compiling binary could build, which the run did not get.
	Tier string
	// Tiers is what an auto contract resolves among when Tier is empty or the text pins a tier other than Tier (a free
	// edit that changes the tier): `tego rule` passes the tiers its build has; the dashboard, which links no backend,
	// passes none, so auto resolves to the machine ceiling.
	Tiers []backend.Tier
	// RunCommandGrant is the exec rule tego run's command line added for the run (run_start.run_command_grant).
	RunCommandGrant string
	// PATH is the compiling process's PATH, which exec basenames are found on first.
	PATH string
	// ExecDirs are the directories, ":"-joined, of the programs the run exec'd: the PATH the run found them on, which
	// a service-started dashboard's own PATH lacks. They are added only when PATH alone does not compile. Empty,
	// they are read from RunDir's ledger then, and only then.
	ExecDirs string
	// RunDir is the run directory ExecDirs is read from when empty; "" reads none.
	RunDir string
	// Home is the invoking user's home ("" leaves the compiler's default).
	Home string
	// Anchor is the chain anchor file the compile refuses the agent ("" for none known).
	Anchor string
	// RuntimeDirs are the bases under which the invoking user's runs keep their private directories (R10a): both
	// write paths pass config.RuntimeDirBases, the list the launcher checks.
	RuntimeDirs []string
	// Exe is the running tego binary, which R10 keeps out of every write entry with what PATH finds
	// (agent.WithOwnBinaries); "" where it cannot be named, as in tego-control, which runs from a sealed copy.
	Exe string
}

// Compile loads text as the contract at cc.Contract through the machine's profile sources and compiles it in cc,
// first on cc.PATH and, when that fails, on cc.PATH plus the run's exec directories. The error's text is the compile's
// error diagnostics, as tego compile prints them.
func Compile(ctx context.Context, m *config.Machine, cc Context, text []byte) (*agent.RuleTable, error) {
	if m == nil {
		return nil, errors.New("no machine config to compile against")
	}
	c, ds, err := agent.LoadBytes(cc.Contract, text, profileChain(m, cc.Caller))
	if err != nil {
		return nil, DiagError(ds, err)
	}
	return CompileLoaded(ctx, m, cc, c)
}

// CompileLoaded compiles one already loaded immutable contract snapshot in cc.
// It never loads profiles again, so callers can bind or redact using exactly the
// merged values that the compiler reads. Its offline resolution and PATH fallback
// are the same as Compile's.
func CompileLoaded(ctx context.Context, m *config.Machine, cc Context, c *agent.Contract) (*agent.RuleTable, error) {
	rt, _, err := CompileLoadedWithNotes(ctx, m, cc, c)
	return rt, err
}

// CompileLoadedWithNotes is CompileLoaded that also returns the compile's notes and warnings: what `tego rules check`
// prints beside "ok". A host the offline compile did not look up is left out (the check does no DNS, and the dashboard
// lists such hosts apart).
func CompileLoadedWithNotes(ctx context.Context, m *config.Machine, cc Context, c *agent.Contract) (*agent.RuleTable, []agent.Diagnostic, error) {
	if m == nil {
		return nil, nil, errors.New("no machine config to compile against")
	}
	if c == nil {
		return nil, nil, errors.New("no loaded contract to compile")
	}
	// Offline: a host name is resolved at run start (E18), as `tego compile --offline` defers it. Offline alone still
	// looks every host up and only makes a failure a warning, so the check answers every lookup itself (noLookup).
	// Neither write path does DNS on a check, a box without a resolver can
	// still change a contract that names hosts, and both give a mistyped host the same verdict: it fails the next run's
	// start. No verdict reads an address: offline, only warnings do, and Compile returns none. The host names a change
	// adds are looked up apart, once and within a budget, for a warning (UnresolvedHosts).
	cwd := cc.Cwd
	switch {
	case cc.Unplaced:
		cwd = noFolder
	case cwd == "":
		cwd = filepath.Dir(cc.Contract)
	}
	in := offlinecompile.Inputs{Ctx: ctx, Resolver: noLookup{}, Cwd: cwd, Home: cc.Home, ChainAnchor: cc.Anchor, OwnBinary: cc.Exe,
		PlannedDirectories: cc.PlannedDirectories, RuntimeDirs: cc.RuntimeDirs, Caller: cc.Caller, RunCommand: cc.RunCommandGrant, Tiers: cc.Tiers}
	if t := runTier(cc.Tier, c.Tier); t != "" {
		in.Tiers = []backend.Tier{t}
	}
	compile := agent.Compile
	if cc.Replay != nil {
		compile = cc.Replay.Compile
	}
	options := func(path string) []agent.CompileOption {
		opts := offlinecompile.Options(in, path)
		if cc.Unplaced {
			opts = append(opts, agent.DeferMissingPaths())
		}
		return opts
	}
	rt, ds, err := compile(c, m, options(cc.PATH)...)
	if err != nil {
		more := cc.ExecDirs
		if more == "" && cc.RunDir != "" {
			more = ExecDirs(cc.RunDir, cc.PATH)
		}
		if more != "" {
			rt, ds, err = compile(c, m, options(joinPath(cc.PATH, more))...)
		}
	}
	if err != nil {
		return nil, nil, DiagError(ds, err)
	}
	var notes []agent.Diagnostic
	for _, d := range ds {
		if d.Code != agent.CodeHostUnresolvable {
			notes = append(notes, d)
		}
	}
	return rt, notes, nil
}

// noFolder stands in for the run's folder where nobody knows it (Context.Unplaced): a folder that is not there, so that
// no entry of the rules means what happens to lie in a real one.
const noFolder = "/nonexistent"

// noLookup is the resolver a check compiles with: it answers every lookup at once with errNotLookedUp, so a check never
// waits on DNS. The compile is offline, which makes that answer a warning, and Compile returns no warning.
type noLookup struct{}

var errNotLookedUp = errors.New("not looked up: a rule check resolves no host name (the next run does, at its start)")

func (noLookup) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errNotLookedUp
}

// runTier is the run's tier when the text keeps the tier the run got: auto (no pin) or a pin of that same tier. A text
// that pins another tier (only a free edit does) is compiled as tego would compile it, not as if this machine built
// only the run's tier, so the preview's table and Reach are the next run's.
func runTier(run string, pin agent.TierPin) backend.Tier {
	t, err := backend.ParseTier(run)
	if err != nil {
		return ""
	}
	if p := backend.Tier(pin); p != "" && p != backend.TierAuto && p != t {
		return ""
	}
	return t
}

// TierIsTheRuns reports whether a table compiled for the contract text that pins pin, with run the tier of a recorded
// run ("" for none), has the tier the next run will have: the recorded run's, when the text keeps it, or the tier the
// text pins and this machine gives. An auto contract that never ran resolves to what the compiling machine could
// build, which the run may not get.
func TierIsTheRuns(run string, pin agent.TierPin, got backend.Tier) bool {
	if t := runTier(run, pin); t != "" {
		return got == t
	}
	p := backend.Tier(pin)
	return p != "" && p != backend.TierAuto && got == p
}

func joinPath(a, b string) string {
	if a == "" {
		return b
	}
	return a + ":" + b
}

// ExecDirs is the directories (not already on path) of the programs the run in the run directory dir exec'd,
// ":"-joined: where the run's own PATH found them. It reads at most the first 5000 exec lines.
func ExecDirs(dir, path string) string {
	const maxExecScan = 5000
	r, err := ledger.OpenReader(dir)
	if err != nil {
		return ""
	}
	defer func() { _ = r.Close() }()
	r.SkipNewerVersions()
	seen := map[string]bool{}
	for _, d := range strings.Split(path, ":") {
		seen[d] = true
	}
	var out []string
	n := 0
	for e, err := range r.Iter() {
		if err != nil || n >= maxExecScan {
			break
		}
		if e.Kind != record.KindExec {
			continue
		}
		n++
		var p record.ExecPayload
		if e.DecodePayload(&p) != nil || !filepath.IsAbs(p.Path) {
			continue
		}
		if d := filepath.Dir(p.Path); !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return strings.Join(out, ":")
}

// DiagError is err with the compile's error diagnostics as its text, as tego compile prints them.
func DiagError(ds []agent.Diagnostic, err error) error {
	var errs []agent.Diagnostic
	for _, d := range ds {
		if d.IsError() {
			errs = append(errs, d)
		}
	}
	if len(errs) == 0 {
		return err
	}
	var b bytes.Buffer
	_ = agent.WriteDiagnostics(&b, errs) // a bytes.Buffer write does not fail
	return errors.New(strings.TrimSpace(b.String()))
}

func profileChain(m *config.Machine, caller *config.CallerContext) agent.ProfileSource {
	if caller != nil {
		return profilesrc.Chain(m, *caller)
	}
	return profilesrc.Chain(m)
}
