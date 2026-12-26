// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/rulefile"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/runtime/capture/uprobe"
	cgroupenforce "github.com/attention-span-ai/tego/internal/runtime/enforce/cgroup"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func init() { register(cmdGC) }

// cmdGC is `tego gc [--keep <d>] [--dry-run] [--builds] [--json]` (R29): the operator's handle on the orphan sweep that
// run and stop make on every invocation. Those sweep only the runs the ledger root's live index names; gc walks every
// run directory under the root, ends any orphan, applies retention and removes what has aged out. Each run's flock is
// the whole serialization: gc takes the run's lock itself before it removes anything, so a launcher that locked first
// keeps its directory, and a run whose scope cleanup is not confirmed is kept (ADR 0124). --keep 0s removes every
// eligible run: an explicit 0 is never read as "no --keep", which would silently be the machine's retention (R29).
//
// The same retention prunes the ledger root's rule-change journal once the runs are swept (pruneRuleChanges): the
// lines older than it that no reader needs, the blobs no line names and the lock files of contracts with no line left.
// When gc applies the machine's retention and a config layer was skipped, the journal is left as it is, since that
// layer may set another retention. As root gc also sweeps the idle tier-2 builds on the bpf filesystem (ADR 0022);
// --builds removes such a build whatever its idle time.
func cmdGC() Command {
	var (
		keepText string
		dryRun   bool
		asJSON   bool
		builds   bool
	)
	return Command{
		Name:    "gc",
		Summary: "sweep orphans and expire old runs",
		Usage:   "[--keep <d>] [--dry-run] [--builds] [--json]",
		Flags: func(fs *flag.FlagSet) {
			fs.StringVar(&keepText, "keep", "", "retention window of the runs and the rule-change journal, e.g. 30d or 12h; "+
				"0s keeps no run that is not running (default: the machine's retention)")
			fs.BoolVar(&dryRun, "dry-run", false, "report what the pass would do without writing or removing anything")
			fs.BoolVar(&asJSON, "json", false, "one JSON object")
			fs.BoolVar(&builds, "builds", false, "as root, remove every idle tier-2 build now, not only those idle "+
				"for bpf.linger")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego gc: no arguments", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			keep, given, err := explicitDuration(fs, "keep", keepText)
			if err != nil {
				message(stderr, "", 0, 0, "tego gc: --keep: "+err.Error(), codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			if !given {
				keep = -1 // runGC: the machine's retention
			}
			if refuseInsideRun("gc", "cannot remove run records", stderr) {
				return identity.ExitError
			}
			return runGC(ctx, keep, dryRun, builds, asJSON, stdout, stderr)
		},
	}
}

// explicitDuration reads a duration flag registered as a string: given reports whether the command line
// set it (fs.Visit), and its text is parsed with config.ParseDuration, the machine config's own grammar (d,
// h, m, s, ms; never negative). flag.DurationVar refused "1d" although gc itself prints "30d" and the config
// file takes it, and it could not tell an explicit 0s from an absent flag (R29).
func explicitDuration(fs *flag.FlagSet, name, text string) (time.Duration, bool, error) {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	if !given {
		return 0, false, nil
	}
	d, err := config.ParseDuration(text)
	if err != nil {
		return 0, true, errors.New(strings.TrimPrefix(err.Error(), config.ErrUnit.Error()+": "))
	}
	return d, true, nil
}

// gcJSON is the --json shape: the sweep's counts plus one string per run that could not be finished, one
// per failed bpf sweep, prefixed "builds: ", "capture probes: " or "rings: ", and one for a rule-change
// journal not pruned, prefixed "rule-change journal: ".
type gcJSON struct {
	Root     string  `json:"root"`
	KeepS    float64 `json:"keep_s"`
	DryRun   bool    `json:"dry_run"`
	Scanned  int     `json:"scanned"`
	Orphaned int     `json:"orphaned"`
	Deleted  int     `json:"deleted"`
	// BuildsRemoved counts the idle tier-2 builds a root gc removed (ADR 0022).
	BuildsRemoved int `json:"builds_removed,omitempty"`
	// RingsReclaimed counts the run rings no run held that gc --builds removed (ADR 0026 (6)).
	RingsReclaimed int `json:"rings_reclaimed,omitempty"`
	// JournalLines, JournalBlobs and JournalLocks count what the rule-change journal's prune removed, or with
	// dry_run would remove: lines, blobs no line left names, and lock files (rulefile.Pruned).
	JournalLines int      `json:"journal_lines_pruned,omitempty"`
	JournalBlobs int      `json:"journal_blobs_pruned,omitempty"`
	JournalLocks int      `json:"journal_locks_removed,omitempty"`
	Errors       []string `json:"errors,omitempty"`
}

// runGC is the in-process body of gc. A negative keep is "no --keep": the machine's retention applies.
//
// gc loads in observation mode so changed layer modes cannot disable the command. An UNKNOWN
// baseline produces a report without deleting anything: a missing layer could keep runs longer
// or name another ledger. Before reading config, non-dry gc restores missing owner mode bits
// on the user's Tego state. It never removes group/other write bits; those need an owner repair.
func runGC(ctx context.Context, keep time.Duration, dryRun, builds, asJSON bool, stdout, stderr io.Writer) int {
	m, cds, root, code := loadGCMachine(dryRun, asJSON, stdout, stderr)
	if m == nil {
		return code
	}
	explicit := keep >= 0
	if keep < 0 {
		keep = m.Retention.Value
		// The machine's own retention is the pass a run start makes once per gc_interval (retainBeforeRun): this
		// one counts as it, and holds the stamp so no start runs one beside it.
		if !dryRun {
			if release, ok := claimRetention(root, 0, time.Now()); ok {
				defer release()
			}
		}
	}
	res, err := tegoruntime.Sweep(ctx, root, keep, sweepOptions(m, tegoruntime.WithSweepDryRun(dryRun))...)
	if err != nil {
		// Only an unreadable root reaches here; a single run's failure is in res.Errs and never
		// stops the pass (ledger.GC's contract).
		message(stderr, "", 0, 0, "tego gc: "+err.Error(), codeIO)
		return identity.ExitError
	}
	// A run the pass could not finish is reported and the pass still counts as done: the next gc meets
	// it again, and hiding it would make a recurring failure invisible.
	for _, e := range res.Errs {
		message(stderr, "", 0, 0, "tego gc: "+e.Error(), codeIO)
	}
	out := gcOutcome{root: root, keep: keep, dryRun: dryRun, res: res}
	// The rule-change journal ages with the runs, after them: a run the pass removed (or, dry, would remove) no
	// longer keeps the lines it reads. A prune failure is reported and the exit stays 0, as a run
	// the pass could not finish is. E9 silently keeps a missing-home user's journal unless --keep is explicit.
	out.pruned, out.pruneErr = pruneRuleChanges(ctx, m, root, keep, explicit, dryRun, res.Removed, cds)
	if perr := out.pruneErr; perr != nil {
		code := codeIO
		if errors.Is(perr, errRetentionUnknown) {
			code = config.CodeIgnored
		}
		message(stderr, "", 0, 0, "tego gc: rule-change journal: "+perr.Error(), code)
	}
	out.removed, out.reclaimed, out.bpfErrs = sweepBuilds(m, dryRun, builds, stderr)
	for _, e := range out.bpfErrs {
		message(stderr, "", 0, 0, "tego gc: "+e.Error(), codeIO)
	}
	if asJSON {
		b, err := json.Marshal(out.json())
		if err != nil {
			message(stderr, "", 0, 0, "tego gc: "+err.Error(), codeIO)
			return identity.ExitError
		}
		fmt.Fprintf(stdout, "%s\n", b)
		return identity.ExitOK
	}
	out.writeText(stdout)
	return identity.ExitOK
}

// loadGCMachine loads the machine config the sweep follows, after giving back the owner's mode bits on Tego's own
// state, and names the ledger root. A nil machine is a refusal already reported, with its exit code: gc deletes by
// the retention and root the config sets, so it reads every layer of it or does nothing.
func loadGCMachine(dryRun, asJSON bool, stdout, stderr io.Writer) (*config.Machine, []config.Diagnostic, string, int) {
	if !dryRun {
		restoreUserState("tego gc", stderr)
	}
	m, cds, err := loadMachine(config.TrustWarn)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		configRefused(stderr, "tego gc", err)
		why := "tego gc: nothing was swept or deleted: gc deletes by the retention and the ledger root the machine " +
			"config sets, so it reads every layer of it or does nothing"
		if dryRun && errors.Is(err, fs.ErrPermission) {
			why += "; --dry-run gives no mode back to its owner, which tego gc without it, or tego run, does"
		}
		message(stderr, "", 0, 0, why, identity.CodeConfigUntrusted)
		return nil, nil, "", identity.ExitError
	}
	if !m.BaselineKnown() {
		// A missing layer might retain runs longer or select a different root.
		message(stderr, "", 0, 0, "tego gc: nothing was swept or deleted: baseline UNKNOWN because the config could not be read completely; tego run or gc without --dry-run restores missing owner mode bits", config.CodeBaselineUnknown)
		if asJSON {
			_ = writeJSON(stdout, gcJSON{DryRun: dryRun, Errors: []string{"baseline UNKNOWN: config incomplete; nothing was swept or deleted"}})
		}
		return nil, nil, "", identity.ExitError
	}
	root, err := ledgerRootOf(m)
	if err != nil {
		message(stderr, "", 0, 0, "tego gc: "+err.Error(), codeIO)
		return nil, nil, "", identity.ExitError
	}
	if !dryRun {
		// The run directories an agent took from their owner would make gc fail on each of them: give the
		// owner's rights back first, as tego run does at its start. --dry-run changes no mode.
		restoreState("tego gc", tegoruntime.OwnState{Root: root}, stderr)
	}
	return m, cds, root, identity.ExitOK
}

// sweepBuilds is the bpf sweep of a root gc: the idle tier-2 builds and the run rings no run held. Neither --builds
// nor the linger sweep is dry-run aware, so under --dry-run nothing on the bpf filesystem is touched.
func sweepBuilds(m *config.Machine, dryRun, builds bool, stderr io.Writer) (removed, reclaimed int, errs []error) {
	switch {
	case dryRun && builds:
		// The summary alone read as "no idle build".
		message(stderr, "", 0, 0, "tego gc: --builds removes nothing under --dry-run; no build was touched", codeUsage)
	case dryRun:
	case !gcPrivileged():
		if builds {
			message(stderr, "", 0, 0, "tego gc: --builds needs root; no build was touched", codeUsage)
		}
	default:
		// After the orphans are ended, so a build whose only run was an orphan is idle by now.
		removed, reclaimed, errs = gcSweepBPF(m, builds)
	}
	return removed, reclaimed, errs
}

// gcOutcome is what a gc pass did: the runs it scanned and removed, the journal it pruned, the builds it removed.
type gcOutcome struct {
	root      string
	keep      time.Duration
	dryRun    bool
	res       tegoruntime.SweepResult
	pruned    rulefile.Pruned
	pruneErr  error
	removed   int // idle tier-2 builds
	reclaimed int // run rings no run held
	bpfErrs   []error
}

// json is the --json shape. Every failure is a string: a run that could not be finished, the journal not pruned, and
// each failed bpf sweep prefixed with what failed, so none reads as a run id (on stderr alone they left builds_removed
// 0 reading as "nothing to remove").
func (o gcOutcome) json() gcJSON {
	out := gcJSON{Root: o.root, KeepS: o.keep.Seconds(), DryRun: o.dryRun,
		Scanned: o.res.Scanned, Orphaned: o.res.Orphaned, Deleted: o.res.Deleted, BuildsRemoved: o.removed,
		RingsReclaimed: o.reclaimed, JournalLines: o.pruned.Lines, JournalBlobs: o.pruned.Blobs,
		JournalLocks: o.pruned.Locks}
	for _, e := range o.res.Errs {
		out.Errors = append(out.Errors, e.Error())
	}
	if o.pruneErr != nil {
		out.Errors = append(out.Errors, "rule-change journal: "+o.pruneErr.Error())
	}
	for _, e := range o.bpfErrs {
		out.Errors = append(out.Errors, e.Error())
	}
	return out
}

// writeText prints the counts, one line each for what the pass did.
func (o gcOutcome) writeText(stdout io.Writer) {
	verb := "deleted"
	if o.dryRun {
		verb = "would delete"
	}
	fmt.Fprintf(stdout, "scanned %d, ended %d orphaned, %s %d older than %s\n",
		o.res.Scanned, o.res.Orphaned, verb, o.res.Deleted, config.FormatDuration(o.keep))
	if o.pruned != (rulefile.Pruned{}) {
		verb = "pruned"
		if o.dryRun {
			verb = "would prune"
		}
		fmt.Fprintf(stdout, "rule-change journal: %s %d line(s), %d blob(s), %d lock file(s)\n", verb, o.pruned.Lines,
			o.pruned.Blobs, o.pruned.Locks)
	}
	if o.removed > 0 {
		fmt.Fprintf(stdout, "removed %d idle tier-2 build(s)\n", o.removed)
	}
	if o.reclaimed > 0 {
		fmt.Fprintf(stdout, "reclaimed %d run ring(s) no run held\n", o.reclaimed)
	}
}

// gcPrivileged reports whether gc may sweep the bpf filesystem: root of the initial user namespace (ADR 0042
// (5)(d)); a variable so a test can take the root path.
var gcPrivileged = config.InitNSRoot

// gcSweepBPF is a root gc's bpf sweep; a variable so a test can see its failures reported.
var gcSweepBPF = sweepBPF

// sweepBPF removes the idle tier-2 builds (every idle one when force, else those idle for bpf.linger), the
// capture probes a dead detacher left, and, when force, every run ring no run holds (ADR 0022, ADR 0026).
// Each failure is returned prefixed with the sweep it came from; one never stops the others.
func sweepBPF(m *config.Machine, force bool) (removed, reclaimed int, errs []error) {
	states, err := cgroupenforce.SweepBuilds(cgroupenforce.SweepOptions{Linger: m.BPF.Linger.Value, Force: force})
	if err != nil {
		errs = append(errs, fmt.Errorf("builds: %w", err))
	}
	for _, s := range states {
		if s.Removed {
			removed++
		}
	}
	// The capture probes of a library whose detacher never ran, in the builds that stay (ADR 0026 (7)).
	if _, err := uprobe.SweepLibraries("", "", time.Now()); err != nil {
		errs = append(errs, fmt.Errorf("capture probes: %w", err))
	}
	if force {
		// The rings a crashed launcher, an idle build's pool or an old build left count against every run's
		// bpf.ring_budget until something removes them; --builds does, now.
		n, _, err := cgroupenforce.ReclaimRings(cgroupenforce.SweepOptions{})
		if err != nil {
			errs = append(errs, fmt.Errorf("rings: %w", err))
		}
		reclaimed = n
	}
	return removed, reclaimed, errs
}
