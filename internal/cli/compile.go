// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/internal/policy/decide"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/internal/runtime/limits"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdCompile) }

// launchEnviron is the environment `tego compile` and `tego run` hand Compile (agent.WithEnviron), whose names
// secret-env checks: this process's. A variable so a test can compile against a fixed environment instead of its
// caller's shell.
var launchEnviron = os.Environ

// cmdCompile is `tego rules check <agent.yaml | name> [--test <table> [--tier <t>[,<t>]]] [--offline] [--json] [--merged | --effective] [--upgrade]` (R29):
// agent.Load, agent.Compile against the machine ceilings, diagnostics on stderr in
// agent.Diagnostic's codes (R26), the rule table on stdout. With --test the compiled table is
// evaluated against a table of hypothetical actions instead of printed (R28). Exit 0 with only
// warnings, 1 on any error diagnostic or failing row (R25), 2 on usage or a malformed table. A contract
// argument of "-" reads the contract from standard input (loadContract), and an agent's name the contract the
// registries resolve it to, whose source the print names.
//
// --merged prints the merged contract (agent.Contract.Canonical: every profile of its extends laid in, a preset's
// included) in place of the rule table, once it has compiled: the one rule file a run records as contract.yaml, whose
// sha256 is contract_hash (R13, ADR 0068).
//
// --upgrade rewrites a contract to the next contract version (docs/VERSIONING.md §3). Version 0 is the only one, so the
// flag is accepted and refused with exit 2, saying so, rather than rejected as unknown or ignored (errUpgradeNoTarget).
func cmdCompile() Command {
	var f compileFlags
	return Command{
		Name:    "compile",
		Summary: "load a contract, validate it and print the rule table",
		Usage:   "<agent.yaml | name | - for stdin> [--test <table.yaml> [--tier <t>[,<t>]]] [--offline] [--json] [--merged | --effective] [--upgrade]",
		Flags:   f.register,
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 1 || fs.Arg(0) == "" {
				message(stderr, "", 0, 0, "tego compile: exactly one contract file or agent name", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			req, file, problem := f.request()
			if problem != "" {
				if file {
					message(stderr, fs.Arg(0), 0, 0, problem, codeUsage)
				} else {
					message(stderr, "", 0, 0, problem, codeUsage)
				}
				return identity.ExitUsage // R25: usage error
			}
			return runCompile(ctx, fs.Arg(0), req, stdout, stderr)
		},
	}
}

// compileFlags is what `tego compile`'s flags said, before they are checked.
type compileFlags struct {
	offline, asJSON, upgrade, merged, effective bool
	testTable, tiers, execLine                  string
}

func (f *compileFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&f.offline, "offline", false, "an unresolvable host is a warning; run resolves it")
	fs.BoolVar(&f.asJSON, "json", false, "print the compiled table as one JSON object")
	fs.StringVar(&f.testTable, "test", "", "evaluate a table of action/expected-verdict rows against the compiled table")
	fs.StringVar(&f.tiers, "tier", "", "with --test: the tiers to answer in, comma-separated (default: every tier a run of the contract can get)")
	fs.BoolVar(&f.upgrade, "upgrade", false, "rewrite the contract to the newest contract version (none newer than 0 exists yet)")
	fs.BoolVar(&f.merged, "merged", false, "print the merged contract, every profile it extends laid in: the one rule file, whose sha256 is contract_hash")
	fs.BoolVar(&f.effective, "effective", false, "print the effective contract with the machine baseline applied, whose sha256 is effective_hash")
	fs.StringVar(&f.execLine, "exec", "", "evaluate one command line against the exec rules in every tier, words split on spaces, quotes grouping (ADR 0048)")
}

// request checks the print options against each other and resolves them into what one compile is asked for. A problem
// is the line to say; file says it names the contract's file.
func (f *compileFlags) request() (req compileRequest, file bool, problem string) {
	switch {
	case f.upgrade:
		// Nothing this binary can rewrite to.
		return req, true, "tego compile: --upgrade: " + errUpgradeNoTarget.Error()
	case f.effective && (f.merged || f.testTable != "" || f.execLine != "" || f.asJSON):
		return req, false, "tego rules check: --effective is a separate output; give one print option"
	case f.merged && (f.testTable != "" || f.execLine != "" || f.asJSON):
		return req, false, "tego compile: --merged prints the merged contract; --test, --exec and --json are other prints, give one"
	case f.execLine != "" && f.testTable != "":
		return req, false, "tego compile: --exec and --test are two ways to ask; give one"
	case f.execLine != "" && f.asJSON:
		return req, false, "tego compile: --exec prints a report to read, with no --json form; use --test with --json for output a script parses"
	}
	if f.execLine != "" {
		if argv, _, err := execmatch.SplitWords(f.execLine); err != nil || len(argv) == 0 {
			return req, false, "tego compile: --exec: write a command line, words split on spaces, \"...\" or '...' grouping one"
		}
	}
	var only []backend.Tier
	if f.tiers != "" {
		if f.testTable == "" && f.execLine == "" {
			return req, false, "tego compile: --tier needs --test: it names the tiers a test table answers in"
		}
		var err error
		if only, err = parseTierList(f.tiers); err != nil {
			return req, false, "tego compile: --tier: " + err.Error()
		}
	}
	return compileRequest{testTable: f.testTable, execLine: f.execLine, tiers: only, offline: f.offline, asJSON: f.asJSON,
		merged: f.merged, effective: f.effective}, false, ""
}

// errUpgradeNoTarget is compile --upgrade until a contract version after 0 exists. It is buildable the
// day spec/agent/v1 lands: a v0 file then loads, is rewritten field by field into v1 and its diff is
// printed (VERSIONING.md §3), and this refusal becomes that rewrite.
var errUpgradeNoTarget = errors.New("this binary knows contract version 0 only, so there is no newer version " +
	"to rewrite the file to; --upgrade rewrites a v0 contract once contract version 1 exists (docs/VERSIONING.md §3)")

// compileRequest is what one compile was asked for, beyond the contract's path.
type compileRequest struct {
	testTable string
	// execLine is --exec: one command line to evaluate against the exec rules (ADR 0048 (4)).
	execLine string
	// tiers is --tier: the tiers the test table answers in, in place of the tiers a run can get.
	tiers   []backend.Tier
	offline bool
	asJSON  bool
	// merged is --merged: print the merged contract in place of the table.
	merged    bool
	effective bool
	// resolver is a per-call dependency; nil keeps the system resolver.
	resolver agent.Resolver
}

// parseTierList reads --tier's comma-separated enforcement tiers, each once.
func parseTierList(s string) ([]backend.Tier, error) {
	var out []backend.Tier
	for name := range strings.SplitSeq(s, ",") {
		t, err := backend.ParseTier(strings.TrimSpace(name))
		if err != nil || !t.AtOrBelow(backend.TierBPFLSM) {
			return nil, fmt.Errorf("%q is not landlock, cgroup or bpflsm", strings.TrimSpace(name))
		}
		if slices.Contains(out, t) {
			return nil, fmt.Errorf("%s is named twice", t)
		}
		out = append(out, t)
	}
	return out, nil
}

// autoSet is every enforcement tier a run of an auto contract by this process can get (doctor.AutoTiers): those
// this binary constructs (enforce.Buildable), tier cgroup and above only as root, tier bpflsm only with bpf in the
// LSM list, with the built tiers it leaves out. Compile resolves auto to the highest of them, compile --test answers
// in each, and its header names the built tiers left out (ADR 0019). This is the preconditions alone, which load no
// program and need no privilege, for the callers that advise (init, learn, rule, the dashboard's contract list): a tier
// whose functional probes fail here is still answered for, which errs toward reporting a difference, never toward
// certifying a refusal. Reading the build alone, a tegobpf build run by a normal user compiled an auto contract at
// tier bpflsm and refused its fs.ask_read for a tier no run of that user gets. A variable so tests can describe
// another build and machine.
var autoSet = doctor.AutoTiers

// builtTiers is the tiers an auto run by this process can get (autoSet), the set every compile passes to
// agent.WithTiers.
func builtTiers() []backend.Tier { return autoSet().Tiers }

// pidNamespaceTierDiagnostics keeps a context exclusion separate from the build inventory. WithTiers carries the
// usable set into the pure compiler; its generic missing-build warning is inaccurate for a root tier this binary builds
// but this process is left without. Without root the check cannot know whether a run of the contract is refused: a run
// as root may start it, so the warning says the level is checked only with sudo, and never that every run is refused.
func pidNamespaceTierDiagnostics(rt *agent.RuleTable, ds []agent.Diagnostic, available doctor.AutoSet) []agent.Diagnostic {
	if rt == nil {
		return ds
	}
	var message, fix string
	switch {
	case slices.Contains(available.NeedPIDNamespace, rt.Tier):
		message = fmt.Sprintf("pinned tier %s requires the kernel's first process-id namespace; every run of this contract is refused", rt.Tier)
		fix = "use tier landlock here, or run the root tier from the kernel's first process-id namespace"
	case slices.Contains(available.NeedRoot, rt.Tier):
		message = fmt.Sprintf("pinned tier %s needs root: it is checked only when run as root (with sudo), so this check cannot say whether a run of this contract is refused", rt.Tier)
		fix = "run the same command as root (with sudo) to see this level's findings, or use tier landlock, which needs no root"
	case slices.Contains(available.NeedBPFLSM, rt.Tier):
		message = fmt.Sprintf("pinned tier %s is built into this tego but unavailable on this machine; tego doctor names why, and every run of this contract is refused", rt.Tier)
		fix = "run tego doctor to see why this machine does not offer the tier, or pin a tier it offers"
	default:
		return ds
	}
	out := slices.Clone(ds)
	for i, d := range out {
		if d.Code == backend.CodeTierUnavailable && d.Severity == agent.SeverityWarning && d.Tier == "" {
			out[i].Message, out[i].Fix = message, fix
		}
	}
	return out
}

// checkOptions is what `tego compile` hands Compile: the caller's environment and the tiers this binary builds.
func checkOptions(ctx context.Context, m *config.Machine, req compileRequest, set doctor.AutoSet, pred *rootPrediction) []agent.CompileOption {
	opts := []agent.CompileOption{agent.WithContext(ctx), agent.WithPATH(os.Getenv("PATH")), agent.WithEnviron(launchEnviron()), agent.WithClock(time.Now), agent.WithTiers(set.Tiers...), agent.WithMadeAtStart(agentknow.MadeAtStart)}
	// Prediction describes the requested tier, rather than this caller's launch privileges.
	// Keep WithTiers and Reach unchanged: they still describe what this caller can launch.
	rootTier := func(t backend.Tier) bool { return t == backend.TierCgroup || t == backend.TierBPFLSM }
	if slices.ContainsFunc(req.tiers, rootTier) || slices.ContainsFunc(set.Tiers, rootTier) ||
		slices.ContainsFunc(set.NeedRoot, rootTier) || slices.ContainsFunc(set.NeedBPFLSM, rootTier) || slices.ContainsFunc(set.NeedPIDNamespace, rootTier) {
		opts = append(opts, agent.WithNamePrediction(pred.cutTable))
	}
	// Columns for root tiers alone: what this user may not list there is root's to list, an unknown, not this user's error.
	if len(req.tiers) > 0 && !slices.ContainsFunc(req.tiers, func(t backend.Tier) bool { return !rootTier(t) }) {
		opts = append(opts, agent.RootTiersOnly())
	}
	if req.resolver != nil {
		opts = append(opts, agent.WithResolver(req.resolver))
	}
	if m.Home != "" {
		opts = append(opts, agent.WithHome(m.Home))
	}
	// The same chain anchor `run` guards, so compile and run agree on R10.
	opts = append(opts, anchorCompileOptions(m)...)
	if req.offline {
		opts = append(opts, agent.Offline())
	}
	return opts
}

// writeRuleTable prints the compiled rule table: as the JSON document, or as the source line and the table with what
// follows it (the harness' provisioning, the plane's compaction, what is frozen, the effective settings), stopping at
// the first write that fails.
func writeRuleTable(stdout, stderr io.Writer, ref contractRef, m *config.Machine, rt *agent.RuleTable, label string, asJSON bool) error {
	if asJSON {
		t := tableJSON(rt)
		t.Source = sourceJSON(ref, rt)
		t.Machine = machineJSON(m)
		return writeJSON(stdout, t)
	}
	if err := printSource(stdout, ref); err != nil {
		return err
	}
	if err := agent.PrintRuleTable(stdout, rt); err != nil {
		return err
	}
	if err := printHarnessProvision(stdout, stderr, label, rt); err != nil {
		return err
	}
	if err := printPlaneCompaction(stdout, rt); err != nil {
		return err
	}
	if err := printFrozen(stdout, rt); err != nil {
		return err
	}
	return printEffective(stdout, m)
}

// runCompile is the in-process body of compile.
func runCompile(ctx context.Context, path string, req compileRequest, stdout, stderr io.Writer) int {
	testTable, asJSON := req.testTable, req.asJSON
	m, cds, err := loadMachine(config.TrustAbort)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		configRefused(stderr, "tego compile", err)
		return identity.ExitError // R25: Tego's own error (I/O on a config layer)
	}
	if _, rerr := enterProject(path, m); rerr != nil {
		printRefusedName(stderr, "tego rules check", path, m, rerr)
		return identity.ExitFinding
	}
	ref, rerr := resolveContract(path, false, m)
	if rerr != nil {
		printRefusedName(stderr, "tego rules check", path, m, rerr)
		return identity.ExitFinding // R25: a finding, as a missing contract file is
	}
	c, ds, err := ref.load(profileSources(m))
	_ = agent.WriteDiagnostics(stderr, ds)
	label := ref.label()
	if err != nil {
		return loadFailed(stderr, label, ds, err)
	}
	if ctx.Err() != nil {
		message(stderr, "", 0, 0, "tego compile: interrupted", codeIO)
		return identity.ExitError // R25: Tego's own error (interrupted)
	}
	set := autoSet()
	pred := &rootPrediction{rerun: rerunArgs(path, req)}
	opts := append(checkOptions(ctx, m, req, set, pred), ref.otherWork(m))
	rt, ds, err := agent.Compile(c, m, opts...)
	if ctx.Err() != nil {
		message(stderr, "", 0, 0, "tego compile: interrupted", codeIO)
		return identity.ExitError // R25: interrupted compilation is an I/O failure, not a contract finding
	}
	ds = pidNamespaceTierDiagnostics(rt, ds, set)
	_ = agent.WriteDiagnostics(stderr, ds)
	if err != nil {
		for _, d := range ds {
			if d.IsError() && (d.Code == agent.CodeBaselinePlacement || d.Code == agent.CodeBaselineUnknown) {
				return identity.ExitError
			}
		}
		return loadFailed(stderr, label, ds, err)
	}
	warnCostUnpriced(stderr, label, rt, m)
	noteHeldNotThere(stderr, rt)
	noteHeldPlaces(stderr, rt)
	// The decision plane's keyed-inode cap and this launcher's descriptor cap
	// (§2.4 condition 7): a table over either is refused at a pinned bpflsm, never truncated, and an auto run of it is
	// given tier cgroup.
	if d, ok := decide.PlaneDiagnostic(rt, label, enforce.PlaneFDCap()); ok {
		_ = agent.WriteDiagnostics(stderr, []agent.Diagnostic{d})
		if d.Severity == agent.SeverityError {
			return identity.ExitFinding // R25: compile found an error
		}
	}
	rows := enforce.NetRowDiagnostics(rt, label, testEnv(rt, m).Resolvers)
	_ = agent.WriteDiagnostics(stderr, rows)
	if slices.ContainsFunc(rows, agent.Diagnostic.IsError) {
		return identity.ExitFinding // R25: a start would refuse it over these rows
	}
	warnScriptRefusal(stderr, label, rt, ds)
	if req.merged {
		return printMerged(stdout, stderr, c)
	}
	if req.effective {
		return printMerged(stdout, stderr, rt.EffectiveContract)
	}
	if testTable != "" {
		return runCompileTest(rt, m, testTable, req.tiers, asJSON, pred, stdout, stderr)
	}
	if req.execLine != "" {
		return runCompileExec(rt, m, req.execLine, req.tiers, pred, stdout, stderr)
	}
	err = writeRuleTable(stdout, stderr, ref, m, rt, label, asJSON)
	if err != nil {
		message(stderr, "", 0, 0, "tego compile: "+err.Error(), codeIO)
		return identity.ExitError // R25: Tego's own error
	}
	return identity.ExitOK
}

// warnScriptRefusal says, in the run's own words, that tego run will not start over a script's interpreter. Where
// compile has said so itself, of an exec.allow entry ([interpreter]), nothing is added.
func warnScriptRefusal(stderr io.Writer, label string, rt *agent.RuleTable, ds []agent.Diagnostic) {
	if slices.ContainsFunc(ds, func(d agent.Diagnostic) bool { return d.Code == agent.CodeInterpreter }) {
		return
	}
	if err := enforce.ScriptRefusal(rt); err != nil {
		messageWrapped(stderr, label, 0, 0, "warning: tego run will not start: "+err.Error(), codeRun)
	}
}

// printMerged writes the merged contract's canonical form, the bytes contract_hash is the sha256 of (R13), and
// nothing else, so `tego compile --merged agent.yaml | sha256sum` is the run's contract_hash.
func printMerged(stdout, stderr io.Writer, c *agent.Contract) int {
	data, err := c.Canonical()
	if err == nil {
		_, err = stdout.Write(data)
	}
	if err != nil {
		message(stderr, "", 0, 0, "tego compile: --merged: "+err.Error(), codeIO)
		return identity.ExitError // R25: Tego's own error
	}
	return identity.ExitOK
}

// codeHeldNotThere marks the notes of the places held while they are not there.
const codeHeldNotThere = "held-not-there"

// noteHeldNotThere says, once per write entry, which places beneath it the built-in deny_write set holds while they are
// not there yet (ADR 0177): a run refused making one is told how to lift it, by naming that place in fs.write. Under
// fs.assurance: kernel compile's own finding names them (unenforced), so the note is left out. A contract's own
// fs.deny_write entry that is not there is noted at tier bpflsm alone, where compile has no warning about it: a name
// typed wrong would otherwise hold a place nobody meant and leave the meant one open, with no word.
func noteHeldNotThere(stderr io.Writer, rt *agent.RuleTable) {
	for _, r := range rt.DenyWrite {
		if rt.Tier != backend.TierBPFLSM || !r.IsDeclaredDenyWrite() || !r.Missing || len(r.Names) == 0 {
			continue
		}
		what := "a run may not make it"
		if held := heldWhole(r); held != "" {
			what = "a run may not make " + held + " or anything beneath it"
		}
		messageWrapped(stderr, "", 0, 0, "note: fs.deny_write "+strconv.Quote(r.Raw)+": "+r.Path+" is not there yet, and "+what+
			"; check the spelling if you meant a place that is there", codeHeldNotThere)
	}
	if rt.FilesystemAssurance() == agent.FSAssuranceKernel {
		return
	}
	var order []string
	places := map[string][]string{}
	raws := map[string]string{}
	for _, r := range rt.DenyWrite {
		if !r.BuiltIn || r.BuiltinRule != "" || !r.Missing || len(r.Names) == 0 {
			continue
		}
		at := ""
		for i := range rt.FS {
			w := &rt.FS[i]
			if w.Kind == agent.FSWrite && agent.Covers(w.Canonical(), filepath.Dir(r.Names[0].Path)) && len(w.Canonical()) > len(at) {
				at, raws[w.Canonical()] = w.Canonical(), w.Raw
			}
		}
		if at == "" {
			continue
		}
		if _, ok := places[at]; !ok {
			order = append(order, at)
		}
		place := r.Path
		if held := heldWhole(r); held != "" {
			place += " (held at " + held + " with all that lies beneath it)"
		}
		places[at] = append(places[at], place)
	}
	for _, at := range order {
		messageWrapped(stderr, "", 0, 0, "note: fs.write "+strconv.Quote(raws[at])+": the built-in deny_write set holds "+
			strings.Join(places[at], ", ")+", not made yet, since each runs code outside the run once made: the run is "+
			"refused making them, in the kernel where a decision plane decides it and best effort at tier landlock and on "+
			"tier cgroup's listener; to let it make one, name that place itself in fs.write", codeHeldNotThere)
	}
}

// heldWhole is the name r holds with all beneath it when that is not r's own place, "" when it is: a folder held for a
// name too long for the plane, a file where the way needs a folder, or the first name not there above the place.
func heldWhole(r agent.FSRule) string {
	for _, n := range r.Names {
		if n.Missing && n.Path != filepath.Clean(r.Resolved) && n.Path != filepath.Clean(r.Path) {
			return n.Path
		}
	}
	return ""
}

// warnCostUnpriced warns that a cost_usd budget never trips on this machine, where no price table loads: a
// run estimates no cost without one (limits.FromMachine, E15), so the budget is never reached, and compile
// said nothing (R32). A budget the contract declares is reported [budget-unmetered], since its run is then refused;
// one a machine ceiling alone imposes stays [unenforced]. A table that loads but names no server_tool_per_request fee is warned
// about too: a run ends at the first response reporting server-tool requests, whose cost the table cannot bound
// (ADR 0037), and one whose every entry lacks an input or output price: a budget the contract
// declares is then [budget-unmetered], its run refused as under no table, and one a machine ceiling
// alone imposes [unenforced], a run ending at its first response (R2). The table is read as run reads it, and never
// fails the compile.
func warnCostUnpriced(stderr io.Writer, path string, rt *agent.RuleTable, m *config.Machine) {
	if !rt.Limits.Bounded(agent.BudgetCostUSD) {
		return
	}
	table, warn := limits.FromMachine(m)
	var d agent.Diagnostic
	switch {
	case warn != nil && rt.Contract != nil && rt.Contract.Limits.CostUSD != nil:
		// A budget the contract declares: its run is refused, 125 [budget-unmetered] (runtime.ErrBudgetUnmetered).
		d = agent.Diagnostic{File: path, Code: identity.CodeBudgetUnmetered, Severity: agent.SeverityWarning,
			Message: "limits.cost_usd budget never trips: no price table (" + warn.Message + "), and every run of this contract on this machine is refused",
			Fix:     "install a price table at the machine config's prices: path, or bound the run with tokens instead"}
	case warn != nil:
		d = agent.Diagnostic{File: path, Code: agent.CodeUnenforced, Severity: agent.SeverityWarning,
			Message: "limits.cost_usd budget never trips: no price table (" + warn.Message + ")",
			Fix:     "install a price table at the machine config's prices: path, or bound the run with tokens instead"}
	case table != nil && !table.PricesAnyModel() && rt.Contract != nil && rt.Contract.Limits.CostUSD != nil:
		// A budget the contract declares under a table that prices no model: its run is refused, as under no
		// table (runtime.refuseUncountedBudget).
		d = agent.Diagnostic{File: path, Code: identity.CodeBudgetUnmetered, Severity: agent.SeverityWarning,
			Message: "limits.cost_usd budget prices no model: every entry of the price table " + table.Path +
				" lacks an input_per_mtok or an output_per_mtok, and every run of this contract on this machine is refused",
			Fix: "give at least one model entry both input_per_mtok and output_per_mtok, or bound the run with tokens instead"}
	case table != nil && !table.PricesAnyModel():
		d = agent.Diagnostic{File: path, Code: agent.CodeUnenforced, Severity: agent.SeverityWarning,
			Message: "limits.cost_usd budget prices no model: every entry of the price table " + table.Path +
				" lacks an input_per_mtok or an output_per_mtok; a run ends at its first response",
			Fix: "give at least one model entry both input_per_mtok and output_per_mtok"}
	case table != nil && len(table.Models) > 0 && len(table.ServerToolPerRequest) == 0:
		d = agent.Diagnostic{File: path, Code: agent.CodeUnenforced, Severity: agent.SeverityWarning,
			Message: "limits.cost_usd budget cannot price server-tool requests: the price table " + table.Path +
				" has no server_tool_per_request; a run ends at the first response that reports any",
			Fix: "add server_tool_per_request fees (e.g. web_search_requests) to the price table"}
	default:
		return
	}
	if rt.Contract != nil {
		if p, ok := rt.Contract.Pos("limits.cost_usd"); ok {
			d.File, d.Line, d.Col = p.File, p.Line, p.Col
		}
	}
	_ = agent.WriteDiagnostics(stderr, []agent.Diagnostic{d})
}

// writeTestResults prints a compile --test run as text: the tiers answered in, what the columns assume, one line per
// row, and the totals.
func writeTestResults(stdout io.Writer, rt *agent.RuleTable, path string, tiers []backend.Tier, from string, results []agent.TestResult, failed int, plane *decide.PlaneEvaluator) {
	fmt.Fprintf(stdout, "tiers %s (%s)\n", tierList(tiers), from)
	if rt.NetworkAssurance() == agent.NetAssuranceKernel {
		// A contract that holds its opens is no exception (ADR 0128): the plane passes the open deputy by its identity
		// and refuses every other task's control receive.
		fmt.Fprintf(stdout, "net.assurance: %s\n", AssuranceImportsNote)
	}
	if plane != nil {
		note := PlaneColumnNote
		if plane.NameEntries() > 0 {
			note += "; " + PlaneColumnNamesNote
		}
		fmt.Fprintf(stdout, "bpflsm: %s\n", note)
	}
	for _, r := range results {
		if r.Pass {
			fmt.Fprintf(stdout, "PASS %s%s%s\n", record.Printable(r.Row.Label()), resolvedNote(r.Resolved), bestEffortNote(r.Columns))
			continue
		}
		fmt.Fprintf(stdout, "FAIL %s%s%s (%s:%d): %s\n", record.Printable(r.Row.Label()), resolvedNote(r.Resolved), bestEffortNote(r.Columns), record.Printable(path), r.Row.Line, testFailure(rt, r))
	}
	fmt.Fprintf(stdout, "%d rows: %d passed, %d failed\n", len(results), len(results)-failed, failed)
}

// runCompileTest evaluates a `compile --test` table against the compiled rule table (R28): a line
// naming the tiers the table answers in, one PASS or FAIL line per row, in file order, and a summary.
// A malformed table is a usage error and no row runs (§7); a failing row is a finding, exit 1 (R25).
//
// A row answers in every tier a run of the contract can get (RuleTable.Reach: the pinned tier, or every tier
// this binary builds that a run by this process can get here, autoSet), or in --tier's, and passes only if it holds
// in each (ADR 0019); the first line names where the tiers came from (reachOrigin). A row's own tier: narrows it to
// that tier: answering in the tier auto compiled to (bpflsm, which no build contained) would certify refusals the run's
// own tier did not make. No machine is probed (R33).
func runCompileTest(rt *agent.RuleTable, m *config.Machine, path string, tiers []backend.Tier, asJSON bool, pred *rootPrediction, stdout, stderr io.Writer) int {
	table, ds, err := agent.LoadTestTable(path)
	_ = agent.WriteDiagnostics(stderr, ds)
	if err != nil {
		if !agent.HasErrors(ds) {
			message(stderr, path, 0, 0, missingFileWhy(err, path), loadCode(err))
		}
		return identity.ExitUsage // §7: a malformed table fails before any row runs
	}
	from := "--tier"
	if len(tiers) == 0 {
		tiers, from = rt.Reach, reachOrigin(rt, m)
	}
	cwd := rowCwd()
	env := testEnv(rt, m)
	// The bpflsm column is the plane's own rows walked as the kernel walks them, compiled once (ADR 0019); every
	// other column is the root model's.
	var plane *decide.PlaneEvaluator
	if slices.Contains(tiers, backend.TierBPFLSM) {
		plane = decide.NewPlaneEvaluator(rt)
		if err := plane.Err(); err != nil {
			message(stderr, path, 0, 0, "tego compile: the bpflsm column refuses every fs and exec row: "+err.Error(), agent.CodeUnenforced)
		}
	}
	model := decide.NewEvaluator(rt)
	unknown := false
	eval := func(_ *agent.RuleTable, a agent.Action, tier backend.Tier) agent.EvalResult {
		// A step root finishes was cut short for this user, in the table's compile or in this row's own walk: the
		// root column is unknown (rootPrediction.unknown); landlock and plain network answers stay concrete.
		if pred.unknown(a, tier) {
			unknown = true
			return unknownResult()
		}
		if tier == backend.TierBPFLSM && plane != nil {
			return plane.Evaluate(a, env)
		}
		return model.EvaluateIn(a, tier, env)
	}
	results := table.RunResolved(eval, rt, cwd, pred.landers(landers(stderr, path)), tiers...)
	failed := 0
	for _, r := range results {
		if !r.Pass {
			failed++
		}
	}
	if asJSON {
		if err := writeJSON(stdout, testJSON(path, tiers, from, results, failed)); err != nil {
			message(stderr, "", 0, 0, "tego compile: "+err.Error(), codeIO)
			return identity.ExitError // R25: Tego's own error
		}
	} else {
		writeTestResults(stdout, rt, path, tiers, from, results, failed, plane)
	}
	if unknown {
		pred.explain(stderr)
		return identity.ExitError // R25: an incomplete prediction is unknown, not an allow or a finding
	}
	if failed > 0 {
		return identity.ExitFinding // R25: compile --test has a failing row
	}
	return identity.ExitOK
}

// testEnv is the machine env compile --test answers rows in, read as a run reads it at start: the resolver
// endpoints R14's exception covers (dns.MachineResolvers), so a row connecting to one is answered
// net.resolver as the supervisor and the tier-2 recorder name it. Under net.dns.mode off or broker the run
// grants none (agent.DNSPolicy.SystemResolvers, runtime runResolvers), and neither does this env: reading
// the machine config alone would answer net.resolver allow for a query the run refuses.
func testEnv(rt *agent.RuleTable, m *config.Machine) decide.Env {
	if rt != nil && !rt.DNS.SystemResolvers() {
		return decide.Env{}
	}
	if m == nil {
		return decide.Env{Resolvers: dns.MachineResolvers(true, nil)}
	}
	return decide.Env{Resolvers: dns.MachineResolvers(m.Resolver.Value.Auto, m.Resolver.Value.Servers)}
}

// resolvedNote is the text a row's line carries when RunResolved evaluated it on a path other than the
// row's own: the path the kernel's walk reached through a symlink.
func resolvedNote(r agent.ResolvedPaths) string {
	var parts []string
	for _, p := range []struct{ what, path string }{{"path", r.Path}, {"dest", r.Dest}, {"script", r.Script}} {
		if p.path != "" {
			parts = append(parts, p.what+" resolved to "+record.Printable(p.path))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, ", ") + "]"
}

// bestEffortNote is the text a row's line carries when an answer rests on a best-effort cell (ADR 0041 D7, the
// column's BestEffort): each id once, in the order the columns name them, followed by the tiers it holds in unless
// it holds in every column. "" when no column rests on one.
func bestEffortNote(cols []agent.TestColumn) string {
	var ids []string
	tiers := map[string][]string{}
	for _, c := range cols {
		for _, id := range c.BestEffort {
			if _, seen := tiers[id]; !seen {
				ids = append(ids, id)
			}
			tiers[id] = append(tiers[id], string(c.Tier))
		}
	}
	if len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id
		if len(tiers[id]) < len(cols) {
			parts[i] += " at " + strings.Join(tiers[id], ", ")
		}
	}
	return " [best effort: " + strings.Join(parts, "; ") + "]"
}

// reachOrigin says where a table's tiers came from, for the header of compile --test: the contract's pin,
// the machine config's (a concrete tier there pins it, as enforce.Select reads it), or neither (autoOrigin).
func reachOrigin(rt *agent.RuleTable, m *config.Machine) string {
	if rt.Contract != nil {
		if t := backend.Tier(rt.Contract.Tier); t != "" && t != backend.TierAuto {
			return "pinned by the contract"
		}
	}
	if m != nil && m.Tier.Bounded && !m.Tier.Value.Auto && m.Tier.Value.Tier != "" {
		return "pinned by the machine config at " + m.Tier.Source.String()
	}
	return autoOrigin(autoSet())
}

// autoOrigin is where an auto table's tiers came from: every tier this tego builds, but those a run by this process
// cannot get here, each named with the precondition it lacks ("but cgroup and bpflsm, which need root"). It said every
// tier this tego builds whatever the set was, so a normal user of a tegobpf build read that it built tier landlock
// alone.
func autoOrigin(s doctor.AutoSet) string {
	origin, sep := "tier auto: every tier this tego builds", " but "
	for _, left := range []struct {
		tiers []backend.Tier
		need  string
	}{{s.NeedPIDNamespace, "the kernel's first process-id namespace"}, {s.NeedRoot, "root"}, {s.NeedBPFLSM, "bpf in the LSM list"}} {
		if len(left.tiers) == 0 {
			continue
		}
		verb := "needs"
		if len(left.tiers) > 1 {
			verb = "need"
		}
		origin += sep + strings.Join(tierNames(left.tiers), " and ") + ", which " + verb + " " + left.need
		sep = ", and "
	}
	return origin
}

// tierNames is tiers as strings, never nil.
func tierNames(tiers []backend.Tier) []string {
	out := []string{}
	for _, t := range tiers {
		out = append(out, string(t))
	}
	return out
}

// tierList joins tiers for a line of output.
func tierList(tiers []backend.Tier) string {
	names := make([]string, len(tiers))
	for i, t := range tiers {
		names[i] = string(t)
	}
	return strings.Join(names, ", ")
}

// testFailure says why a row failed: an unresolved host is reported as such rather than as a
// verdict mismatch (§6 E19), with the declared host or hosts that could not be resolved. A row answered in more than one tier names each tier it failed in.
func testFailure(rt *agent.RuleTable, r agent.TestResult) string {
	if r.Got.Rule == agent.UnresolvedRule {
		msg := "could not resolve " + record.Printable(r.Row.Host)
		if hosts := decide.UnresolvedHosts(rt, r.Row.Host, r.Row.Port, r.Row.Proto); len(hosts) > 0 {
			msg += " (declared host " + record.Printable(strings.Join(hosts, ", ")) + ")"
		}
		return msg
	}
	want := string(r.Row.Expect)
	if r.Row.Rule != "" {
		want += " via " + record.Printable(r.Row.Rule)
	}
	if len(r.Columns) <= 1 {
		return fmt.Sprintf("got %s via %s, want %s", r.Got.Verdict, record.Printable(r.Got.Rule), want)
	}
	var fails []string
	for _, c := range r.Columns {
		if !c.Pass {
			fails = append(fails, fmt.Sprintf("at %s got %s via %s", c.Tier, c.Got.Verdict, record.Printable(c.Got.Rule)))
		}
	}
	return strings.Join(fails, "; ") + ", want " + want
}

// TestReport is compile --test --json: one versioned object (ADR 0019 (4)), each row with its answer in
// every tier it was evaluated in.
type TestReport struct {
	V      int             `json:"v"`
	Table  string          `json:"table"`
	Tiers  []string        `json:"tiers"`
	From   string          `json:"from"`
	Rows   []TestReportRow `json:"rows"`
	Passed int             `json:"passed"`
	Failed int             `json:"failed"`
}

// TestReportRow is one row of TestReport.
type TestReportRow struct {
	Name    string           `json:"name"`
	Line    int              `json:"line"`
	Expect  string           `json:"expect"`
	Rule    string           `json:"rule,omitempty"`
	Pass    bool             `json:"pass"`
	Columns []TestReportCell `json:"columns"`
	// ResolvedPath, ResolvedDest and ResolvedScript are the paths the row was evaluated on when the
	// filesystem resolved its own elsewhere (a symlink); absent when it was evaluated as written.
	ResolvedPath   string `json:"resolved_path,omitempty"`
	ResolvedDest   string `json:"resolved_dest,omitempty"`
	ResolvedScript string `json:"resolved_script,omitempty"`
}

// TestReportCell is one row's answer in one tier. Mechanism and DecisionPlane are set only for the bpflsm
// column's FS, exec and executable-map answers, which walk the plane's rows (ADR 0019).
// Network answers use the policy model and carry neither field. These are test-column provenance, not
// measurements of an attached runtime mechanism.
type TestReportCell struct {
	Score                 *int   `json:"score,omitempty"`
	GateRule              string `json:"gate_rule,omitempty"`
	GateOutcome           string `json:"gate_outcome,omitempty"`
	GateFacts             string `json:"gate_facts,omitempty"`
	CompletionUnsupported bool   `json:"completion_unsupported,omitempty"`
	Tier                  string `json:"tier"`
	Verdict               string `json:"verdict"`
	Rule                  string `json:"rule"`
	Pass                  bool   `json:"pass"`
	Mechanism             string `json:"mechanism,omitempty"`
	DecisionPlane         string `json:"decision_plane,omitempty"`
	// CommandRule, CommandList, CommandMatch and CommandVia are an exec row's command-rule decision (ADR 0048 (4)),
	// ArgvFacts is test_row (the row's argv), and ArgvAssurance is copied in every column: the supervisor decides on
	// its copy of argv at every tier until ADR 0048's P2 pins exec facts in the kernel.
	CommandRule   string `json:"command_rule,omitempty"`
	CommandList   string `json:"command_list,omitempty"`
	CommandMatch  string `json:"command_match,omitempty"`
	CommandVia    string `json:"command_via,omitempty"`
	ArgvFacts     string `json:"argv_facts,omitempty"`
	ArgvAssurance string `json:"argv_assurance,omitempty"`
	// BestEffort are the ids of the run's best-effort cells this answer rests on in this tier (ADR 0041 D7,
	// agent.RuleTable.BestEffortCellsFor): what run_start.best_effort lists for a run of the contract there, narrowed to
	// the row. Absent when the answer rests on none.
	BestEffort []string `json:"best_effort,omitempty"`
}

// AssuranceImportsNote is the line compile --test prints under the tiers line for a contract with net.assurance: kernel
// (ADR 0128): who answers recvmsg(2), the descriptor-import guard. The plane's socket_recvmsg refuses a
// receive that carries a control buffer (EACCES, rule socket-import) wherever a plane mode runs the run, and interface
// lists work; a run with no plane (tier landlock, or tier cgroup on the fanotify fallback) keeps the filter's ENOSYS for
// every recvmsg, so glibc's if_nameindex and getifaddrs and Node's os.networkInterfaces() fail there. No row of the table
// asserts either answer.
const AssuranceImportsNote = "recvmsg is refused by the decision plane when it carries a control buffer (EACCES, socket-import) and interface lists work; with no plane (tier landlock, or the fanotify fallback) the filter answers recvmsg ENOSYS and interface lists fail"

// PlaneColumnNote is the line compile --test prints under the tiers line when the bpflsm column is answered:
// what the column is and the decision plane it answers for. The fs and exec answers compose the
// Landlock floor tier 3 keeps under the plane (a #! script's EXECUTE, a link's or a rename's REFER); exec.anonymous
// and the network rows (net.connect, net.bind, net.http, net.send, net.socket) are the policy model's, with no
// plane provenance in --json (correctness F3).
const PlaneColumnNote = "fs, exec and exec.map answered from the plane's rows and the Landlock floor under them (decision_plane lsm: tier bpflsm needs LSM mode); exec.anonymous and network answer from the policy model"

// PlaneColumnNamesNote is the clause the bpflsm column's note gains where the plane's rows carry the table's name
// entries (ADR 0043 C9; a build that enforces them): a row's file is decided by its final name beneath each scope, as
// the kernel's name check and climb decide it, whether or not the file existed at compile.
const PlaneColumnNamesNote = "deny_read's name entries answered from the plane's name rows and the climb to their scopes, a file created after compile at a covered name included"

// testJSON builds compile --test --json's report.
func testJSON(path string, tiers []backend.Tier, from string, results []agent.TestResult, failed int) TestReport {
	rep := TestReport{V: 1, Table: path, From: from, Rows: []TestReportRow{},
		Passed: len(results) - failed, Failed: failed}
	for _, t := range tiers {
		rep.Tiers = append(rep.Tiers, string(t))
	}
	for _, r := range results {
		row := TestReportRow{Name: r.Row.Label(), Line: r.Row.Line, Expect: string(r.Row.Expect), Rule: r.Row.Rule,
			Pass: r.Pass, Columns: []TestReportCell{},
			ResolvedPath: r.Resolved.Path, ResolvedDest: r.Resolved.Dest, ResolvedScript: r.Resolved.Script}
		for _, c := range r.Columns {
			cell := TestReportCell{Tier: string(c.Tier), Verdict: string(c.Got.Verdict), Rule: c.Got.Rule, Pass: c.Pass, Score: c.Got.Score, GateRule: c.Got.GateRule, GateOutcome: c.Got.GateOutcome, CompletionUnsupported: c.Got.CompletionUnsupported, BestEffort: c.BestEffort}
			if c.Got.Score != nil {
				cell.GateFacts = "test_row"
			}
			if c.Got.CommandRule != "" {
				cell.CommandRule, cell.CommandList, cell.CommandMatch, cell.CommandVia = c.Got.CommandRule, c.Got.CommandList, c.Got.CommandMatch, c.Got.CommandVia
				cell.ArgvFacts, cell.ArgvAssurance = c.Got.ArgvFacts, "copied"
			}
			if c.Tier == backend.TierBPFLSM {
				switch r.Row.Kind {
				case agent.ActionFSRead, agent.ActionFSWrite, agent.ActionFSDelete, agent.ActionFSMkdir, agent.ActionFSRename,
					agent.ActionFSLink, agent.ActionFSAttr, agent.ActionExec, agent.ActionMapExec:
					cell.Mechanism, cell.DecisionPlane = "plane", "lsm"
				case agent.ActionNetConnect, agent.ActionNetBind, agent.ActionNetHTTP, agent.ActionNetSend, agent.ActionNetSocket,
					agent.ActionExecAnon:
					// PlaneEvaluator delegates these actions to the policy model: the plane's slot header carries the
					// same predicates (NetSocketPolicy, ExecAnonymous), and no row decides them.
				}
			}
			row.Columns = append(row.Columns, cell)
		}
		rep.Rows = append(rep.Rows, row)
	}
	return rep
}

// stdinContract is the contract argument that reads the contract from standard input, and stdinLabel the
// name its diagnostics carry. A contract read from stdin has no file, so the working directory stands in for
// the contract's directory, where relative entries already resolve (E28): R10's contract-file target is
// <cwd>/<stdin>, and the .env scan starts there, as they would for an agent.yaml there.
const (
	stdinContract = "-"
	stdinLabel    = "<stdin>"
)

// contractStdin is where `compile -` reads the contract; a variable so tests can hand it a pipe.
var contractStdin = func() *os.File { return os.Stdin }

// contractLabel is the name compile's own messages give the contract argument path: stdinLabel for "-", as the
// contract's diagnostics name it.
func contractLabel(path string) string {
	if path == stdinContract {
		return stdinLabel
	}
	return path
}

// loadContract is agent.Load, or for "-" agent.LoadBytes over standard input, read as a contract file is read
// (a regular file, a pipe or a socket, at most MaxContractSize bytes: a terminal is refused rather than waited
// on).
func loadContract(path string, profiles agent.ProfileSource) (*agent.Contract, []agent.Diagnostic, error) {
	if path != stdinContract {
		return agent.Load(path, profiles)
	}
	data, err := config.ReadRulesFile(context.Background(), contractStdin(), "stdin", agent.MaxContractSize+1)
	if err != nil {
		return nil, nil, err
	}
	return agent.LoadBytes(stdinLabel, data, profiles)
}

// loadFailed reports a compile's load or Compile error, err, that its diagnostics ds may already name, and is the exit:
// a finding (R25), except a file the reader may not open, an I/O failure at 125 [io] as every other one is (E26).
func loadFailed(stderr io.Writer, label string, ds []agent.Diagnostic, err error) int {
	if agent.HasErrors(ds) {
		return identity.ExitFinding // R25: compile found an error
	}
	code := loadCode(err)
	message(stderr, label, 0, 0, missingFileWhy(err, label), code)
	if code == codeIO {
		return identity.ExitError // R25: an I/O failure, not a contract finding
	}
	return identity.ExitFinding // R25: compile found an error
}

// loadCode picks the diagnostic code for a Load error that carried no diagnostic: a missing file is path-missing, one
// the reader may not open is io, a file with a second name is config-untrusted, anything else (oversized, malformed)
// is schema.
func loadCode(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return agent.CodePathMissing
	case errors.Is(err, os.ErrPermission):
		return codeIO // the file is not the reader's to open: nothing about its schema is known
	case errors.Is(err, config.ErrUntrusted):
		return config.CodeUntrusted // a contract file with a second name (ADR 0059)
	}
	return agent.CodeSchema
}

// printFrozen writes one note naming the directories a run of rt will list once at launch to build its deny_read
// entries (decide.FrozenLevels), in which a name made during the run is unreadable to it.
// Every contract tier builds that ruleset (a root tier composes tier 1's); nothing is printed when none is listed. A run
// names the directories it did list in run_start.deny_read_frozen and prints the same sentence; an --observe run
// builds no ruleset and lists none.
func printFrozen(w io.Writer, rt *agent.RuleTable) error {
	dirs := decide.FrozenLevels(rt)
	if len(dirs) == 0 {
		return nil
	}
	_, err := fmt.Fprintln(w, fitTerminal(w, "note      "+record.Printable(tegoruntime.FrozenNote(dirs, 0, "a run"))))
	return err
}

// printEffective writes the machine config's effective values under the rule table, each with the file
// and line it came from (spec/config/v0: "tego compile prints every effective value with the file and line
// it came from", SEMANTICS §8). config.WriteEffective existed and nothing called it, so the promise was
// printPlaneCompaction says, for a table a decision plane can run (one that can land at tier cgroup, whose plane
// modes are filled from the same rows, or at tier bpflsm), how many covered per-file deny_read rows the plane's row
// compiler left to the name rows that stand in for them (ADR 0043 D6) and how many paths it still keys: the table
// above still lists every file, and tier landlock keeps them all. Nothing for a table it compacted nothing of, or
// one the plane cannot hold (PlaneDiagnostic said so).
func printPlaneCompaction(w io.Writer, rt *agent.RuleTable) error {
	plane := func(t backend.Tier) bool { return t == backend.TierCgroup || t == backend.TierBPFLSM }
	if !plane(rt.Tier) && !slices.ContainsFunc(rt.Reach, plane) {
		return nil
	}
	rows, err := decide.CompilePlane(rt)
	if err != nil || rows.Compacted == 0 {
		return nil
	}
	_, err = fmt.Fprintf(w, "plane     %d per-file deny_read rows held by the name rows (ADR 0043 D6); %d paths keyed\n",
		rows.Compacted, len(rows.Keyed))
	return err
}

// printEffective writes the machine config's effective values under the rule table, each with the file
// and line it came from (spec/config/v0: "tego compile prints every effective value with the file and line
// it came from", SEMANTICS §8). config.WriteEffective existed and nothing called it, so the promise was
// false and a ceiling's source was visible only when a raise was refused. Escaped for the
// terminal like the rest of the print: a path in a layer file is text its owner wrote.
func printEffective(w io.Writer, m *config.Machine) error {
	var buf bytes.Buffer
	if err := m.WriteEffective(&buf); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "machine   the machine config in force, each value with the file and line it came from"); err != nil {
		return err
	}
	for line := range strings.Lines(buf.String()) {
		if _, err := fmt.Fprintf(w, "  %s\n", record.Printable(strings.TrimSuffix(line, "\n"))); err != nil {
			return err
		}
	}
	return nil
}

// TableMachineValue is one effective machine config value in --json (config.Value).
type TableMachineValue struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	Source    string `json:"source"`
	Ceiling   bool   `json:"ceiling"`
	Unbounded bool   `json:"unbounded,omitempty"`
}

// machineJSON projects the machine config's effective values onto their --json shape.
func machineJSON(m *config.Machine) []TableMachineValue {
	out := []TableMachineValue{}
	for _, v := range m.Effective() {
		out = append(out, TableMachineValue{Key: v.Key, Value: v.Value, Source: v.Source.String(), Ceiling: v.Ceiling, Unbounded: v.Unbounded})
	}
	return out
}

// Table is the --json shape of a compiled contract: one object, fields in declaration order.
type Table struct {
	Gate          *TableGate `json:"gate,omitempty"`
	Name          string     `json:"name"`
	ContractHash  string     `json:"contract_hash"`
	EffectiveHash string     `json:"effective_hash,omitempty"`
	// Baseline describes modeled compile coverage, not recorded actual enforcement.
	Baseline *TableBaseline `json:"baseline,omitempty"`
	// Revision is the contract's revision; absent when it has none.
	Revision string `json:"revision,omitempty"`
	// Source is the contract file, and the name and registry it was resolved from; absent
	// for standard input.
	Source *TableSource `json:"source,omitempty"`
	Tier   string       `json:"tier"`
	// Reach is every tier a run of the table can get (agent.RuleTable.Reach, ADR 0019).
	Reach   []string    `json:"reach"`
	Capture string      `json:"capture"`
	Record  string      `json:"record"`
	Limits  TableLimits `json:"limits"`
	FS      []TableFS   `json:"fs"`
	// Reads is fs.reads as compiled (ADR 0069): the effective value, whether a run at tier landlock holds its reads
	// and why, and the deny_read targets inside write entries by rule.
	Reads TableReads  `json:"reads"`
	Exec  []TableExec `json:"exec"`
	// ExecUnrestricted is true for a contract with no exec: section and NetUnrestricted for one with net: {mode: open}
	// (ADR 0179), which SEMANTICS §1 reads as unrestricted: the entry lists alone (the command, or none) read like a
	// section that refuses everything else.
	ExecUnrestricted bool `json:"exec_unrestricted"`
	// ExecCommands are the command patterns (ADR 0048 (9)), each with its row and exact reading; absent when the
	// contract names none.
	ExecCommands    []TableExecCommand `json:"exec_commands,omitempty"`
	Net             []TableNet         `json:"net"`
	NetUnrestricted bool               `json:"net_unrestricted"`
	// NetDefault is true for a contract with no net: section, whose net entries are the default section's (ADR 0179):
	// Tego's own endpoints and the models: hosts the agent connects to itself.
	NetDefault bool `json:"net_default"`
	// NetListen is the declared net.listen entries, each in a destination's shape: absent when the contract declares
	// no list (which adds no restriction), [] for an explicit empty one, which refuses every new bind.
	NetListen []TableNet `json:"net_listen,omitzero"`
	// NetOwnServers is net.own_servers: true as the contract has it (ADR 0206), absent without it. At a root tier it does
	// nothing, and a warning says so.
	NetOwnServers bool `json:"net_own_servers,omitempty"`
	// HostSocketsRefused is ADR 0070's unix-only state (agent.RuleTable.HostSocketsRefused): no net: section and no
	// host_sockets: true, so the IP side is unrestricted (net_unrestricted) and a unix socket the run did not bind is
	// refused, rule host-sockets. False under a net: section, which decides every destination, and under the opt-out.
	HostSocketsRefused bool `json:"host_sockets_refused"`
	// EnvPass is null for a contract with no env.pass, whose agent inherits the environment, and [] for one
	// that passes nothing. EnvDeny and EnvSet are [] and {} when empty, never null.
	EnvPass []string          `json:"env_pass"`
	EnvDeny []string          `json:"env_deny"`
	EnvSet  map[string]string `json:"env_set"`
	// EnvKeep is env.keep as the table holds it, [] when empty; EnvFilter is how a run chooses the variables the agent
	// inherits: pass, credentials (every one but those that look like credentials) or whole (SEMANTICS §9).
	EnvKeep   []string `json:"env_keep"`
	EnvFilter string   `json:"env_filter"`
	// Machine is every effective machine config value with its source.
	Machine []TableMachineValue `json:"machine"`
	// Harness is the harness a run of the table is provisioned for: auto resolved from the
	// contract's own command, or auto when it has none.
	Harness string `json:"harness"`
}

// TableExecCommand is one command pattern in --json: its list, the entry, the row that read it (its tool, version
// and source, "generic" for none), its reading and its notes.
type TableExecCommand struct {
	List      string   `json:"list"`
	Entry     string   `json:"entry"`
	Row       string   `json:"row"`
	RowSource string   `json:"row_source"`
	Version   string   `json:"row_version,omitempty"`
	Reading   string   `json:"reading"`
	Notes     []string `json:"notes,omitempty"`
}

// TableReads is Table.Reads.
type TableReads struct {
	Mode     string   `json:"mode"`
	Landlock string   `json:"landlock"` // held or direct, at tier landlock
	Why      string   `json:"why"`      // agent.ReadsWhy at tier landlock
	Nested   []string `json:"nested"`
}

type TableGateRule struct {
	Rule      string `json:"rule"`
	Predicate string `json:"predicate"`
	Score     int    `json:"score"`
}

type TableGate struct {
	Allow                 int             `json:"allow_threshold"`
	Ask                   int             `json:"ask_threshold"`
	Worktree              string          `json:"worktree"`
	Facts                 string          `json:"facts"`
	Rules                 []TableGateRule `json:"rules"`
	ExecApprovalSupported bool            `json:"exec_approval_supported"`
}

// TableLimits renders ResolvedLimits with durations as strings. null is unbounded, mirroring the
// contract's own spelling of "no budget" — the omitted key. A number is a budget, 0 included: with
// numbers alone a ceiling of exactly 0 printed as the unbounded case, telling an operator who asked
// for the tightest budget that they had none (E16). cpu is null when unbounded like every other key;
// it printed "".
type TableLimits struct {
	CPU        *string  `json:"cpu"`
	CPUWeight  *int     `json:"cpu_weight"`
	Memory     *int64   `json:"memory"`
	MemoryHigh *int64   `json:"memory_high"`
	Pids       *int     `json:"pids"`
	Tokens     *int64   `json:"tokens"`
	CostUSD    *float64 `json:"cost_usd"`
	Wall       *string  `json:"wall"`
	StallAfter *string  `json:"stall_after"`
	Repeats    *int     `json:"repeats"`
	// Window is limits.window, the span tokens and cost_usd add up over across restarts (ADR 0165); absent when none.
	Window *string `json:"window,omitempty"`
}

// boundedValue returns &v when the dimension carries a budget, nil when it does not.
func boundedValue[T any](l agent.ResolvedLimits, k agent.BudgetSet, v T) *T {
	if !l.Bounded(k) {
		return nil
	}
	return &v
}

// TableFS is one filesystem entry: every entry of the compiled table and of the built-in deny_write set
// (kind deny_write), as the printed table lists them.
type TableFS struct {
	Path    string `json:"path"`
	Kind    string `json:"kind"`
	Raw     string `json:"raw,omitempty"`
	Mount   string `json:"mount,omitempty"`
	FSType  string `json:"filesystem,omitempty"`
	Missing bool   `json:"missing,omitempty"`
	BuiltIn bool   `json:"builtin,omitempty"`
	Rule    string `json:"rule,omitempty"` // immutable built-in rule, when this entry carries one
	// The printed table's NOTES column. --json left out the deny_write set and these, so a reader of it could
	// not tell an unenforced deny_read (landlock: parent writable) from an enforced one, nor see the
	// supervisor-only deny_write entries at all. Added keys only: --json never renames one.
	MountPoint bool `json:"mount_point,omitempty"`
	Overlay    bool `json:"overlay,omitempty"`
	Btrfs      bool `json:"btrfs,omitempty"`
	// AskRead marks a deny_read entry declared in fs.ask_read: kind stays deny_read, which is what
	// every mechanism but tier 1's supervisor applies; tier 1 holds a read beneath it for a person. Added key.
	AskRead bool `json:"ask_read,omitempty"`
	// Unenforced is a deny_read Landlock cannot hold beneath a writable parent. A deny_write entry beneath one
	// is BestEffort by default, refused below a decision plane by the seccomp supervisor only (agent-contract
	// R20), and KernelPlaneRequired under fs.assurance: kernel, where a run no plane decides is refused before
	// its child starts (ADR 0041 D1 (a)); never both.
	Unenforced          bool `json:"unenforced,omitempty"`
	KernelPlaneRequired bool `json:"kernel_plane_required,omitempty"`
	BestEffort          bool `json:"best_effort,omitempty"`
}

// TableExec is one executable entry.
type TableExec struct {
	Raw      string `json:"raw,omitempty"`
	Path     string `json:"path"`
	Basename string `json:"basename"`
	Interp   string `json:"interp,omitempty"`
	Source   string `json:"source"`
	IsDir    bool   `json:"dir,omitempty"`
}

// TableNet is one network entry.
type TableNet struct {
	Raw    string   `json:"raw"`
	Host   string   `json:"host,omitempty"`
	Port   int      `json:"port,omitempty"`
	Proto  string   `json:"proto"`
	IPs    []string `json:"ips,omitempty"`
	Static bool     `json:"static,omitempty"`
	Rule   string   `json:"rule"`
}

// TableSource is the path, name and registry from run_start's contract_source for the same argument; it omits learn.
type TableSource struct {
	Path     string `json:"path"`
	Name     string `json:"name,omitempty"`
	Registry string `json:"registry,omitempty"`
}

// sourceJSON is the --json source of a compiled contract, nil for standard input.
func sourceJSON(ref contractRef, rt *agent.RuleTable) *TableSource {
	src := ref.source(rt)
	if src == nil {
		return nil
	}
	return &TableSource{Path: src.Path, Name: src.Name, Registry: src.Registry}
}

// printSource names, above the rule table, the registry a contract given by name was resolved in; a contract given by
// path prints nothing here (the table's contract line names its file).
func printSource(w io.Writer, ref contractRef) error {
	e := ref.entry
	if e == nil {
		return nil
	}
	_, err := fmt.Fprintln(w, record.Printable(fmt.Sprintf("agent     %s, from the %s registry", e.Name, e.Registry)))
	return err
}

// tableJSON projects a RuleTable onto Table.
// tableReads is Table.Reads: fs.reads at tier landlock, where holding reads changes what a nested deny_read does.
func tableReads(rt *agent.RuleTable) TableReads {
	r := TableReads{Mode: string(rt.Reads.Mode), Landlock: "direct", Why: rt.ReadsWhy(backend.TierLandlock), Nested: []string{}}
	if rt.ReadsHeldAt(backend.TierLandlock) {
		r.Landlock = "held"
	}
	for _, n := range rt.Reads.Nested {
		if n.AliasOf == "" { // another name of a target is held under the target's own rule, listed once
			r.Nested = append(r.Nested, n.Rule)
		}
	}
	return r
}

func tableJSON(rt *agent.RuleTable) Table {
	t := Table{
		Name:             rt.Contract.Name,
		ContractHash:     hex.EncodeToString(rt.Hash[:]),
		Baseline:         tableBaseline(rt),
		Revision:         rt.Contract.Revision,
		Tier:             string(rt.Tier),
		Reach:            tierNames(rt.Reach),
		Capture:          string(rt.Capture),
		Record:           string(rt.Record),
		Limits:           tableLimits(rt),
		FS:               tableFS(rt),
		Reads:            tableReads(rt),
		Exec:             []TableExec{},
		Net:              tableNet(rt),
		NetListen:        tableListen(rt),
		NetOwnServers:    rt.OwnServers,
		ExecUnrestricted: rt.ExecUnrestricted(),
		NetUnrestricted:  rt.NetUnrestricted(),
		NetDefault:       rt.Contract.NetDefaulted(),
		// The unix half of a contract with net: {mode: open} (ADR 0070).
		HostSocketsRefused: rt.HostSocketsRefused(),
		EnvPass:            rt.Env,
		EnvDeny:            append([]string{}, rt.Deny...),
		EnvSet:             map[string]string{},
		EnvKeep:            append([]string{}, rt.EnvKeep...),
		EnvFilter:          rt.EnvFilter(),
	}
	if rt.Baseline != nil && rt.Baseline.Applied && len(rt.Baseline.Entries) > 0 {
		t.EffectiveHash = hex.EncodeToString(rt.EffectiveHash[:])
	}
	if rt.Gate != nil {
		allow, ask := rt.Gate.Thresholds()
		t.Gate = &TableGate{Allow: allow, Ask: ask, Worktree: rt.Workdir, Facts: "copied_syscall", Rules: []TableGateRule{}}
		for i, r := range rt.Gate.Rules() {
			t.Gate.Rules = append(t.Gate.Rules, TableGateRule{Rule: fmt.Sprintf("gate.rules[%d]", i), Predicate: r.Text(), Score: r.Score})
		}
	}
	maps.Copy(t.EnvSet, rt.Set)
	for _, r := range rt.Exec {
		t.Exec = append(t.Exec, TableExec{Raw: r.Raw, Path: r.Path, Basename: r.Basename, Interp: r.Interp,
			Source: r.Source, IsDir: r.IsDir})
	}
	if ec := rt.ExecCommands; ec != nil {
		for _, en := range ec.Entries {
			p := en.Pattern
			tc := TableExecCommand{List: p.List.String(), Entry: p.Entry, Row: "generic", RowSource: "generic", Reading: p.Reading(), Notes: en.Notes}
			if p.Row != nil {
				tc.Row, tc.RowSource, tc.Version = p.Row.Tool, p.Row.Source.String(), p.Row.Version
			}
			t.ExecCommands = append(t.ExecCommands, tc)
		}
	}
	t.Harness = string(rt.Harness)
	return t
}

// tableLimits is the contract's budgets and ceilings, each with what bounds it.
func tableLimits(rt *agent.RuleTable) TableLimits {
	return TableLimits{
		CPU:        boundedValue(rt.Limits, agent.BudgetCPU, rt.Limits.CPU),
		CPUWeight:  boundedValue(rt.Limits, agent.BudgetCPUWeight, rt.Limits.CPUWeight),
		Memory:     boundedValue(rt.Limits, agent.BudgetMemory, rt.Limits.MemoryB),
		MemoryHigh: boundedValue(rt.Limits, agent.BudgetMemoryHigh, rt.Limits.MemoryHigh),
		Pids:       boundedValue(rt.Limits, agent.BudgetPids, rt.Limits.Pids),
		Tokens:     boundedValue(rt.Limits, agent.BudgetTokens, rt.Limits.Tokens),
		CostUSD:    boundedValue(rt.Limits, agent.BudgetCostUSD, rt.Limits.CostUSD),
		Wall:       boundedValue(rt.Limits, agent.BudgetWall, durationText(rt.Limits.Wall)),
		StallAfter: boundedValue(rt.Limits, agent.BudgetStallAfter, durationText(rt.Limits.StallAfter)),
		Repeats:    boundedValue(rt.Limits, agent.BudgetRepeats, rt.Limits.Repeats),
		Window:     windowText(rt.Limits.Window),
	}
}

// tableFS is the file rules, then the deny_write rules, one row each.
func tableFS(rt *agent.RuleTable) []TableFS {
	rows := []TableFS{}
	kernel := rt.FilesystemAssurance() == agent.FSAssuranceKernel
	for _, r := range append(append([]agent.FSRule(nil), rt.FS...), rt.DenyWrite...) {
		deny := r.Unenforced && r.Kind == agent.FSDenyWrite
		rows = append(rows, TableFS{Path: r.Path, Kind: string(r.Kind), Raw: r.Raw, Mount: r.Mount,
			FSType: r.Filesystem, Missing: r.Missing, BuiltIn: r.BuiltIn, Rule: r.BuiltinRule,
			MountPoint: r.IsMountPoint, Overlay: r.Overlay, Btrfs: r.Btrfs, AskRead: r.AskRead && r.Kind == agent.FSDenyRead,
			Unenforced:          r.Unenforced && r.Kind != agent.FSDenyWrite,
			KernelPlaneRequired: deny && kernel,
			BestEffort:          deny && !kernel})
	}
	return rows
}

// tableNet is the network rules, one row each, with the addresses a name resolved to.
func tableNet(rt *agent.RuleTable) []TableNet {
	rows := []TableNet{}
	for _, r := range rt.Net {
		n := TableNet{Raw: r.Raw, Host: r.Host, Port: r.Port, Proto: r.Proto, Static: r.Static, Rule: r.RuleName()}
		for _, ip := range r.IPs {
			n.IPs = append(n.IPs, ip.String())
		}
		rows = append(rows, n)
	}
	return rows
}

// tableListen is the declared listeners, one row each as tableNet's: the bind address as host, the port, and static,
// since a bind grant names a literal address. nil for a contract that declares no list.
func tableListen(rt *agent.RuleTable) []TableNet {
	if rt.Listen == nil {
		return nil
	}
	rows := []TableNet{}
	for _, r := range rt.Listen {
		n := TableNet{Raw: r.Raw, Proto: r.Proto, Rule: r.RuleName()}
		if r.Proto != agent.ProtoUnix {
			n.Host, n.Port, n.Static = r.Address.String(), int(r.Port), true
		}
		rows = append(rows, n)
	}
	return rows
}

// durationText renders a limit duration. Unbounded is the caller's null, not a spelling here: a
// duration budget of 0 is a real budget and has to render as one (E16).
func durationText(d time.Duration) string {
	if d == 0 {
		return "0s"
	}
	return fmt.Sprint(d)
}

// windowText is limits.window as the table prints it, nil when the contract sets none.
func windowText(d time.Duration) *string {
	if d <= 0 {
		return nil
	}
	s := durationText(d)
	return &s
}
