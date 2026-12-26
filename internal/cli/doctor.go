// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/internal/platform/hostaddr"
	"github.com/attention-span-ai/tego/internal/platform/whereami"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/runtime/capture/uprobe"
	rtcgroup "github.com/attention-span-ai/tego/internal/runtime/cgroup"
	cgroupenforce "github.com/attention-span-ai/tego/internal/runtime/enforce/cgroup"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// doctorReport is the --json shape: the version banner and the whole probe report.
type doctorReport struct {
	Version BuildInfo `json:"version"`
	*doctor.Report
	// Ledger is what the ledger root holds that no sweep on this host finishes, nil when there is nothing to
	// say (R27).
	Ledger *tegoruntime.LedgerCheck `json:"ledger,omitempty"`
	// Builds are the tier-2 builds on the bpf filesystem, as root: what is attached, whether a run holds it and
	// how long it has lingered (ADR 0022 (8)); absent unprivileged or when there is none.
	Builds []cgroupenforce.BuildInfo `json:"builds,omitempty"`
	// Rings is bpf.ring_budget and what every build's live run rings charge against it (ADR 0026 (2)), as root;
	// absent unprivileged.
	Rings *cgroupenforce.RingUse `json:"rings,omitempty"`
	// Dashboard is whether the kernel can tell which run a dashboard connection comes from (doctordashboard.go).
	Dashboard dashboardCheck `json:"dashboard"`
	// DashboardUnit is set when the dashboard's own unit is in the failed state (doctordashboard.go); absent otherwise.
	DashboardUnit *dashboardUnitCheck `json:"dashboard_unit,omitempty"`
	// UserBus is what tego dashboard and tego setup cannot do without the user's message bus (userbus.go); absent when
	// nothing is missing.
	UserBus *userBusCheck `json:"user_bus,omitempty"`
	// Multicall is the file ls leads to when it is a possible multi-call program (doctormulticall.go); absent when it
	// has one link and another name, or no ls is on PATH.
	Multicall *multicallCheck `json:"multicall,omitempty"`
	// Routing is the routing tables a run's reading of this host leaves out, or a rule dump that could not be read
	// (doctorrouting.go); absent when every table with local, broadcast or anycast routes is read.
	Routing *routingCheck `json:"routing,omitempty"`
	// MachineAnswer is the run-probe cache's machine half, as root: whether a root run of this binary on this boot
	// skips the kernel check, how old the answer is and who kept it; absent unprivileged.
	MachineAnswer *doctor.MachineAnswer `json:"machine_answer,omitempty"`
	// MachineAnswerBefore is the same answer as it stood before this check probed (the check keeps one): whether the
	// machine was warm when it started, by tego machine warm or a run; absent unprivileged.
	MachineAnswerBefore *doctor.MachineAnswer `json:"machine_answer_before,omitempty"`
	// Baseline carries config completeness even when the JSON consumer does not read stderr.
	Baseline *doctorBaseline `json:"baseline,omitempty"`
	// RunMembership is membershipLine: this process's own run-membership answer and the seccomp mode the rule
	// recorded, absent where the answer is outside and nothing was recorded (ordinary Linux).
	RunMembership string `json:"run_membership,omitempty"`
}

type doctorBaseline struct {
	Known   bool     `json:"known"`
	Reasons []string `json:"reasons,omitempty"`
}

func init() { register(cmdDoctor) }

// cmdDoctor is `tego doctor [--json] [--require <tier>]`: the version banner (VERSIONING.md §1)
// and R27's nine probes, a summary line (the tier and what each tier above it needs), the capability
// matrix with this machine's values, the highest reachable tier, what the next tier is missing and the
// one-line fix, then whether the dashboard can tell which run a connection comes from
// (doctordashboard.go, never the exit). After it, on stderr, the Ready or Not ready line and the next step
// (writeDoctorVerdict). Exit 0 when a tier runs, 211 when --require named a tier this machine cannot reach (R25).
func cmdDoctor() Command {
	var asJSON, noScope, verbose bool
	var require string
	return Command{
		Name:    "doctor",
		Summary: "check the machine: kernel, BTF, cgroup v2, Landlock, seccomp, LSM, programs, fanotify, swap",
		Usage:   "[--verbose] [--json] [--no-scope] [--require <" + strings.TrimPrefix(tierChoices(), "auto|") + ">]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&asJSON, "json", false, "one JSON object")
			fs.BoolVar(&verbose, "verbose", false, "every check with its reason, the capability matrix and what each protection level above this one needs (the default says only whether Tego is ready, and one next step)")
			fs.BoolVar(&noScope, "no-scope", false, "check this shell without rehearsing entry into a user scope")
			fs.StringVar(&require, "require", "", "exit 211 unless this tier is available ("+strings.TrimPrefix(tierChoices(), "auto|")+")")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego doctor: takes no arguments", codeUsage)
				return identity.ExitUsage // R25: usage error
			}
			return runDoctorMode(ctx, asJSON, verbose, require, noScope, stdout, stderr)
		},
	}
}

// runDoctorMode is the in-process body of doctor. Without verbose, its text is the brief (doctor.Report.Lines): the
// verdict, what to know first and one next step, in at most five lines, on standard output. With verbose the text is
// the full report, byte for byte what doctor printed before the brief existed, and the verdict and next step follow it
// on standard error as they did. --json is the same either way, and so is the exit status.
func runDoctorMode(ctx context.Context, asJSON, verbose bool, require string, noScope bool, stdout, stderr io.Writer) int {
	var tier backend.Tier
	if require != "" {
		t, err := backend.ParseTier(require)
		if err != nil || t == backend.TierObserve {
			message(stderr, "", 0, 0, fmt.Sprintf("tego doctor: --require %q is not a tier: landlock, cgroup or bpflsm", require), codeUsage)
			return identity.ExitUsage
		}
		tier = t
	}
	if !noScope {
		ctx = rehearseUserScope(ctx, stderr)
	}
	// Doctor keeps diagnosing on a bad layer and reports the baseline UNKNOWN with its cause.
	// It does not restore modes; the next run or non-dry gc restores missing owner bits.
	// Known tier ceilings remain useful, but a degraded result cannot certify a launch.
	m, cds, err := loadMachine(config.TrustWarn)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		message(stderr, "", 0, 0, "tego doctor: machine config: "+err.Error(), config.CodeUntrusted)
		return identity.ExitError // R25: Tego's own error (I/O on a config layer)
	}
	before := machineAnswerBefore()
	rep, err := doctor.Run(ctx, m, tier)
	if err != nil {
		message(stderr, "", 0, 0, "tego doctor: "+err.Error(), codeIO)
		return identity.ExitError // R25: Tego's own error
	}
	notePlaneProbes(nil, "tego doctor", rep)
	f := gatherDoctorFacts(m, rep, stderr)
	f.machineBefore = before
	switch {
	case asJSON:
		err = writeJSON(stdout, f.report(m, rep))
	case !verbose:
		err = writeDoctorBrief(stdout, stderr, rep, doctor.Brief{Extra: f.briefExtras()})
	default:
		err = f.writeFull(stdout, m, rep)
	}
	if err != nil {
		message(stderr, "", 0, 0, "tego doctor: "+err.Error(), codeIO)
		return identity.ExitError // R25: Tego's own error
	}
	if !asJSON {
		noteOldLoginLine(m.Home, stderr)
		if verbose {
			writeDoctorVerdict(stderr, rep)
		} else {
			writeDoctorNext(stderr, rep, true)
		}
	}
	return rep.ExitCode()
}

// doctorFacts are the checks doctor makes beside the machine probe: the ledger, the tier-2 builds and their rings, the
// dashboard and its unit, the user bus, the multicall binary, routing and the run membership.
type doctorFacts struct {
	ledger     *tegoruntime.LedgerCheck
	builds     []cgroupenforce.BuildInfo
	rings      *cgroupenforce.RingUse
	dash       dashboardCheck
	dunit      *dashboardUnitCheck
	ub         *userBusCheck
	mc         *multicallCheck
	rc         *routingCheck
	membership string
	machine    *doctor.MachineAnswer
	// machineBefore is the machine answer as it stood before the probe, nil unless this process may read it.
	machineBefore *doctor.MachineAnswer
	oldPlace      string // oldContractPlace: a contract where no run reads it
}

// machineAnswerBefore reads the machine answer before doctor's own probe keeps one: as root only, nil otherwise.
func machineAnswerBefore() *doctor.MachineAnswer {
	if !config.InitNSRoot() {
		return nil
	}
	uid, _ := config.InvokingUID()
	a := doctor.ReadMachineAnswerNow(uid)
	return &a
}

func gatherDoctorFacts(m *config.Machine, rep *doctor.Report, stderr io.Writer) doctorFacts {
	f := doctorFacts{ledger: checkLedger(m, stderr)}
	if rep.RootStateVisible() {
		f.builds = listBuilds(stderr, m)
		f.rings = ringUse(f.builds, m)
	}
	f.dash = checkDashboard()
	f.dunit = checkDashboardUnit(m.Home)
	f.oldPlace = oldContractPlace(m.Home)
	f.ub = checkUserBus()
	f.mc = checkMulticall()
	f.rc = checkRouting(hostaddr.ReadLocalTable)
	f.membership = membershipLine(selfAnswer())
	// The probe has just kept its machine answer where this process may (doctor.Run); the line reads it back.
	if rep.RootStateVisible() {
		uid, _ := config.InvokingUID()
		a := doctor.ReadMachineAnswer(rep.Kernel, uid)
		f.machine = &a
	}
	return f
}

// briefExtras are the brief's lines for these facts.
func (f doctorFacts) briefExtras() []string {
	out := briefExtras(f.dash, f.dunit, f.ub, f.ledger)
	if f.oldPlace != "" {
		out = append(out, f.oldPlace)
	}
	return out
}

// report is the --json document: the probe's report with every check beside it, and the baseline the config gave.
func (f doctorFacts) report(m *config.Machine, rep *doctor.Report) doctorReport {
	baseline := &doctorBaseline{Known: m.BaselineKnown()}
	for _, layer := range m.LayerSources() {
		if layer.State == config.LayerUnknown {
			baseline.Reasons = append(baseline.Reasons, fmt.Sprintf("%s layer %s: %s", layer.Layer, layer.File, layer.Reason))
		}
	}
	return doctorReport{Version: buildInfo(debug.ReadBuildInfo), Report: rep, Ledger: f.ledger, Builds: f.builds,
		Rings: f.rings, MachineAnswer: f.machine, MachineAnswerBefore: f.machineBefore, Dashboard: f.dash, DashboardUnit: f.dunit, UserBus: f.ub, Multicall: f.mc,
		Routing: f.rc, Baseline: baseline, RunMembership: f.membership}
}

// writeFull is the full text report (--verbose): the build line, the probe's report, then each check, stopping at the
// first write that fails.
func (f doctorFacts) writeFull(stdout io.Writer, m *config.Machine, rep *doctor.Report) error {
	if _, err := fmt.Fprintln(stdout, buildInfo(debug.ReadBuildInfo).Line()); err != nil {
		return err
	}
	if err := rep.WriteText(stdout); err != nil {
		return err
	}
	// The note about folders a deny_read lists once (deny-read-frozen): its fact, said once, here.
	if _, err := fmt.Fprint(stdout, doctorFrozenFact); err != nil {
		return err
	}
	if f.membership != "" {
		if _, err := fmt.Fprintln(stdout, f.membership); err != nil {
			return err
		}
	}
	if f.machineBefore != nil {
		if _, err := fmt.Fprintln(stdout, f.machineBefore.LineBefore()); err != nil {
			return err
		}
	}
	if f.machine != nil {
		if _, err := fmt.Fprintln(stdout, f.machine.Line()); err != nil {
			return err
		}
	}
	if err := writeMulticallCheck(stdout, f.mc); err != nil {
		return err
	}
	if err := writeRoutingCheck(stdout, f.rc); err != nil {
		return err
	}
	if err := writeDashboardCheck(stdout, f.dash); err != nil {
		return err
	}
	if f.dunit != nil {
		if err := writeDashboardUnitCheck(stdout, *f.dunit); err != nil {
			return err
		}
	}
	if f.ub != nil {
		if err := writeUserBusCheck(stdout, *f.ub); err != nil {
			return err
		}
	}
	if f.oldPlace != "" {
		if _, err := fmt.Fprintf(stdout, "\nwarn contracts: %s\n", f.oldPlace); err != nil {
			return err
		}
	}
	if f.ledger != nil {
		if err := writeLedgerCheck(stdout, *f.ledger); err != nil {
			return err
		}
	}
	if len(f.builds) > 0 {
		return writeBuilds(stdout, f.builds, m.BPF.Linger.Value, f.rings)
	}
	return nil
}

// writeDoctorVerdict is what doctor says on stderr after its report, when the guidance lines are on: the Ready or
// Not ready line (doctor.Report.Verdict), then the next step. A fresh guest's answer was on line 12 of 52 and nothing
// said what to type next; the stdout report stays byte for byte as scripts read it. Ready leads to tego test (as root
// for a root report, whose tier is a root run's). Not ready only because this shell is outside the user manager's
// cgroup leads to the shell that is inside it (outsideHint). Otherwise not ready leads to what doctor printed to fix
// it, then the check again, never by the command that printed it: a next: line of tego doctor itself would print
// the same answer again. The check again is tego setup, which runs the
// same probes from here and stores them; a root tier --require'd without root is checked by sudo doctor --require;
// a root report has no command of its own, and its sentence says to run the check again. A fix is a sentence, not
// always a command, so the hint points at it rather than copying it.
func writeDoctorVerdict(stderr io.Writer, rep *doctor.Report) {
	if !hintsOn(stderr) {
		return
	}
	line, _ := rep.Verdict()
	_, _ = io.WriteString(stderr, "\n"+line+"\n")
	writeDoctorNext(stderr, rep, false)
}

// doctorReadyNext is the next step of a machine where a tier runs: the test that shows Tego refuse four harmless
// actions, by the root command for a root report.
func doctorReadyNext(rep *doctor.Report) (text, command string) {
	text, command = "see Tego refuse four harmless actions on decoy files:", "tego machine test"
	if rep.Root {
		var why string
		if command, why = sudoTego("test"); why != "" {
			text = why
		}
	}
	return text, command
}

// writeDoctorNext is the next: block after the verdict, when the guidance lines are on: the verbose report's, and the
// brief's for a machine that is not ready (a ready machine's next step is a line of the brief itself).
func writeDoctorNext(stderr io.Writer, rep *doctor.Report, brief bool) {
	if !hintsOn(stderr) || brief && rep.ExitCode() == identity.ExitOK {
		return
	}
	_, fix := rep.Verdict()
	text, command := doctorReadyNext(rep)
	if rep.ExitCode() != identity.ExitOK {
		if rep.OutsideUserManager && (rep.Require == "" || rep.Require == backend.TierLandlock) {
			outsideHint(stderr, "run tego setup there")
			return
		}
		if rep.NoUserManager && (rep.Require == "" || rep.Require == backend.TierLandlock) {
			noManagerHint(stderr)
			return
		}
		command = "tego setup"
		noSudo := "" // why the root command cannot be named, when it cannot
		switch {
		case rep.Root:
			command = ""
		case rep.Require == backend.TierCgroup || rep.Require == backend.TierBPFLSM:
			var why string
			if command, why = sudoTego("doctor --require " + string(rep.Require)); why != "" {
				noSudo = why
			}
		}
		switch {
		case noSudo != "":
			text = noSudo
		case rep.Fix != "":
			text = "do what the fix: line above says, then check again:"
		case fix != "":
			text = "do what the failing check above says, then check again:"
		default:
			text, command = `the "missing for" lines above say what this machine lacks.`, ""
		}
		if command == "" && strings.HasSuffix(text, ", then check again:") {
			text = strings.TrimSuffix(text, ", then check again:") + ", then run this check again."
		}
	}
	text, command = forReader(text, command)
	_, _ = io.WriteString(stderr, hintBlock(text, command))
}

// noManagerHint is the next: block when no tier can run only because no user manager runs for the user
// (doctor.Report.NoUserManager, cgroup.ErrNoUserManager): the command that starts one without a login, which the fix:
// line names too. The block names it so the next step is never tego setup, which would name tego doctor again before
// anything changed. Where systemd starts no manager for the account's name, linger or not, no command would change anything: the fix: line says what to do and the block names none. tego doctor,
// run, watch and test say it alike: the last three exit 125 with the fix: text at the end of their error line, and
// ended with no next: block at all.
func noManagerHint(stderr io.Writer) {
	if !hintsOn(stderr) {
		return
	}
	uid, _ := config.InvokingUID()
	if managerRefused(uid) != "" {
		_, _ = io.WriteString(stderr, hintBlock("systemd runs no user manager for this account's name; see the fix: line.", ""))
		return
	}
	_, _ = io.WriteString(stderr, hintBlock(guide.NoManagerText, lingerCommand(uid)))
}

// lingerCommand is cgroup.LingerCommand; a variable so a test names its user.
var lingerCommand = rtcgroup.LingerCommand

// managerRefused is cgroup.ManagerRefused; a variable so a test names its user.
var managerRefused = rtcgroup.ManagerRefused

// sudoTego is a root command as a hint writes it: sudo resets PATH to its secure_path, which leaves out ~/.local/bin,
// where the installer puts tego, so `sudo tego` is "command not found" on Ubuntu and Fedora (FIRST-TEN 5), and on
// AlmaLinux /usr/local/bin too (acceptance 4). It names this tego by its absolute path, as sudoSelf does.
func sudoTego(args string) (string, string) { return sudoSelf(args) }

// checkLedger is the ledger half of doctor: the runs in the ledger root no sweep on this host finishes. It reads
// and writes nothing when the root cannot be resolved, and a check that fails is a warning, never doctor's exit.
func checkLedger(m *config.Machine, stderr io.Writer) *tegoruntime.LedgerCheck {
	// With the system root-only approval floor on, it also lists the live runs that started without it.
	root, err := ledgerRootOf(m)
	if err != nil {
		return nil
	}
	lc, err := tegoruntime.CheckLedger(root, m.LocalRoles.Value == config.LocalRolesOwnerOnly)
	if err != nil {
		message(stderr, "", 0, 0, "tego doctor: "+err.Error(), codeIO)
		return nil
	}
	if lc.Empty() {
		return nil
	}
	return &lc
}

// listBuilds is the tier-2 builds on the bpf filesystem, read as root only: the pins are root's. A listing that
// fails is a warning, never doctor's exit. Before listing, it removes what is overdue and no one holds, as tego gc
// does (ADR 0022 (4), the lingering cap included): a build idle past bpf.linger that no run needs, and a library's
// capture probes whose detacher never ran (both helpers can be killed). The sweep's states say why a build it kept
// is still there (BuildInfo.Kept).
func listBuilds(stderr io.Writer, m *config.Machine) []cgroupenforce.BuildInfo {
	if !config.InitNSRoot() {
		return nil
	}
	swept, err := cgroupenforce.SweepBuilds(cgroupenforce.SweepOptions{Linger: m.BPF.Linger.Value})
	if err != nil {
		message(stderr, "", 0, 0, "tego doctor: builds: "+err.Error(), codeIO)
	}
	if _, err := uprobe.SweepLibraries("", "", time.Now()); err != nil {
		message(stderr, "", 0, 0, "tego doctor: capture probes: "+err.Error(), codeIO)
	}
	builds, err := cgroupenforce.ListBuilds(cgroupenforce.SweepOptions{}, swept)
	if err != nil {
		message(stderr, "", 0, 0, "tego doctor: builds: "+err.Error(), codeIO)
	}
	return builds
}

// ringUse is the host's ring budget and its use, summed over the builds listBuilds read: nil unprivileged, where
// no build was read.
func ringUse(builds []cgroupenforce.BuildInfo, m *config.Machine) *cgroupenforce.RingUse {
	if !config.InitNSRoot() {
		return nil
	}
	u := &cgroupenforce.RingUse{Budget: uint64(m.BPF.RingBudget.Value)}
	for _, b := range builds {
		u.Used += b.RingBytes
		u.Rings += b.Rings
	}
	return u
}

// loadModeText is what a build's line says of how its programs were loaded: in parallel on N threads (bpf.load's
// default), or one after another (bpf.load: serial, or a machine of one CPU); nothing when no mode was recorded.
func loadModeText(mode string) string {
	switch {
	case mode == "serial":
		return ", loaded one program at a time"
	case strings.HasPrefix(mode, "parallel"):
		return ", loaded in parallel on " + strings.TrimPrefix(mode, "parallel") + " threads"
	}
	return ""
}

// buildState says whether a tier-2 build is in use, and when it is not, why it is kept or when it goes.
func buildState(b cgroupenforce.BuildInfo, linger time.Duration) string {
	state := "in use by a run"
	switch {
	case b.InUse:
	case b.Kept == cgroupenforce.KeptLive || b.Kept == cgroupenforce.KeptUnread:
		state = "idle " + b.Idle.String() + ", kept: " + b.Kept
		if b.Kept == cgroupenforce.KeptUnread {
			state += " (ADR 0022 (5))"
		}
		if b.KeptCause != "" {
			state += ": " + b.KeptCause
		}
		state += "; tego gc --builds does not remove it while that holds" + keptTimerText(b)
	case b.Kept != "":
		state = "idle " + b.Idle.String() + ", kept: " + b.Kept + ": " + b.KeptCause + keptTimerText(b)
	default:
		state = "idle " + b.Idle.String()
		switch left := (linger - b.Idle).Round(time.Second); {
		case left <= 0:
			state += ", past bpf.linger: the next sweep removes it"
		case b.Timer:
			state += fmt.Sprintf(", removed in about %s by its timer (pid %d)", left, b.TimerPID)
		default:
			state += ", past bpf.linger in about " + left.String() + "; no timer runs for it: the next run, " +
				"tego session stop or tego gc removes it after that"
		}
		state += "; tego gc --builds removes it now"
	}
	return state
}

// buildWhat counts what a tier-2 build holds: programs, links, runs' cgroup links, rings, capture probes and memlock.
func buildWhat(b cgroupenforce.BuildInfo) string {
	what := fmt.Sprintf("%d programs, %d links", b.Programs, b.Links)
	if len(b.Runs) > 0 {
		what += fmt.Sprintf(", cgroup links of %d run(s) %s", len(b.Runs), strings.Join(b.Runs, " "))
	}
	if b.Rings > 0 {
		what += fmt.Sprintf(", %d run rings (%s)", b.Rings, config.ByteSize(b.RingBytes))
	}
	if b.CaptureProbes > 0 {
		what += fmt.Sprintf(", %d capture probes on %d librar", b.CaptureProbes, len(b.CaptureLibraries))
		if len(b.CaptureLibraries) == 1 {
			what += "y"
		} else {
			what += "ies"
		}
	}
	what += ", memlock " + memlockText(b.MemlockBytes, b.MemlockUnreported)
	what += loadModeText(b.LoadMode)
	return what
}

// writeBuilds writes the host's ring budget and its use (ADR 0026 (2)) and the memory every build's objects charge,
// then one line per tier-2 build (ADR 0022 (8)): whether a run holds it; or how long it has lingered and, while its
// timer runs, when that timer removes it, or that no timer does and what will; or why the sweep kept it past its
// linger and that gc --builds does not remove it then (ADR 0022 (1), (5)); what of it is attached, its runs' rings,
// its memlock, how its programs were loaded, and where root sees and removes it.
func writeBuilds(w io.Writer, builds []cgroupenforce.BuildInfo, linger time.Duration, rings *cgroupenforce.RingUse) error {
	head := "\ntier-2 builds (bpf.linger " + config.FormatDuration(linger)
	if rings != nil {
		head += fmt.Sprintf("; %d run rings charge %s of bpf.ring_budget %s", rings.Rings,
			config.ByteSize(rings.Used), config.ByteSize(rings.Budget))
	}
	var memlock uint64
	unreported := 0
	for _, b := range builds {
		memlock += b.MemlockBytes
		unreported += b.MemlockUnreported
	}
	lines := []string{head + "; their programs and maps charge " + memlockText(memlock, unreported) + "):"}
	for _, b := range builds {
		state, what := buildState(b, linger), buildWhat(b)
		lines = append(lines, fmt.Sprintf("  %s  %s; %s (%s)", b.Hash, state, what, b.Path))
	}
	if _, err := fmt.Fprintln(w, strings.Join(lines, "\n")); err != nil {
		return fmt.Errorf("doctor: write builds: %w", err)
	}
	return nil
}

// keptTimerText is the timer of a build kept past what its linger alone would say: whether one runs, with its pid.
func keptTimerText(b cgroupenforce.BuildInfo) string {
	if b.Timer {
		return fmt.Sprintf("; its timer runs (pid %d)", b.TimerPID)
	}
	return "; no timer runs for it"
}

// memlockText is a memlock sum for a person, to a tenth of its unit, with how many objects it leaves out: "n/a"
// when the kernel reported none of them, never a 0 it did not say.
func memlockText(n uint64, unreported int) string {
	var s string
	switch {
	case n == 0 && unreported > 0:
		s = "n/a"
	case n < 1<<10:
		s = fmt.Sprintf("%dB", n)
	case n < 1<<20:
		s = fmt.Sprintf("%.1fKiB", float64(n)/(1<<10))
	default:
		s = fmt.Sprintf("%.1fMiB", float64(n)/(1<<20))
	}
	switch unreported {
	case 0:
		return s
	case 1:
		return s + " with 1 object unreported"
	}
	return fmt.Sprintf("%s with %d objects unreported", s, unreported)
}

// writeLedgerCheck writes the ledger findings, one line each.
func writeLedgerCheck(w io.Writer, lc tegoruntime.LedgerCheck) error {
	lines := []string{"\nledger " + lc.Root + ":"}
	hosts := make([]string, 0, len(lc.Foreign))
	for h := range lc.Foreign {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		lines = append(lines, "  "+whereami.ForeignRunsWords(lc.Foreign[h], h, lc.Host, fmt.Sprintf("%d run(s) minted on host %s, not this "+
			"one (%s): no sweep here ends, repairs or kills them, and tego gc removes them past retention. If this "+
			"machine's id changed (a reinstall keeping home, a cloned image), they are this machine's own runs.",
			lc.Foreign[h], h, lc.Host)))
	}
	for _, id := range lc.Unfinished {
		lines = append(lines, fmt.Sprintf("  run %s ended, its launcher is gone, and its live-index entry stays: no sweep "+
			"has finished it (its anchor repair or its scope removal failed); tego events --verify %s says whether "+
			"it is anchored", id, id))
	}
	for _, id := range lc.LiveWithoutFloor {
		lines = append(lines, fmt.Sprintf("  run %s is running without the root-only approval floor (local_roles: owner_only binds only runs "+
			"launched after it was set): its owner can still answer its requests, and only a run started after the "+
			"floor is held to root. Stop it with tego stop %s and start it again.", id, id))
	}
	if _, err := fmt.Fprintln(w, strings.Join(lines, "\n")); err != nil {
		return fmt.Errorf("doctor: write ledger: %w", err)
	}
	return nil
}

// writeDoctorBrief is the default text of tego doctor (doctor.Report.Lines). The next step of a machine that is ready is
// one of its lines, when the guidance lines are on (TEGO_HINTS, a terminal); a machine that is not ready keeps the next:
// block on standard error, which names the shell, the user manager or the root command its next step needs.
func writeDoctorBrief(stdout, stderr io.Writer, rep *doctor.Report, b doctor.Brief) error {
	if rep.ExitCode() == identity.ExitOK && hintsOn(stderr) {
		b.NextText, b.NextCommand = forReader(doctorReadyNext(rep))
		if b.NextCommand == "tego machine test" {
			b.NextText = "watch Tego refuse four harmless actions" // shorter, to fit a line of 80 columns
		}
	}
	// Broken at its words in a narrow terminal, as the receipt and the run's summary are (fitTerminal); to a pipe or a file
	// the lines are what they are.
	if _, err := io.WriteString(stdout, fitTerminal(stdout, strings.Join(rep.Lines(b), "\n")+"\n")); err != nil {
		return fmt.Errorf("doctor: write brief: %w", err)
	}
	return nil
}

// briefExtras are the findings of the checks beside the nine probes, each as one sentence for the brief: the
// dashboard's lookup, the user message bus, and runs in the ledger that no sweep has finished. A check that found
// nothing says nothing.
func briefExtras(dash dashboardCheck, dunit *dashboardUnitCheck, ub *userBusCheck, lc *tegoruntime.LedgerCheck) []string {
	var out []string
	if dunit != nil {
		// The dashboard's process was killed and its unit is held as failed: the short report says so too, with the one command.
		lead := "the dashboard stopped unexpectedly: "
		if !dunit.Failed {
			lead = "" // a declared unit that is stopped: the detail says so
		}
		out = append(out, lead+dunit.Detail+"; fix: "+dunit.Fix)
	}
	if !dash.OK {
		s := "the dashboard cannot start here: " + dash.Detail
		if dash.Fix != "" {
			s += "; fix: " + dash.Fix
		}
		out = append(out, s)
	}
	if ub != nil {
		s := "the dashboard service cannot start yet: " + ub.Detail
		if ub.Fix != "" {
			s += "; fix: " + ub.Fix
		}
		out = append(out, s)
	}
	if lc != nil {
		out = append(out, "the record folder holds runs that no sweep has finished or that came from another machine (tego machine check --verbose lists them)")
	}
	return out
}

// doctorFrozenFact is the fact a run's note about the folders a deny_read lists at launch states (runtime.FrozenNote), said
// once in the full report, since a terminal run does not print the note before every run.
const doctorFrozenFact = "\nnote: a deny_read rule lists its folders once, when a run starts: a file or directory made directly in one of " +
	"them during that run cannot be read until the run ends, and the next run lists them again; the receipt's Coverage names the folders\n"
