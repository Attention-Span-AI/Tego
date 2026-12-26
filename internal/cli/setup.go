// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/buildinfo"
	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdSetup) }

// cmdSetup is `tego setup [--json] [-v]` (ADR 0142): it runs doctor's no-root
// probes (tier landlock's checks, doctor.ForRun at reach landlock: no BPF program is loaded and no fanotify group made,
// as root too), stores their answer in ~/.tego/state/check.json for this boot and this build, then prints the six
// steps (internal/guide), each with the fact that decided it, and the one next step as the `next:` block on stderr.
// It prompts for nothing and starts no program. Exit 0 when a tier runs from here, 1 when none does (doctor's
// finding), 2 for usage, 125 when the machine config, the record or a registry cannot be read or a recorded run cannot
// be checked against the chain anchor, inside a governed run ([governed]) and as root for another user ([privilege]).
func cmdSetup() Command {
	var asJSON, verbose, noScope bool
	return Command{
		Name:         "setup",
		HoldsSecrets: true,
		Summary:      "set up Tego and connect your first agent (without a terminal: where this machine is, step by step)",
		Usage:        "[--json] [-v] [--no-scope]",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&asJSON, "json", false, "one JSON object (schema tego.setup/1)")
			fs.BoolVar(&noScope, "no-scope", false, "check this shell without rehearsing entry into a user scope")
			fs.BoolVar(&verbose, "v", false, "say where each fact was read and why each run or contract was taken")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() != 0 {
				message(stderr, "", 0, 0, "tego setup: takes no arguments", codeUsage)
				return identity.ExitUsage
			}
			if refuseSetup("setup", stderr) {
				return identity.ExitError
			}
			if !noScope {
				ctx = rehearseUserScope(ctx, stderr)
			}
			// A person at a terminal is walked through; scripts, --json and -v get the checklist.
			if !asJSON && !verbose && guideInteractive(stdout) {
				return runSetupGuideCommand(ctx, stdout, stderr)
			}
			return runSetup(ctx, asJSON, verbose, stdout, stderr)
		},
	}
}

// setupProbe is probeHere; a variable so a test can describe a machine without probing this one.
var setupProbe = probeHere

// probeAnswer is what doctor's probes said from here: the tier a run started from here gets ("" for none), doctor's
// first fix when none (doctor.Report.Verdict), and whether none runs only because this shell is outside the user
// manager's cgroup (doctor.Report.OutsideUserManager).
type probeAnswer struct {
	tier    backend.Tier
	fix     string
	outside bool
	// noManager: none runs only because no user manager runs for this user (doctor.Report.NoUserManager).
	noManager    bool
	throughScope bool
	// scopeError is why the rehearsal of entry into a user scope failed (doctor.Report.UserScopeFailure), "" when it
	// worked or was not tried.
	scopeError string
}

// probeHere is doctor's no-root probes, tier landlock's checks (doctor.ForRun at reach landlock: D1, D3, D4 and D5, in
// this process, so in this shell's cgroup and with its privilege), and what they say (probeAnswer).
func probeHere(ctx context.Context, m *config.Machine) (probeAnswer, error) {
	rep, err := doctor.ForRun(ctx, m, backend.TierLandlock)
	if err != nil {
		return probeAnswer{}, err
	}
	_, fix := rep.Verdict()
	tier, through := rep.Tier, rep.ThroughUserScope
	if len(rep.PendingWSL) != 0 {
		tier, through = "", false
	}
	return probeAnswer{tier: tier, fix: fix, outside: rep.OutsideUserManager, noManager: rep.NoUserManager, throughScope: through,
		scopeError: rep.UserScopeFailure}, nil
}

// setupNow is the clock a stored check is stamped with; a variable so the golden tests are stable.
var setupNow = time.Now

// setupInputs fills what is this process's own in a guide's inputs: who asks, the host and the build. A variable so
// the golden tests describe one machine.
var setupInputs = func(in *guide.Inputs) {
	as := guide.Invoker(selfAnswer())
	in.As = &as
	in.Host = guide.ThisHost()
	s := buildinfo.Resolve(debug.ReadBuildInfo)
	in.Version, in.Commit = s.Version, s.Commit
	in.Build = guide.BuildID(s.Version, s.Commit)
	in.Linger = lingerCommand(as.UID)
	in.ManagerRefused = managerRefused(as.UID)
}

// refuseSetup is setup's refusal inside a governed run (125 [governed]): an agent held by Tego must not store the
// person's machine check, which would describe the agent's cgroup, not the person's shell; and as root for another
// user, under sudo (125 [privilege]): the folder and file root makes in that user's ~/.tego would be root's, and that
// user's own tego setup could not replace them. It reports true when it refused.
func refuseSetup(name string, stderr io.Writer) bool {
	if a := selfAnswer(); !a.Outside() {
		message(stderr, "", 0, 0, notOutside(name, a, "cannot check the machine for you", "the machine was not checked",
			"nothing was written"), codeGoverned)
		return true
	}
	if learnEUID() == 0 {
		if uid, _ := config.InvokingUID(); uid != 0 {
			doctorAsRoot, why := sudoTego("doctor")
			if why != "" {
				doctorAsRoot = "tego doctor as root (" + strings.TrimSuffix(why, ".") + ")"
			}
			message(stderr, "", 0, 0, "tego "+name+": as root for another user: the stored check would be root's, in that "+
				"user's ~/.tego; nothing was written; run tego "+name+" without sudo, and "+doctorAsRoot+
				" for the root tiers", codePrivilege)
			return true
		}
	}
	return false
}

// runSetup is the in-process body of setup.
func runSetup(ctx context.Context, asJSON, verbose bool, stdout, stderr io.Writer) int {
	m, cds, err := loadMachine(config.TrustAbort)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		configRefused(stderr, "tego setup", err)
		return identity.ExitError
	}
	pa, err := setupProbe(ctx, m)
	tier := pa.tier
	if err != nil {
		message(stderr, "", 0, 0, "tego setup: "+err.Error(), codeIO)
		return identity.ExitError
	}
	in := guideInputsFor(m)
	fresh := freshCheck(in, pa)
	in.Fresh = &fresh
	// The object is computed before the check is stored: storing drops the other places' checks of an earlier boot,
	// which the check step names as not checked since this machine started.
	s := guide.Compute(ctx, in)
	notStored := storeFreshCheck(in, fresh)
	if notStored != "" {
		s.NotKnown = append([]string{"this check was not stored, so the dashboard will not see it: " +
			record.Printable(notStored)}, s.NotKnown...)
	}
	if asJSON {
		err = writeJSON(stdout, s)
	} else {
		err = writeSetup(stdout, s, m.Home, verbose)
	}
	if err != nil {
		message(stderr, "", 0, 0, "tego setup: "+err.Error(), codeIO)
		return identity.ExitError
	}
	if s.Unreadable() {
		return identity.ExitError
	}
	if !asJSON {
		writeHint(stderr, s.Next.Text, s.Next.Command)
	}
	if tier == "" {
		return identity.ExitFinding
	}
	return identity.ExitOK
}

// guideInputsFor is what the setup checklist reads: the machine, who asks and from where, the ledger and its anchor.
func guideInputsFor(m *config.Machine) guide.Inputs {
	uid, _ := config.InvokingUID()
	in := guide.Inputs{Machine: m, Home: m.Home, UID: uid, PATH: os.Getenv("PATH"), Exe: runningBinary(),
		RuntimeDirs: config.RuntimeDirBases()}
	if root, err := ledgerRootOf(m); err == nil {
		in.LedgerRoot = root
	}
	if a, err := anchorPath(m); err == nil {
		in.Anchor = a
	}
	if wd, err := os.Getwd(); err == nil {
		in.Dir = wd
	}
	setupInputs(&in)
	in.Now = setupNow()
	return in
}

// freshCheck is the machine check this run of setup makes: the tier a run from here gets, and, when none, why.
func freshCheck(in guide.Inputs, pa probeAnswer) guide.Check {
	fresh := guide.Check{Where: in.As.Where, Build: in.Build, BootID: in.Host.BootID, Tier: string(pa.tier),
		ThroughUserScope: pa.throughScope, FirstFix: fixText(pa.fix), Time: setupNow().UTC().Truncate(time.Second)}
	switch {
	case pa.tier != "":
		fresh.FirstFix = ""
	case pa.outside && in.As.Where == guide.WhereShell:
		fresh.Cause, fresh.ScopeError = guide.CauseOutsideUserManager, pa.scopeError
	case pa.noManager && in.As.Where == guide.WhereShell:
		fresh.Cause = guide.CauseNoUserManager
	}
	return fresh
}

// storeFreshCheck stores the check where the dashboard reads it. It returns why it could not, "" when it did.
func storeFreshCheck(in guide.Inputs, fresh guide.Check) string {
	switch {
	case in.Build == "" || in.Host.BootID == "":
		return "this boot's id or this build could not be read"
	case !filepath.IsAbs(in.Home):
		return "your home could not be named"
	}
	if err := guide.StoreCheck(in.Home, fresh); err != nil {
		return err.Error()
	}
	return ""
}

// fixText is doctor's fix as the check stores it: printable, and cut to a kilobyte at a character's end.
func fixText(fix string) string {
	const maxFix = 1000
	fix = record.Printable(strings.TrimSpace(fix))
	for len(fix) > maxFix {
		_, size := utf8.DecodeLastRuneInString(fix)
		fix = fix[:len(fix)-size]
	}
	return fix
}

// setupMarks are the marks the steps print with, by state.
var setupMarks = map[string]string{
	guide.Done:     "[x]",
	guide.Todo:     "[ ]",
	guide.Waiting:  "[~]",
	guide.Blocked:  "[!]",
	guide.Skipped:  "[-]",
	guide.NotKnown: "[?]",
}

// writeSetup is the human form of s: one line per step with its mark and fact, then what is not known. With verbose
// (-v, the Full view), who asks and the host first, under each step where its fact was read, the run it is about and
// why that run or contract was taken, and at the end the rule that chose the next step. Paths under home are written
// with ~.
func writeSetup(w io.Writer, s *guide.State, home string, verbose bool) error {
	var b strings.Builder
	b.WriteString("Tego on this machine, step by step:\n")
	if verbose && s.As != nil {
		fmt.Fprintf(&b, "  as %s (uid %d) from %s; root %s, over SSH %s, in your user manager's cgroup %s, in a tego run %s\n",
			record.Printable(s.As.User), s.As.UID, s.As.Where, yesNo(s.As.Root), yesNo(s.As.SSH), yesNo(s.As.InUserCgroup),
			yesNo(s.As.InRun))
		fmt.Fprintf(&b, "  host: kernel %s, boot %s\n", record.Printable(orNone(s.Host.Kernel)), record.Printable(orNone(s.Host.BootID)))
	}
	// The steps' and not-known lines' words are the guide's (State.Words), the ones the dashboard's guide shows.
	words := s.Words(home)
	for _, st := range words.Steps {
		fmt.Fprintf(&b, "  %s %d %-18s  %s\n", setupMarks[st.State], st.N, st.Title, st.Fact)
		if verbose {
			fmt.Fprintf(&b, "        read from: %s\n", st.Source)
			if st.Run != "" {
				fmt.Fprintf(&b, "        run: %s\n", st.Run)
			}
			if st.Link != "" {
				fmt.Fprintf(&b, "        why this one: %s\n", st.Link)
			}
		}
	}
	if len(words.NotKnown) > 0 {
		b.WriteString("Not known:\n")
		for _, n := range words.NotKnown {
			fmt.Fprintf(&b, "  - %s\n", n)
		}
	}
	if verbose {
		fmt.Fprintf(&b, "Next step chosen by rule %s.\n", s.Next.Rule)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "not known"
	}
	return s
}
