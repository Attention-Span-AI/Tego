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
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/buildinfo"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runlock"
	"github.com/attention-span-ai/tego/internal/scan"
	"github.com/attention-span-ai/tego/internal/scan/catalog"
	"github.com/attention-span-ai/tego/internal/scan/result"
	"github.com/attention-span-ai/tego/internal/watch/sig"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"golang.org/x/sys/unix"
)

func init() { register(cmdScan) }

// Test seams supply explicit fixture roots and kernel facts, never fixture HOME
// fallbacks to the operator's real account or proc tree.
var scanInputs = func() scan.Options {
	_, sudo := os.LookupEnv("SUDO_UID")
	recipient, _ := config.InvokingUID()
	pid := os.Getpid()
	ns, pidns := scan.Namespaces("/proc", pid) // zero when unread: the scan then refuses a negative answer
	membership := selfAnswer()
	return scan.Options{ProcRoot: "/proc", AdvancedSystemUnitRoots: []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"}, Cron: scan.CronRoots{Crontab: "/etc/crontab", Directory: "/etc/cron.d", Spool: "/var/spool/cron", Crontabs: "/var/spool/cron/crontabs"}, SystemUnitRoots: []string{"/etc/systemd/user", "/usr/lib/systemd/user"}, Passwd: "/etc/passwd", Boot: "/proc/sys/kernel/random/boot_id", ResolveDirectory: os.Getwd, Path: os.Getenv("PATH"), Version: buildinfo.Resolve(debug.ReadBuildInfo).Version, NamedProgram: namedDashboard(), Caller: scan.Caller{Recipient: uint32(recipient), InitialRoot: scanPrivileged(), UID: uint32(os.Getuid()), EUID: uint32(os.Geteuid()), PID: pid, Sudo: sudo, CgroupNamespace: ns, PIDNamespace: pidns, Membership: membership}}
}

// namedDashboard is scan.Options.NamedProgram for the dashboard: an unreadable program is the dashboard when the lock
// it holds says so, proved as a launcher is (runlock.DashboardPID); anything else stays unreadable. The proof is made
// once per scan, for the first unreadable program asked about, and never when none is.
func namedDashboard() func(home string, pid int) bool {
	var once sync.Once
	var dashboard int
	return func(home string, pid int) bool {
		once.Do(func() { dashboard, _ = runlock.DashboardPID(dashboardLockHome(home)) })
		return dashboard > 0 && dashboard == pid
	}
}

// dashboardLockHome is the home the dashboard's lock is under, given the caller's own: the same. A variable so a binary
// built with -tags tegotesthooks reads the lock where tego-control's test build wrote it (ownlog_testhook.go), and
// holds none when no test home is named, never the developer's own ~/.tego/dashboard.
var dashboardLockHome = func(home string) string { return home }

var scanCollect = scan.Collect
var scanPrivileged = config.InitNSRoot
var scanDrop = dropScanPrivileges
var scanSave = result.Save
var scanLedgerRoot = func(home string, uid uint32) (string, error) {
	secure, err := config.DetectSecureExec()
	if err != nil {
		return "", err
	}
	src := config.Sources{Etc: config.EtcPath, User: filepath.Join(home, config.UserRelPath)}
	if !secure {
		src.EnvFile = os.Getenv(config.EnvConfigVar)
	}
	m, _, err := config.LoadSourcesBounded(src, home, int(uid), config.TrustAbort, 1<<20)
	if err != nil {
		return "", err
	}
	return ledgerRootOf(m)
}

// scanUsage is the usage text of `tego scan`, in its command table and in its own usage message.
const scanUsage = "[--advanced] [--json] [-v|--verbose] [--check [--allow-unreadable-programs]] [--all-mine] [--signature <rule>]... [--no-default-signatures]"

// scanFlags is what `tego scan`'s flags resolved to.
type scanFlags struct {
	asJSON, verbose, check, all, advanced, noDefaults, allowUnreadable bool
	specs                                                              []string
	oversized                                                          bool // a --signature too long, or more than 64
}

func cmdScan() Command {
	var f scanFlags
	return Command{Name: "scan", Summary: "look for your running agents, installed candidates and settings metadata", Usage: scanUsage,
		Flags: f.register, Run: f.run}
}

func (f *scanFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&f.asJSON, "json", false, "one versioned JSON object, including coverage")
	fs.BoolVar(&f.verbose, "verbose", false, "include rule ids, identity and source details")
	fs.BoolVar(&f.verbose, "v", false, "include rule ids, identity and source details")
	fs.BoolVar(&f.check, "check", false, "exit 1 for an observed outside match; never save the result")
	fs.BoolVar(&f.allowUnreadable, "allow-unreadable-programs", false, "with --check, accept reported own processes whose program file cannot be read. "+result.UnreadableProgramsWarning+" With this flag, exit 0 does NOT mean no agent runs outside Tego")
	fs.BoolVar(&f.all, "all-mine", false, "list other interpreters whose purpose is unknown")
	fs.BoolVar(&f.advanced, "advanced", false, "as initial-namespace root, read all users' processes and fixed units, system units, cron and container cgroup hints")
	fs.BoolVar(&f.noDefaults, "no-default-signatures", false, "use only your supplied signatures")
	fs.Func("signature", "add, replace or remove a signature (repeatable; match input is never printed)", func(s string) error {
		if len(s) > 4096 || len(f.specs) >= 64 {
			f.oversized = true
			return nil
		}
		f.specs = append(f.specs, s)
		return nil
	})
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: tego scan "+scanUsage)
		visible := flag.NewFlagSet("tego scan", flag.ContinueOnError)
		visible.SetOutput(fs.Output())
		fs.VisitAll(func(fl *flag.Flag) {
			visible.Var(fl.Value, fl.Name, fl.Usage)
			visible.Lookup(fl.Name).DefValue = fl.DefValue
		})
		visible.PrintDefaults()
	}
}

// emptyResult is a scan result with nothing found yet, for a collector and a recipient: the advanced scan's
// kind when --advanced, and a check result still "unknown" when --check.
func (f *scanFlags) emptyResult(collector, recipient uint32, version string) result.Snapshot {
	s := result.New(time.Now(), collector, version)
	if f.advanced {
		s = result.NewAdvanced(time.Now(), collector, recipient, version)
	}
	if f.check {
		s.Check = "unknown"
	}
	return s
}

// ownResult is an empty result for a scan by the calling user, who is its own recipient.
func (f *scanFlags) ownResult() result.Snapshot {
	uid := uint32(os.Getuid())
	return f.emptyResult(uid, uid, "dev")
}

// panicResult is the result of a scan that panicked: a failure of kind bug, and "not performed" when collection had not
// begun. The recipient is the one the scan had reached.
func (f *scanFlags) panicResult(recipient uint32, collectionStarted bool) result.Snapshot {
	s := f.emptyResult(uint32(os.Getuid()), recipient, "dev")
	if !collectionStarted {
		s.Exclusions = append(s.Exclusions, "scan-not-performed")
	}
	s.AddFailure("meta", "bug")
	return s
}

// advancedRefusal is why --advanced cannot run here, as the result's failure reason and the line that says it, or ""
// when it can: the caller is not root in the initial user namespace, or the Go runtime would adapt to a cgroup quota
// during collection.
func (f *scanFlags) advancedRefusal() (reason, line string) {
	switch {
	case !f.advanced:
		return "", ""
	case !scanPrivileged():
		return "privilege", "tego scan: --advanced needs root in the initial user namespace; use tego scan for your own processes [privilege]"
	case !scanRuntimeQuotaClosed(os.Getenv("GODEBUG")):
		return "unsupported", "tego scan: --advanced requires GODEBUG=containermaxprocs=0 to disable runtime quota adaptation before collection [unsupported]"
	}
	return "", ""
}

func (f *scanFlags) run(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) (code int) {
	s := f.ownResult()
	collectionStarted := false
	// Catch scan-local parser and collector panics before Main's own-log recovery.
	defer func() {
		if recover() != nil {
			s = f.panicResult(s.As.Recipient, collectionStarted)
			_ = result.Render(stdout, stderr, s, f.asJSON, f.verbose, nil)
			code = identity.ExitError
		}
	}()
	rows, err := scanRules(f.noDefaults, f.specs)
	if fs.NArg() != 0 || f.allowUnreadable && !f.check || f.oversized || err != nil {
		fmt.Fprintln(stderr, "tego scan: invalid arguments or signature [usage]")
		fs.Usage()
		return identity.ExitUsage
	}
	if reason, line := f.advancedRefusal(); reason != "" {
		s.AddFailure("meta", reason)
		s.Exclusions = append(s.Exclusions, "scan-not-performed")
		fmt.Fprintln(stderr, line)
		_ = result.Render(stdout, stderr, s, f.asJSON, f.verbose, nil)
		return identity.ExitError
	}
	duration := 2 * time.Second
	if f.advanced {
		duration = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	o := scanInputs()
	o.Rows = rows
	o.Check = f.check
	o.AllowUnreadablePrograms = f.allowUnreadable
	o.AllMine = f.all
	o.Advanced = f.advanced
	recipientReady, dropFailed := !f.advanced, false
	if f.advanced {
		o.BeforeRecipient = func(uid, gid uint32) error {
			s.As.Recipient = uid
			err := scanDrop(uid, gid)
			recipientReady, dropFailed = err == nil, err != nil
			return err
		}
	}
	collectionStarted = true
	outcome := scanCollect(ctx, o)
	s = outcome.Snapshot
	if !f.advanced && refusedForPrivilege(s) {
		advanced := "run it as root with --advanced to look at every user"
		if cmd, why := sudoSelf("scan --advanced"); cmd != "" {
			advanced = "type " + cmd + " to look at every user"
		} else if why != "" {
			// No checked line exists (a root caller does not trust a binary in a user's own folder). Every sudo line of Tego's is
			// built from the checked path only, so none is printed: the person is told to repeat the command they typed.
			advanced = "type the command you just ran again, with --advanced after the word scan, to look at every user"
		}
		fmt.Fprintln(stderr, "tego scan: a plain scan looks at your own processes and does not run as root or through sudo; "+
			"run tego scan as your own user, or "+advanced+" [privilege]")
		// This is the whole answer: a refusal of how the command was started, so the exit status of a usage refusal and no
		// second "scan not performed" block after the sentence. A --json caller still gets the failed result on stdout.
		// --check keeps 125, the refusal row of ADR 0145's check table that a CI step reads.
		if f.asJSON {
			_ = result.Render(stdout, io.Discard, s, true, false, nil)
		}
		if f.check {
			return identity.ExitError
		}
		return identity.ExitUsage
	}
	if f.advanced && !recipientReady && s.Status != "failed" {
		s.AddFailure("result", "privilege")
	}
	if dropFailed {
		fmt.Fprintln(stderr, "tego scan: recipient sources not read and result not saved; could not drop privilege to its recipient [privilege]")
	}
	live := f.probeRunRecords(ctx, &s, outcome.Home)
	// Validate every mode, so text and disk cannot bypass the JSON contract.
	if _, err := result.Encode(s); err != nil {
		s = f.emptyResult(o.Caller.UID, o.Caller.Recipient, o.Version)
		s.AddFailure("meta", "bug")
	}
	if !f.check && s.Status != "failed" {
		saveScan(outcome.Home, &s, stderr)
	}
	footer := stderr
	if !f.asJSON && sameStream(stdout, stderr) {
		footer = nil // the text already ends with the footer: a terminal would show it twice
	}
	if err := result.Render(stdout, footer, s, f.asJSON, f.verbose, live); err != nil {
		_ = result.Footer(stderr, s, false)
		return identity.ExitError
	}
	nameLaunchers(ctx, stderr, outcome.Home, s)
	return s.ExitCode()
}

// refusedForPrivilege says the scan did not run because its caller is privileged (root, or through sudo), which a plain
// scan refuses: it cannot tell whose processes are "own" then (ADR 0145: under sudo without --advanced, refuse). The
// refusal is one sentence that says what to do, with exit status 2 (the result's own "scan not performed" text stays for
// --json).
func refusedForPrivilege(s result.Snapshot) bool {
	if !slices.Contains(s.Exclusions, "scan-not-performed") {
		return false
	}
	for _, src := range s.Sources {
		if src.Reason == "privilege" {
			return true
		}
	}
	return false
}

// maxRecordProbes is how many runs' records a scan checks. Collection reserves source space for this many, one
// remainder and save failures: repeated unprobed ids must not use the source allowance and erase the observed items.
const maxRecordProbes = 8

// probeRunRecords checks the record of each run id a process names, at most maxRecordProbes of them and within the
// command's deadline, and says which are live. Each probe is a source of the result, read or not.
func (f *scanFlags) probeRunRecords(ctx context.Context, s *result.Snapshot, home string) map[string]bool {
	live := map[string]bool{}
	probed := map[string]bool{}
	root := ""
	rootRead := false
	var rootErr error
	for _, i := range s.Items {
		if s.Status == "failed" {
			break
		}
		if i.Kind != "process" {
			continue
		}
		p := i.Process()
		if p.RunID == nil || probed[*p.RunID] {
			continue
		}
		if len(probed) == maxRecordProbes {
			s.Sources = append(s.Sources, result.Source{ID: fmt.Sprintf("source-%d", len(s.Sources)+1), Kind: "meta", State: "not-read", Reason: "limit", NotRead: 1})
			if !slices.Contains(s.Limits, "source-limit") {
				s.Limits = append(s.Limits, "source-limit")
			}
			if s.Status == "ok" {
				s.Status = "partial"
			}
			break
		}
		probed[*p.RunID] = true
		ok, reason := false, "limit"
		if ctx.Err() != nil {
			reason = "deadline"
		}
		if ctx.Err() == nil {
			if !rootRead {
				root, rootErr = scanLedgerRoot(home, s.As.Recipient)
				rootRead = true
			}
			if rootErr == nil {
				if f.advanced {
					ok, reason = scanRecordProbeFor(ctx, root, *p.RunID, s.Finished, s.As.Recipient)
				} else {
					ok, reason = scanRecordProbe(ctx, root, *p.RunID, s.Finished)
				}
			} else {
				reason = "io"
			}
		}
		live[*p.RunID] = ok
		state, read, notRead := "read", 1, 0
		if !ok {
			state, read, notRead = "not-read", 0, 1
			if s.Status == "ok" {
				s.Status = "partial"
			}
		}
		locator := (*string)(nil)
		if root != "" {
			locator = result.CheckedPath(filepath.Join(root, *p.RunID))
		}
		s.Sources = append(s.Sources, result.Source{ID: fmt.Sprintf("source-%d", len(s.Sources)+1), Kind: "meta", Locator: locator, State: state, Reason: reason, Read: read, NotRead: notRead})
	}
	return live
}

// sameStream says the two writers are one stream: two files that are the same file or terminal (>file 2>&1, a terminal).
func sameStream(a, b io.Writer) bool {
	for _, w := range []*io.Writer{&a, &b} {
		if o, ok := (*w).(*outputWriter); ok {
			*w = o.dst
		}
	}
	fa, okA := a.(*os.File)
	fb, okB := b.(*os.File)
	if !okA || !okB {
		return false
	}
	ia, errA := fa.Stat()
	ib, errB := fb.Stat()
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// saveScan stores the result for its recipient, and says on stderr why it could not.
func saveScan(home string, s *result.Snapshot, stderr io.Writer) {
	err := scanSave(home, s.As.Recipient, *s)
	if err == nil {
		return
	}
	s.AddFailure("result", "io")
	switch {
	case errors.Is(err, result.ErrMode):
		fmt.Fprintln(stderr, "tego scan: saved result refused; fix its directory: chmod 700 ~/.tego/scan [io]")
	case errors.Is(err, result.ErrSync):
		fmt.Fprintln(stderr, "tego scan: saved result state unknown after replacement [io]")
	default:
		fmt.Fprintln(stderr, "tego scan: result not saved; the prior saved result, if any, remains [io]")
	}
}

// nameLaunchers says, beside the unreadable count, which of the unreadable programs is the launcher of a live run: a
// launcher holds secrets, so it makes itself undumpable and its program file cannot be read (ADR 0126). It only
// attributes. The pid stays in the scan's own list,
// the count and the exit code do not change, and a pid is named only when the run's lock proves it the holder (the proof
// `tego stop` makes), never by its name or a lock line alone: a program that wrote a lock line could otherwise make
// itself disappear from the scan. The lines go to stderr, so the JSON result keeps its published shape.
func nameLaunchers(ctx context.Context, stderr io.Writer, home string, s result.Snapshot) {
	if s.Status == "failed" || len(s.UnreadableProgramPIDs) == 0 || ctx.Err() != nil {
		return
	}
	root, err := scanLedgerRoot(home, s.As.Recipient)
	if err != nil {
		return
	}
	named := launcherRuns(ctx, root, s.UnreadableProgramPIDs)
	for _, pid := range s.UnreadableProgramPIDs {
		if id, ok := named[pid]; ok {
			fmt.Fprintf(stderr, "tego scan: pid %d is the launcher of run %s; it is not dumpable because it holds secrets, and it stays counted as unreadable above\n", pid, record.Printable(id))
		}
	}
}

// maxLauncherRuns bounds the run directories nameLaunchers looks at, newest first.
const maxLauncherRuns = 200

// launcherRuns maps each of pids that is the proved launcher of a live run under root to that run's id.
func launcherRuns(ctx context.Context, root string, pids []int) map[int]string {
	if len(pids) == 0 {
		return nil
	}
	ids, err := runIDsNewestFirst(root)
	if err != nil {
		return nil
	}
	if len(ids) > maxLauncherRuns {
		ids = ids[:maxLauncherRuns]
	}
	out := map[int]string{}
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		dir := filepath.Join(root, id)
		held, info, err := runlock.ProbeLock(dir)
		if err != nil || !held || !slices.Contains(pids, info.PID) {
			continue
		}
		t, err := runlock.OpenStopTargetFor(dir, info)
		if err != nil {
			continue
		}
		_ = t.Close()
		out[info.PID] = id
	}
	return out
}

func scanRules(noDefaults bool, specs []string) ([]catalog.Row, error) {
	rows := catalog.Rows()
	if noDefaults {
		rows = nil
	}
	tokens := 0
	for n, text := range specs {
		tokens += len(strings.Fields(text))
		if tokens > 256 || len(text) > 4096 {
			return nil, errors.New("signature limit")
		}
		r, err := sig.Parse(text)
		if err != nil && !errors.Is(err, sig.ErrRemove) {
			return nil, errors.New("invalid signature")
		}
		kept := rows[:0]
		for _, row := range rows {
			if row.Rule.Name != r.Name {
				kept = append(kept, row)
			}
		}
		rows = kept
		if errors.Is(err, sig.ErrRemove) {
			continue
		}
		// The input alias is used only while applying overrides. Observations resolve
		// to numbered ids in catalog, never aliases or tokens chosen by the input.
		rows = append(rows, catalog.Row{ID: fmt.Sprintf("user-%d", n+1), Rule: r})
	}
	if len(rows) == 0 {
		return nil, errors.New("no signatures")
	}
	return rows, nil
}

// dropScanPrivileges changes every Go thread before recipient-controlled reads
// or the first destination open, including in check mode.
// The shipped CGO_ENABLED=0 binary can clear capabilities across all threads;
// a cgo build that cannot do so fails without opening a result directory.
// Use syscall.Setgroups: x/sys/unix.Setgroups changes only its calling thread.
func dropScanPrivileges(uid, gid uint32) error {
	if err := syscall.Setgroups(nil); err != nil {
		return err
	}
	scanDropBetweenSteps("groups")
	if err := syscall.Setresgid(int(gid), int(gid), int(gid)); err != nil {
		return err
	}
	scanDropBetweenSteps("gid")
	if err := syscall.Setresuid(int(uid), int(uid), int(uid)); err != nil {
		return err
	}
	scanDropBetweenSteps("uid")
	if _, _, err := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); err != 0 {
		return err
	}
	scanDropBetweenSteps("no-new-privs")
	if err := sys.ClearProcessCapabilities(); err != nil {
		return err
	}
	r, e, s := unix.Getresuid()
	gr, ge, gs := unix.Getresgid()
	groups, err := unix.Getgroups()
	if err != nil {
		return err
	}
	if uint32(r) != uid || uint32(e) != uid || uint32(s) != uid || uint32(gr) != gid || uint32(ge) != gid || uint32(gs) != gid || len(groups) != 0 {
		return errors.New("privilege drop")
	}
	return nil
}
