// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/askclient"
	"github.com/attention-span-ai/tego/internal/runlock"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() {
	register(cmdAsk)
	register(cmdApprove)
	register(cmdDeny)
	register(cmdAlternate)
}

// cmdAsk is `tego ask [run] [ask_id] [--json]`. With no argument it lists the pending asks of every running run under
// the ledger root, one line each led by its run id, so a person answering in a terminal never has to find the run
// first. With one ask id (q-...) it shows that request from whichever running run holds it; with a run id, whole or
// abbreviated (runIDUnder), that run's pending asks; with both, that request.
//
// `tego ask standing [run]` lists the answers a person gave "always" that a running run holds, those it started with
// from the agent's earlier runs (ask.remember) included, and `tego ask forget [run] <ask_id>` or `forget <run> --all`
// takes them back.
func cmdAsk() Command {
	var asJSON, all bool
	var agentName string
	return Command{Name: "ask", Summary: "list or inspect pending human approvals (no argument: every running run); standing and forget deal with answers given always", Usage: "[run] [ask_id] [--json] | standing [run] [--agent NAME] [--json] | forget [run] <ask_id> | forget <run> --all", Flags: func(f *flag.FlagSet) {
		f.BoolVar(&asJSON, "json", false, "one JSON object")
		f.BoolVar(&all, "all", false, "with forget: take back every standing answer of the run")
		f.StringVar(&agentName, "agent", "", "with standing: say how to start this agent with none of the answers its earlier runs kept")
	}, Run: func(ctx context.Context, f *flag.FlagSet, out, errs io.Writer) int {
		switch f.Arg(0) {
		case "standing":
			if f.NArg() > 2 || all {
				message(errs, "", 0, 0, "tego ask standing: at most a run id; tego ask standing lists the answers every running run holds", codeUsage)
				return identity.ExitUsage
			}
			return runAskStanding(ctx, f.Arg(1), agentName, asJSON, out, errs)
		case "forget":
			ref, id := f.Arg(1), f.Arg(2)
			if f.NArg() == 2 && (ask.ValidID(ref) || askIDStart(ref) && !all) {
				ref, id = "", f.Arg(1)
			}
			if f.NArg() > 3 || agentName != "" || asJSON {
				message(errs, "", 0, 0, "tego ask forget: an ask id (tego ask standing lists them), or a run id and --all", codeUsage)
				return identity.ExitUsage
			}
			return runAskForget(ctx, ref, id, all, out, errs)
		}
		if all || agentName != "" {
			message(errs, "", 0, 0, "tego ask: --all and --agent belong to standing and forget", codeUsage)
			return identity.ExitUsage
		}
		_, _, session := sessionShape(f.Arg(0))
		switch {
		case f.NArg() == 0:
			return runAskAll(ctx, asJSON, out, errs)
		case f.NArg() == 1 && ask.ValidID(f.Arg(0)):
			return runAskByID(ctx, "ask", f.Arg(0), false, false, asJSON, "", out, errs)
		case f.NArg() == 1 && ((strings.HasPrefix(f.Arg(0), "q-") && !session) || runOrSessionArg(f.Arg(0)) != nil):
			// One argument is either kind (QG-11): calling it only "not a run id" hid that an ask id works alone. One
			// that begins q- without a session shape is an ask id mistyped, never the end of a run id ("q-" and six more could be).
			message(errs, "", 0, 0, fmt.Sprintf("tego ask: %q is neither a run id (r-…) nor an ask id (q-…); "+
				"tego ask alone lists every running run's asks", f.Arg(0)), codeUsage)
			return identity.ExitUsage
		case f.NArg() > 2:
			message(errs, "", 0, 0, "tego ask: at most a run id and an ask id; tego ask alone lists every running run's asks", codeUsage)
			return identity.ExitUsage
		}
		return runAskCommand(ctx, "ask", f.Arg(0), f.Arg(1), false, false, asJSON, "", out, errs)
	}}
}

func cmdApprove() Command { return cmdAnswer("approve", true) }
func cmdDeny() Command    { return cmdAnswer("deny", false) }
func cmdAnswer(name string, approve bool) Command {
	var asJSON, always bool
	return Command{Name: name, Summary: name + " one pending held operation", Usage: "[run] <ask_id> [--always] [--json]", Flags: func(f *flag.FlagSet) {
		f.BoolVar(&asJSON, "json", false, "one JSON object")
		f.BoolVar(&always, "always", false, "also "+name+" every later request for the same operation, rule and exact target in this run, and in the agent's later runs when its contract sets ask.remember (tego ask standing lists these answers, tego ask forget takes one back)")
	}, Run: func(ctx context.Context, f *flag.FlagSet, out, errs io.Writer) int {
		switch {
		case f.NArg() == 0:
			return sayWhichAsk(ctx, name, asJSON, out, errs)
		case f.NArg() == 1 && ask.ValidID(f.Arg(0)):
			return runAskByID(ctx, name, f.Arg(0), approve, always, asJSON, "", out, errs)
		case f.NArg() == 1 && askIDStart(f.Arg(0)):
			return runAskByStart(ctx, name, f.Arg(0), approve, always, asJSON, "", out, errs)
		case f.NArg() != 2:
			message(errs, "", 0, 0, "tego "+name+": an ask id (q- and 32 hex digits), or a run id and an ask id; tego ask lists the pending ones", codeUsage)
			return identity.ExitUsage
		}
		return runAskCommand(ctx, name, f.Arg(0), f.Arg(1), approve, always, asJSON, "", out, errs)
	}}
}

// cmdAlternate is `tego alternate <run> <ask_id> --file <path> [--always] [--json]` (ADR 0057): the third answer to
// a held file open. The agent's open gets a descriptor of the named file in place of the one it asked for. This
// command opens the file itself, now, with no symbolic link anywhere on the way (ask.OpenAlternateFile), and passes
// that descriptor to the run's broker, so the file delivered is the one the person named, whatever the path names
// later; the supervisor checks and reopens that descriptor as the agent (SEMANTICS §6): read-only for a held read,
// with the agent's write flags for a held write, never a file in tego's own state or one the contract protects. A
// relative path is taken from this command's directory; the file must exist.
func cmdAlternate() Command {
	var asJSON, always bool
	var file string
	return Command{Name: "alternate", Summary: "answer one pending held file open with another file", Usage: "[run] <ask_id> --file <path> [--always] [--json]", Flags: func(f *flag.FlagSet) {
		f.StringVar(&file, "file", "", "the existing regular file the agent's open gets in place of the one it asked for")
		f.BoolVar(&asJSON, "json", false, "one JSON object")
		f.BoolVar(&always, "always", false, "also give the same file to every later request for the same operation, rule and exact target in this run (never in the agent's later runs)")
	}, Run: func(ctx context.Context, f *flag.FlagSet, out, errs io.Writer) int {
		byStart := f.NArg() == 1 && askIDStart(f.Arg(0))
		byID := byStart || f.NArg() == 1 && ask.ValidID(f.Arg(0))
		if (f.NArg() != 2 && !byID) || file == "" {
			message(errs, "", 0, 0, "tego alternate: an ask id, or a run id and an ask id, and --file", codeUsage)
			return identity.ExitUsage
		}
		if len(file) > ask.MaxAlternate || !ask.ValidAlternate(filepath.Join("/", file)) {
			message(errs, "", 0, 0, fmt.Sprintf("tego alternate: --file %q: name a file by a path of at most %d bytes with no control character", file, ask.MaxAlternate), codeUsage)
			return identity.ExitUsage
		}
		if byStart {
			return runAskByStart(ctx, "alternate", f.Arg(0), false, always, asJSON, file, out, errs)
		}
		if byID {
			return runAskByID(ctx, "alternate", f.Arg(0), false, always, asJSON, file, out, errs)
		}
		return runAskCommand(ctx, "alternate", f.Arg(0), f.Arg(1), false, always, asJSON, file, out, errs)
	}}
}

// runAskCommand is ask, approve, deny or alternate given a run, whole id or abbreviated (runIDUnder): its pending
// asks, or the one ask id names. The arguments are checked before the machine config is read; the abbreviation is
// expanded under the ledger root it names, and everything after it, the lines printed included, uses the whole id.
func runAskCommand(ctx context.Context, name, ref, id string, approve, always, asJSON bool, alternate string, out, errs io.Writer) int {
	if err := runOrSessionArg(ref); err != nil {
		message(errs, "", 0, 0, "tego "+name+": "+err.Error(), codeUsage)
		return identity.ExitUsage
	}
	start := name != "ask" && longAskIDStart(id)
	if (id == "" && name != "ask") || (id != "" && !start && !ask.ValidID(id)) {
		form := "q- and 32 hex digits"
		if name != "ask" {
			form = askIDForm
		}
		message(errs, "", 0, 0, fmt.Sprintf("tego %s: %q is not an ask id (%s); tego ask %s lists the run's pending asks", name, id, form, ref), codeUsage)
		return identity.ExitUsage
	}
	root, ownerOnly, code := askRootWithAuthority(name, errs)
	if code != identity.ExitOK {
		return code
	}
	runID, err := runIDUnder(ref, root)
	if err != nil {
		return runRefFailed(errs, name, err) // R25: a usage error, or the root's errno, 125 [io]
	}
	dir := filepath.Join(root, runID)
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			message(errs, "", 0, 0, fmt.Sprintf("tego %s: %s: %v under %s; %s", name, runID, errRunNotFound, root, listRunsHint), codeUsage)
			return identity.ExitUsage
		}
		message(errs, "", 0, 0, "tego "+name+": "+readText(err), readCode(err))
		return identity.ExitError
	}
	if start {
		if askRunEnded(dir) {
			return (&askCall{name: name, runID: runID, dir: dir, errs: errs}).runEnded()
		}
		whole, code := waitingAskStarting(ctx, root, name, id, []string{runID}, asJSON, out, errs)
		if code != identity.ExitOK {
			return code
		}
		id = whole
	}
	return askAt(ctx, name, runID, dir, id, approve, always, asJSON, alternate, out, errs, ownerOnly)
}

// askRoot is the ledger root the ask commands read, from the machine config as every run command loads it.
func askRoot(name string, errs io.Writer) (string, int) {
	root, _, code := askRootWithAuthority(name, errs)
	return root, code
}

func askRootWithAuthority(name string, errs io.Writer) (string, bool, int) {
	mode := config.TrustWarn
	if name == "approve" || name == "alternate" {
		mode = config.TrustAbort
	}
	m, diagnostics, err := loadMachine(mode)
	writeConfigDiagnostics(errs, diagnostics)
	if err != nil {
		message(errs, "", 0, 0, "tego "+name+": machine config: "+err.Error(), identity.CodeConfigUntrusted)
		return "", false, identity.ExitError
	}
	root, err := ledgerRootOf(m)
	if err != nil {
		message(errs, "", 0, 0, "tego "+name+": "+err.Error(), codeIO)
		return "", false, identity.ExitError
	}
	return root, m.LocalRoles.Value == config.LocalRolesOwnerOnly, identity.ExitOK
}

// runAskAll is `tego ask` with no argument: every running run's pending asks, newest run first.
func runAskAll(ctx context.Context, asJSON bool, out, errs io.Writer) int {
	root, code := askRoot("ask", errs)
	if code != identity.ExitOK {
		return code
	}
	return askAcross(ctx, root, asJSON, out, errs)
}

// runAskByID is ask, approve, deny or alternate given only an ask id: the run is the running one whose broker holds
// it (findAsk); the exchange is then askAt's, exactly as with the run id given.
func runAskByID(ctx context.Context, name, id string, approve, always, asJSON bool, alternate string, out, errs io.Writer) int {
	root, ownerOnly, code := askRootWithAuthority(name, errs)
	if code != identity.ExitOK {
		return code
	}
	return askByIDUnder(ctx, root, name, id, approve, always, asJSON, alternate, out, errs, ownerOnly)
}

// askByIDUnder is runAskByID under the ledger root root.
func askByIDUnder(ctx context.Context, root, name, id string, approve, always, asJSON bool, alternate string, out, errs io.Writer, ownerOnly ...bool) int {
	runID, dir, skipped, err := findAsk(ctx, root, id)
	if err != nil {
		message(errs, "", 0, 0, "tego "+name+": "+readText(err), readCode(err))
		return identity.ExitError
	}
	if runID == "" {
		// No run holds the id; a run that could not be asked is not known not to hold it, so each is named.
		for _, s := range skipped {
			message(errs, "", 0, 0, "note: tego "+name+": "+s.words, s.code)
		}
	}
	if runID == "" && len(ownerOnly) == 1 && ownerOnly[0] && name != "ask" && os.Geteuid() != 0 {
		message(errs, "", 0, 0, "tego "+name+": "+askproto.ErrOwnerOnly.Error(), codeIO)
		return identity.ExitError
	}
	if runID == "" {
		message(errs, "", 0, 0, fmt.Sprintf("tego %s: no running run under %s holds ask %s (it may have been answered, "+
			"timed out, or its run ended); tego ask lists the pending ones", name, root, id), codeNotFound)
		return identity.ExitFinding
	}
	return askAt(ctx, name, runID, dir, id, approve, always, asJSON, alternate, out, errs, ownerOnly...)
}

// listRunsHint is the next step after a run id that names no run.
const listRunsHint = "tego status --all lists the runs"

// runningRuns is every run under root whose lock a live launcher holds, newest first. A run whose lock cannot be
// probed is left out: the ask commands reach a broker only through a verified launcher (askclient.Launcher).
func runningRuns(root string) ([]string, error) {
	ids, err := runIDsNewestFirst(root)
	if err != nil {
		return nil, err
	}
	var live []string
	for _, id := range ids {
		if held, _, err := runlock.ProbeLock(filepath.Join(root, id)); err == nil && held {
			live = append(live, id)
		}
	}
	return live, nil
}

// findAsk is the running run under root whose broker holds ask id, "" when none does. Each broker is reached as
// `tego ask <run>` reaches it, through the run's verified launcher and the broker's own peer check, so finding a
// run by its ask id reaches no broker the caller could not already reach by the run id. An ask id is 128 random
// bits, so at most one run holds a given one. A run that could not be asked because it is ending (its launcher left
// between the probe and the look, or its broker closed, and its start record says it served approvals or does not say)
// is returned in skipped, with what to tell a person who looked for the id there; a run that holds no approvals by
// its contract is not.
func findAsk(ctx context.Context, root, id string) (runID, dir string, skipped []skippedAsk, err error) {
	runs, err := runningRuns(root)
	if err != nil {
		return "", "", nil, err
	}
	for _, r := range runs {
		if err := ctx.Err(); err != nil {
			return "", "", nil, err
		}
		d := filepath.Join(root, r)
		target, err := askLauncher(d)
		if err != nil {
			if errors.Is(err, askclient.ErrNoBroker) {
				skipped = append(skipped, skippedAsk{fmt.Sprintf("%s ended while %s was looked for, so it was skipped; nothing waits for an answer in it (%s)", r, id, endedWords(r)), codeNotRunning})
			}
			continue // ended between the probe and now, or not one this caller can reach
		}
		_, err = ask.DetailFor(ctx, d, target.PID(), id)
		_ = target.Close() // askAt verifies the launcher again for the exchange itself
		if err == nil {
			return r, d, nil, nil
		}
		if noAskSocket(err) || brokerWentAway(err) {
			if _, none := noApprovalsWords(r, d); !none {
				skipped = append(skipped, skippedAsk{fmt.Sprintf("%s was skipped while %s was looked for: it is ending (its ask socket is gone), so it could not be asked; ask again in a moment, or %s", r, id, endedWords(r)), codeNotFound})
			}
		}
	}
	return "", "", skipped, nil
}

// skippedAsk is a run findAsk could not ask, in the words of a note on standard error and the code that goes with it.
type skippedAsk struct{ words, code string }

// askPending is one running run's pending asks in `tego ask --json` with no run.
type askPending struct {
	Run     string        `json:"run"`
	Pending []ask.Summary `json:"pending"`
}

// noAskSocket reports whether err says the run directory serves no ask socket: a run whose contract has no ask
// rule, or a watched run, never binds one, and a run that ended took its socket (or its directory) with it. Such a
// run holds no asks; it is not a failure to reach a broker.
func noAskSocket(err error) bool {
	return errors.Is(err, askclient.ErrNoBroker) || errors.Is(err, os.ErrNotExist)
}

// askAcross lists the pending asks of every running run under root: one line per ask, "<run> <ask_id> <hold> <op>
// <target>" (hold and op once where they are one word, askHoldOp), or one line saying there are none. A run with no ask socket (no ask rule, a watched run) holds none and
// is passed over, unless its start record says it served approvals or does not say (a run in the window where its
// broker has closed as it shuts down): a note on stderr names it, and the exit code stays. A run whose broker is there
// but cannot be reached (a refused peer check, a protocol error, a timeout) is named on stderr and the listing goes on;
// the command then exits 125, so a script never takes a partial list for the whole.
func askAcross(ctx context.Context, root string, asJSON bool, out, errs io.Writer) int {
	all, brokers, failed, err := pendingAcross(ctx, root, errs)
	if err != nil {
		message(errs, "", 0, 0, "tego ask: "+readText(err), readCode(err))
		return identity.ExitError
	}
	if writePendingAcross(out, root, asJSON, all, brokers) != nil || failed {
		return identity.ExitError
	}
	return identity.ExitOK
}

// pendingAcross is what waits in every running run under root. brokers counts the running runs whose broker answered,
// the ones that could hold an ask; failed says that one could not be reached, which is said on errs.
func pendingAcross(ctx context.Context, root string, errs io.Writer) (all []askPending, brokers int, failed bool, err error) {
	runs, err := runningRuns(root)
	if err != nil {
		return nil, 0, false, err
	}
	all = []askPending{}
	for _, r := range runs {
		pending, answered, bad := pendingOfRun(ctx, root, r, errs)
		switch {
		case bad:
			failed = true
		case answered:
			brokers++
			if len(pending) > 0 {
				all = append(all, askPending{Run: r, Pending: pending})
			}
		}
	}
	return all, brokers, failed, nil
}

// pendingOfRun is what waits in run r under root. answered says its broker was reached and answered; bad says it
// could not be, which is said on errs. A run that takes no approvals, or is going or gone, is neither: it is passed
// over, and named only when a list that leaves it out could be read as the whole.
func pendingOfRun(ctx context.Context, root, r string, errs io.Writer) (pending []ask.Summary, answered, bad bool) {
	d := filepath.Join(root, r)
	target, err := askLauncher(d)
	reached := err == nil
	if reached {
		pending, err = ask.ListFor(ctx, d, target.PID())
		_ = target.Close()
	}
	if noAskSocket(err) {
		// A run that holds nothing for an answer by its contract is passed over; one that served approvals, whose socket
		// is gone now, or whose start record cannot say, or that ended after the probe, is named.
		if !reached {
			message(errs, "", 0, 0, fmt.Sprintf("note: tego ask: %s ended while the list was made; nothing waits for an answer in it (%s)", r, endedWords(r)), codeNotRunning)
		} else if words, none := noApprovalsWords(r, d); !none {
			message(errs, "", 0, 0, "note: tego ask: "+words+"; it is not in this list", codeNotFound)
		}
		return nil, false, false
	}
	if err != nil {
		if brokerWentAway(err) {
			// The socket is there but nobody answers, or the broker closed the connection under the call: the run's
			// broker is closing as the run ends. Its requests are not in this list; the exit code is the same.
			message(errs, "", 0, 0, fmt.Sprintf("tego ask: %s's broker went away while the list was made, so the run is ending and its requests are not in this list: ask again in a moment, or %s", r, endedWords(r)), codeIO)
		} else {
			message(errs, "", 0, 0, fmt.Sprintf("tego ask: %s: %v", r, err), codeIO)
		}
		return nil, false, true
	}
	return pending, true, false
}

// writePendingAcross prints the pending asks of every run: as JSON, as one line per ask, or one line saying there are
// none (brokers is how many runs took approvals at all).
func writePendingAcross(out io.Writer, root string, asJSON bool, all []askPending, brokers int) error {
	var werr error
	switch {
	case asJSON:
		werr = json.NewEncoder(out).Encode(struct {
			Root string       `json:"root"`
			Runs []askPending `json:"runs"`
		}{root, all})
	case len(all) == 0 && brokers == 0:
		_, werr = fmt.Fprintf(out, "no pending approvals: no running run under %s takes approvals\n", root)
	case len(all) == 0:
		_, werr = fmt.Fprintf(out, "no pending approvals in the %d running run(s) under %s that take approvals\n", brokers, root)
	default:
		for _, p := range all {
			for _, request := range p.Pending {
				suffix := ""
				if request.TargetTruncated {
					suffix = " (truncated; tego ask " + request.AskID + " shows the whole target)"
				}
				if _, werr = fmt.Fprintf(out, "%s %s %s %s%s%s\n", p.Run, request.AskID, askHoldOp(request.Request),
					record.Printable(record.AskTargetWords(request.Rule, request.Target)), askTarget2(request.Request), suffix+askCovers(request.Op, request.CoversCreate)); werr != nil {
					break
				}
			}
		}
		if werr == nil {
			_, werr = fmt.Fprintln(out, "answer one with: tego approve <ask_id>, or tego deny <ask_id>")
		}
	}
	return werr
}

// askLauncher is the verified-launcher lookup askAt makes; a variable so a test can stand in a refusal the host cannot
// produce (a root caller without CAP_SYS_PTRACE).
var askLauncher = askclient.Launcher

// askCall is one `tego ask`, `approve`, `deny` or `alternate` against a live run: what was asked, of which run, and
// where to print the answer.
type askCall struct {
	name, runID, dir, id string
	approve, always      bool
	asJSON               bool
	alternate            string // the file `tego alternate` gives in place of the held one
	managed              bool   // only the run's owner may answer (a managed answer)
	pid                  int    // the run's verified launcher
	out, errs            io.Writer
}

// askAt asks the live launcher of the run in dir: `tego ask` lists or shows what waits, the others answer one request.
func askAt(ctx context.Context, name, runID, dir, id string, approve, always, asJSON bool, alternate string, out, errs io.Writer, ownerOnly ...bool) int {
	c := &askCall{name: name, runID: runID, dir: dir, id: id, approve: approve, always: always, asJSON: asJSON,
		alternate: alternate, managed: len(ownerOnly) == 1 && ownerOnly[0] && name != "ask", out: out, errs: errs}
	target, err := askLauncher(dir) // the verified launcher pidfd stays open through the exchange
	err = askclient.OwnerOnlyError(err, c.managed)
	if errors.Is(err, askclient.ErrNoBroker) {
		return c.runEnded()
	}
	if err != nil {
		message(errs, "", 0, 0, "tego "+name+": "+err.Error(), codeIO)
		return identity.ExitError
	}
	defer func() { _ = target.Close() }()
	c.pid = target.PID()
	var (
		code int
		done bool
	)
	switch {
	case name != "ask":
		code, done, err = c.answer(ctx)
	case id != "":
		code, done, err = c.show(ctx)
	default:
		code, done, err = c.list(ctx)
	}
	if done {
		return code
	}
	return c.finish(err)
}

// askRunEnded reports whether no live launcher holds the lock of the run in dir.
func askRunEnded(dir string) bool {
	target, err := askLauncher(dir)
	if err == nil {
		_ = target.Close()
	}
	return errors.Is(err, askclient.ErrNoBroker)
}

// runEnded is the answer when no live launcher holds the run's lock: the run has ended, and every request it held
// ended with it. Asked about one request, it says what became of it from the ledger (QG-11).
func (c *askCall) runEnded() int {
	if c.name == "ask" && c.id != "" {
		found, werr := writeRecordedAsk(c.runID, c.dir, c.id, true, c.asJSON, c.out)
		if werr != nil {
			return identity.ExitError
		}
		if found {
			return identity.ExitOK
		}
	}
	message(c.errs, "", 0, 0, fmt.Sprintf("tego %s: %s has ended; nothing waits for an answer", c.name, c.runID), codeNotRunning)
	return identity.ExitFinding
}

// show prints one request. done says the exit code is already decided.
func (c *askCall) show(ctx context.Context) (code int, done bool, err error) {
	request, err := ask.DetailFor(ctx, c.dir, c.pid, c.id)
	ended, recorded := false, false
	if brokerWentAway(err) {
		// The run's broker closed as the run ended: what the ledger holds says what became of the request.
		l := lookAgain(c.dir, c.id)
		ended, recorded = l.ended, l.ended || l.rec.AnswerSeq != 0
	}
	if recorded || errors.Is(err, ask.ErrNotPending) {
		// Answered or timed out already: say how, from the ledger (QG-11).
		found, werr := writeRecordedAsk(c.runID, c.dir, c.id, ended, c.asJSON, c.out)
		if werr != nil {
			return identity.ExitError, true, nil
		}
		if found {
			return identity.ExitOK, true, nil
		}
	}
	if err != nil {
		return 0, false, err
	}
	if c.asJSON {
		err = json.NewEncoder(c.out).Encode(struct {
			Run     string      `json:"run"`
			Request ask.Request `json:"request"`
		}{c.runID, request})
	} else {
		_, err = fmt.Fprintf(c.out, "%s %s %s%s\n", request.AskID, askHoldOp(request), record.Printable(record.AskTargetWords(request.Rule, request.Target)), askTarget2(request)+askCovers(request.Op, request.CoversCreate))
	}
	return 0, false, err
}

// list prints the requests that wait.
func (c *askCall) list(ctx context.Context) (code int, done bool, err error) {
	pending, err := ask.ListFor(ctx, c.dir, c.pid)
	if errors.Is(err, os.ErrNotExist) {
		// No ask socket: the run takes no approvals. Say why, rather than "no pending approvals", which reads as a run
		// that could hold one (QG-11). The JSON form says the same of a run that is not shown to hold none, and keeps
		// its empty list for one that is.
		words, none := noApprovalsWords(c.runID, c.dir)
		if !none {
			// Its start record says it served approvals, or says nothing: it is not shown to hold none.
			message(c.errs, "", 0, 0, "tego ask: "+words, codeNotFound)
			return identity.ExitFinding, true, nil
		}
		if !c.asJSON {
			if _, werr := fmt.Fprintln(c.out, words); werr != nil {
				return identity.ExitError, true, nil
			}
			return identity.ExitOK, true, nil
		}
		err = nil // the run takes no approvals, so none is pending
	}
	if err != nil {
		return 0, false, err
	}
	if pending == nil {
		pending = []ask.Summary{}
	}
	switch {
	case c.asJSON:
		err = json.NewEncoder(c.out).Encode(struct {
			Run     string        `json:"run"`
			Pending []ask.Summary `json:"pending"`
		}{c.runID, pending})
	case len(pending) == 0:
		_, err = fmt.Fprintf(c.out, "%s: no pending approvals\n", c.runID)
	default:
		for _, request := range pending {
			if _, err = fmt.Fprintln(c.out, pendingLine(request)); err != nil {
				break
			}
		}
	}
	return 0, false, err
}

// pendingLine is a request that waits as one run's list shows it: its id, what the program asked for and on what.
func pendingLine(request ask.Summary) string {
	suffix := ""
	if request.TargetTruncated {
		suffix = " (truncated; inspect ask_id for full target)"
	}
	return fmt.Sprintf("%s %s %s%s%s", request.AskID, askHoldOp(request.Request), record.Printable(record.AskTargetWords(request.Rule, request.Target)),
		askTarget2(request.Request), suffix+askCovers(request.Op, request.CoversCreate))
}

// answer gives the run's answer to one request, and prints what became of it.
func (c *askCall) answer(ctx context.Context) (code int, done bool, err error) {
	var decision ask.Decision
	var e error
	if c.alternate != "" {
		// The file is opened only now, after every account and run check passed, so its identity is fixed at the last
		// moment before the answer goes, and held by descriptor from here on.
		alt, oe := ask.OpenAlternateFile(c.alternate)
		if oe != nil {
			code, exit := codeIO, identity.ExitError
			if errors.Is(oe, ask.ErrAlternateSymlink) {
				code, exit = codeUsage, identity.ExitUsage
			}
			message(c.errs, "", 0, 0, "tego "+c.name+": --file: "+record.Printable(oe.Error())+"; the request is still pending", code)
			return exit, true, nil
		}
		defer func() { _ = alt.Close() }()
		decision, e = ask.AlternateFor(ctx, c.dir, c.pid, c.id, alt, c.always)
	} else {
		decision, e = ask.AnswerFor(ctx, c.dir, c.pid, c.id, c.approve, c.always)
	}
	if err = askclient.OwnerOnlyError(e, c.managed); err != nil {
		return 0, false, err
	}
	word := answerWord(decision, c.always)
	if c.alternate != "" {
		word = alternateWord(decision, c.always)
	}
	if c.asJSON {
		err = json.NewEncoder(c.out).Encode(struct {
			Run      string       `json:"run"`
			Decision ask.Decision `json:"decision"`
		}{c.runID, decision})
	} else {
		_, err = fmt.Fprintf(c.out, "%s: %s\n", decision.AskID, word)
	}
	return 0, false, err
}

// finish is the exit code for the call's error, said in words that tell the person whether the request still waits.
func (c *askCall) finish(err error) int {
	if err == nil {
		return identity.ExitOK
	}
	if brokerWentAway(err) {
		// The run is live by its lock but its broker is not there: it never served approvals (no ask rule, a watched run),
		// or the run is ending and took its socket, or closed the connection, before its lock was released. Which one is
		// the run's record's to say, not the error's.
		w := settleLost(c.name, c.runID, c.dir, c.id, err)
		message(c.errs, "", 0, 0, w.text, w.code)
		return w.exit
	}
	code := codeIO
	exit := identity.ExitError
	if errors.Is(err, ask.ErrProtocol) {
		code = codeUsage
		exit = identity.ExitUsage
	}
	switch {
	case errors.Is(err, ask.ErrNotRememberable) || errors.Is(err, ask.ErrStandingFull):
		// The request is still held: the same command without --always answers it once.
		err = fmt.Errorf("%w; it is still pending, so answer it without --always", err)
	case errors.Is(err, ask.ErrStandingBusy):
		err = fmt.Errorf("%w; it is still pending: look again in a moment, or answer it without --always", err)
	case errors.Is(err, ask.ErrBadAlternate):
		// The supervisor's reason follows the sentinel's text; the request is still held.
		err = fmt.Errorf("%w; it is still pending: name another file, or approve or deny it", err)
	case errors.Is(err, ask.ErrNoAlternate):
		err = fmt.Errorf("%w (only a held file open takes one); it is still pending: approve or deny it", err)
	case errors.Is(err, ask.ErrUnauthorized):
		// Either end refused the other: the broker serves a person only (ADR 0008), and this client the run's own broker
		// only (askclient.Call). Neither changes what the run holds.
		err = fmt.Errorf("%w: the run's broker serves only its owner or root, from outside every run and adoption and in "+
			"its own cgroup namespace (not from inside a run, a watched or adopted agent, or a container), and this "+
			"client only the run's own broker; what the run holds is still pending", err)
	}
	message(c.errs, "", 0, 0, "tego "+c.name+": "+err.Error(), code)
	return exit
}

// endedFirst ends the word for an --always that stands although the request it answered ended (was cancelled) after
// the answer line was recorded and before its operation was done.
const endedFirst = "this request itself ended after your answer was recorded, so its operation was refused"

// alternateWord is answerWord for `tego alternate`: what became of an alternate, in words of what happened. Only a
// decision that names the alternate gave it; one that does not was overtaken (a timeout, a shutdown, a ledger that
// refused its line) and gave nothing, the operation refused.
func alternateWord(d ask.Decision, asked bool) string {
	switch {
	case d.Alternate == "" && d.Always:
		return "recorded, and gives the file for every later request for the same operation, rule and target in this run; " + endedFirst
	case d.Alternate == "" && d.Reason == ask.ReasonTimeout:
		return "not given: the hold timed out first, so the operation was refused"
	case d.Alternate == "":
		return "not given: the answer could not be kept (the run ended, was cancelled, or its ledger refused the line), so the operation was refused"
	}
	word := "gave " + record.Printable(d.Alternate) + " in place of the file the agent asked for"
	switch {
	case d.Always:
		word += ", and gives it again for every later request for the same operation, rule and target in this run"
	case asked:
		word += ", for this request only: the answer could not be made to stand for later requests"
	}
	return word
}

// answerWord says what became of an answer in words of what happened, not of what was asked for: an approval that
// lost to the timeout, to a shutdown or to a ledger that refused its line approved nothing, and is not a person's
// "denied" either. A standing answer is claimed only for a decision that is one (the broker clears Always on a
// decision that did not stand), and an --always that did not stand says so: the answer then applied once only. An
// --always whose line was recorded stands even when its own request ended just after (the broker keeps Always on
// that refused decision), and the word says both.
func answerWord(d ask.Decision, asked bool) string {
	word := "approved"
	switch {
	case d.Approved:
	case d.Reason == ask.ReasonDenied:
		word = "denied"
	case d.Always:
		return "recorded, and stands for every later request for the same operation, rule and target " + askproto.AlwaysWhere(d.Wire()) + "; " + endedFirst
	case d.Reason == ask.ReasonTimeout:
		return "not approved: the hold timed out first, so the operation was refused"
	default:
		return "not approved: the answer could not be kept (the run ended, was cancelled, or its ledger refused the line), so the operation was refused"
	}
	switch {
	case d.Always:
		word += ", and every later request for the same operation, rule and target " + askproto.AlwaysWhere(d.Wire())
	case asked:
		word += ", for this request only: the answer could not be made to stand for later requests"
	}
	return word
}

// askHoldOp is a request's kind of hold and its operation as a line prints them after the ids, one word where both
// are the same (a connection), so nothing is said twice and the ask id stays where it was.
func askHoldOp(r ask.Request) string {
	hold, op := record.Printable(r.Hold), record.Printable(record.AskOpWord(r.Op, r.Rule))
	if hold == op {
		return hold
	}
	return hold + " " + op
}

// askTarget2 is a held mutation's second name as the person reads it after the first (ADR 0047): " -> " and a rename's or
// a link's new name, or a symlink's stored target; nothing for every other request.
func askTarget2(r ask.Request) string {
	if r.Target2 == "" {
		return ""
	}
	return " -> " + record.Printable(r.Target2)
}

// askCovers is what a yes to a removal or a move covers beside it (record.CoversCreateWords), after the request's names.
func askCovers(op string, covers bool) string {
	if words := record.CoversCreateWords(op, covers); words != "" {
		return " (" + words + ")"
	}
	return ""
}
