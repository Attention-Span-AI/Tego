// SPDX-License-Identifier: AGPL-3.0-only

package askcarry

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/runtime/budgetwindow"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// MaxRuns bounds the run directories one start looks at (those after the newest run of the agent in chain.log, and those
// chain.log has no line for). Past it nothing carries, rather than a start that reads without end.
const MaxRuns = 10_000

// slack is how far after this start an answer's time may lie before the whole summary is refused: a clock stepped back a
// little between two runs must not drop every answer, and one stepped far enough to matter is not believed.
const slack = time.Minute

// Why nothing carried. Each is a short code the gap line's detail starts with.
const (
	// WhyFirstRun is no earlier run of the agent in chain.log: nothing stood, and no gap says so.
	WhyFirstRun = "first-run"
	// WhyChainUnreadable is a chain.log that cannot be read or is no anchor.
	WhyChainUnreadable = "chain-unreadable"
	// WhyTooManyRuns is more than MaxRuns directories to look at.
	WhyTooManyRuns = "too-many-runs"
	// WhyLaterRun is a run chain.log holds a line for after the agent's newest run whose directory is missing or cannot
	// be read, or whose first line is not a run_start: an answer forgotten in it could come back from an earlier run.
	WhyLaterRun = "later-run-unreadable"
	// WhyUnanchored is a run of this agent chain.log has no line for: it is live, was lost with its launcher, or its
	// anchor write failed. Until tego gc closes it nothing says what it forgot.
	WhyUnanchored = "run-unanchored"
	// WhyLastRun is the agent's newest run being unreadable, not ended, or not matching its chain.log line.
	WhyLastRun = "last-run-unproven"
	// WhyNoSummary is the agent's newest run having kept no summary: its contract did not set ask.remember, it ran
	// as root, or it was written by a build without it.
	WhyNoSummary = "last-run-no-summary"
	// WhyInvalid is a summary that does not validate: it is refused whole, never entry by entry.
	WhyInvalid = "summary-invalid"
	// WhyOrder is the order of the agent's runs in chain.log that cannot be proved to be the order they ended in: a line that
	// came again, a run of the agent between the newest and the run it says it started after, or a newest run that does not
	// say which run it started after.
	WhyOrder = "last-run-order"
	// WhyBinding starts a detail that names the fact that differs: "binding: contract_hash".
	WhyBinding = "binding"
)

// Facts are what a summary must find equal in the run that reads it. Every one is compared, none is optional, and an empty
// one never matches.
type Facts struct {
	Identity        budgetwindow.Identity
	Contract        string
	Effective       string
	Commit          string
	Tier            string
	UID             uint32
	Host            string
	CommandSHA256   string
	RunCommandGrant string
	Cwd             string
}

// Request is one reading.
type Request struct {
	// Root is the ledger root and AnchorPath chain.log.
	Root       string
	AnchorPath string
	// Self is this run's id: its directory exists, and is not read.
	Self  string
	Facts Facts
	// Now and Remember bound each answer: it stands until its At plus Remember.
	Now      time.Time
	Remember time.Duration
	// Relaxed reports a rule an fs.ask_read entry that opens a built-in credential entry to asking is under. A summary
	// that holds an approval under one is refused whole: no launcher writes one.
	Relaxed func(rule string) bool
	// MaxRuns overrides MaxRuns for a test.
	MaxRuns int
}

// Result is what a reading found. Entries is empty unless Why is.
type Result struct {
	// Entries are the answers that carry, valid and not past their time.
	Entries []record.StandingEntry
	// From and Head are the run they came from and the head chain.log anchors for it.
	From, Head string
	// Why is the code, and Detail the sentence's rest, of the reason nothing carried; both are empty when answers did.
	Why, Detail string
	// Expired counts answers the summary held that were already past their time.
	Expired int
	// After is the agent's newest run in chain.log as this reading found it, which the run being started writes into its own
	// summary. It is set whatever the reading carried, and unknown only when the reading stopped before it could say.
	After Predecessor
}

// Carried reports whether any answer carries.
func (r Result) Carried() bool { return r.Why == "" }

// nothing is a Result that carries nothing, for why and a detail.
func nothing(why, format string, args ...any) Result {
	return Result{Why: why, Detail: fmt.Sprintf(format, args...)}
}

// Predecessor is what a reading found of the agent's run order at its start: the newest own run in chain.log (Run and its
// Head), or First when chain.log holds none. A run writes it into its own summary (record.StandingSummary.AfterRun), and a
// later reading holds the run to it. Known is false when the reading could not tell, and a summary then names no run.
type Predecessor struct {
	Run, Head string
	First     bool
	Known     bool
}

// Read finds the standing answers the agent's newest earlier run passes on. It never fails: a doubt of any kind is a
// Result that carries nothing, with the reason.
//
// The newest run is the agent's last line in chain.log, taken only when the order of the lines can be trusted to be the
// order the runs ended in. A line can be appended late (a sweep anchors a run whose launcher died inside Close, after runs
// that ended later) or again, and a run of the same agent that is not remembering answers can end beside another, so line
// order alone is no proof. What proves it is the summary itself: each run names, in its closing line, the run that was
// the agent's newest in chain.log when it started. The run taken is the one whose predecessor is the agent's previous line
// before it: if any own run's line lies between, or one was appended after, the chain breaks and nothing carries; a repeated line
// stops it only where it can touch the proof (repeatDoubt).
func Read(ctx context.Context, req Request) Result {
	lines, err := ledger.AnchorLines(req.AnchorPath)
	if err != nil {
		return nothing(WhyChainUnreadable, "chain.log cannot be read: %v", err)
	}
	limit := req.MaxRuns
	if limit == 0 {
		limit = MaxRuns
	}
	anchored := make(map[string]string, len(lines))
	for _, l := range lines {
		anchored[l.Run] = l.Head
	}
	newest := -1
	looked := 0
	for i := len(lines) - 1; i >= 0 && newest < 0; i-- {
		l := lines[i]
		if l.Run == req.Self {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nothing(WhyLaterRun, "the reading was cancelled: %v", err)
		}
		own, err := ownedBy(filepath.Join(req.Root, l.Run), req.Facts.Identity)
		switch {
		case err != nil:
			return nothing(WhyLaterRun, "%s: %v", l.Run, err)
		case own:
			newest = i
		case looked+1 > limit:
			return nothing(WhyTooManyRuns, "more than %d runs after the agent's newest in chain.log", limit)
		default:
			looked++
		}
	}
	after := Predecessor{First: true, Known: true}
	if newest >= 0 {
		after = Predecessor{Run: lines[newest].Run, Head: lines[newest].Head, Known: true}
	}
	res := Result{}
	if u := unanchoredOwn(ctx, req, anchored, limit-looked); u != nil {
		res = *u
	} else if newest < 0 {
		res = nothing(WhyFirstRun, "no earlier run of this agent in chain.log")
	} else {
		res = readSummary(ctx, req, lines, newest, &looked, limit)
	}
	res.After = after
	return res
}

// errNoLine is ownedBy's error for a run directory whose events file holds no complete line.
var errNoLine = errors.New("it holds no complete line")

// ownedBy reports whether the run in dir is the agent's: its first line is a run_start naming this identity. A directory
// that cannot be opened or whose first line is missing, cut or not a run_start is an error, never "another agent's".
func ownedBy(dir string, want budgetwindow.Identity) (bool, error) {
	r, err := ledger.OpenReader(dir)
	if err != nil {
		return false, fmt.Errorf("its record cannot be opened: %w", err)
	}
	defer func() { _ = r.Close() }()
	for line, lerr := range r.Lines() {
		if lerr != nil {
			return false, fmt.Errorf("its first line cannot be read: %w", lerr)
		}
		ev, derr := record.Decode(line)
		if derr != nil || ev.Kind != record.KindRunStart {
			return false, errors.New("its first line is not a run_start")
		}
		var p record.RunStartPayload
		if err := ev.DecodePayload(&p); err != nil {
			return false, fmt.Errorf("its run_start does not read: %w", err)
		}
		id, ok := budgetwindow.IdentityOf(p.ContractSource)
		return ok && id == want, nil
	}
	return false, errNoLine
}

// unanchoredOwn looks for a run of this agent that chain.log has no line for. A directory with no complete first line
// (a run starting now, or one cut short, of any agent) names no agent and stops the search: it may be this agent's, with an
// answer taken back in it that was never written down. budget is how many directories may still be looked at.
func unanchoredOwn(ctx context.Context, req Request, anchored map[string]string, budget int) *Result {
	ents, err := os.ReadDir(req.Root)
	if err != nil {
		res := nothing(WhyLaterRun, "the ledger root cannot be listed: %v", err)
		return &res
	}
	for _, e := range ents {
		id := e.Name()
		if !e.IsDir() || !ledger.IsRunID(id) || id == req.Self {
			continue
		}
		if _, ok := anchored[id]; ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			res := nothing(WhyUnanchored, "the reading was cancelled: %v", err)
			return &res
		}
		if budget--; budget < 0 {
			res := nothing(WhyTooManyRuns, "more than %d runs to look at", req.MaxRuns)
			return &res
		}
		own, err := ownedBy(filepath.Join(req.Root, id), req.Facts.Identity)
		switch {
		case errors.Is(err, errNoLine) || errors.Is(err, fs.ErrNotExist):
			// A directory with no first line names no agent, and nothing can say it is not this agent's: after a power loss
			// the young run's record can be empty or missing whole, with a forget or a refusal in it that was never written
			// down. It is a run that may be this agent's and has no proven summary, so the search stops. (A run that starts
			// as this reads is the same doubt, for a moment.)
			res := nothing(WhyLaterRun, "%s holds no record that names an agent: a run starting now, or one cut short", id)
			return &res
		case err != nil:
			res := nothing(WhyLaterRun, "%s: %v", id, err)
			return &res
		case own:
			res := nothing(WhyUnanchored, "%s is a run of this agent chain.log has no line for: it is running, was lost with its launcher, or its anchor was not written; tego gc closes it", id)
			return &res
		}
	}
	return nil
}

// readSummary proves the newest run's closing line against chain.log and takes what it passes on.
func readSummary(ctx context.Context, req Request, lines []ledger.AnchorLine, at int, looked *int, limit int) Result {
	newest := lines[at]
	r, err := ledger.OpenReader(filepath.Join(req.Root, newest.Run))
	if err != nil {
		return nothing(WhyLastRun, "%s cannot be opened: %v", newest.Run, err)
	}
	defer func() { _ = r.Close() }()
	var end *record.Event
	for ent, berr := range r.Backward() {
		if berr != nil || ent.Event == nil || ent.Event.Kind != record.KindRunEnd {
			return nothing(WhyLastRun, "%s does not end with its run_end", newest.Run)
		}
		id, verr := record.VerifyLine(ent.Line)
		if verr != nil || id != newest.Head {
			return nothing(WhyLastRun, "%s: its closing line is not the one chain.log anchors", newest.Run)
		}
		end = ent.Event
		break
	}
	if end == nil {
		return nothing(WhyLastRun, "%s holds no closing line", newest.Run)
	}
	var p record.RunEndPayload
	if err := end.DecodePayload(&p); err != nil {
		return nothing(WhyInvalid, "%s: run_end does not read: %v", newest.Run, err)
	}
	if p.Standing == nil {
		return nothing(WhyNoSummary, "%s kept no standing answers (its contract did not set ask.remember, or it ran as root)", newest.Run)
	}
	if res := inOrder(ctx, req, lines, at, *p.Standing, looked, limit); res != nil {
		return *res
	}
	if res := repeatDoubt(req, lines, *p.Standing); res != nil {
		return *res
	}
	if why := differs(*p.Standing, req.Facts); why != "" {
		return nothing(WhyBinding, "%s changed since %s", why, newest.Run)
	}
	entries, expired, err := admit(*p.Standing, req)
	if err != nil {
		return nothing(WhyInvalid, "%s: %v", newest.Run, err)
	}
	return Result{Entries: entries, From: newest.Run, Head: newest.Head, Expired: expired}
}

// inOrder holds the newest run to the run it says it started after: that run must be the agent's line just before it in
// chain.log, with the head it named, or, when it says it started first, no run of the agent may lie before it. A line of
// the agent between them (a sibling that ended while this run lived, or a run whose line a sweep appended late), a line
// that is not there, a directory that cannot be read, or a summary that names nothing is a doubt, and nothing carries. nil is
// the chain holding.
func inOrder(ctx context.Context, req Request, lines []ledger.AnchorLine, at int, s record.StandingSummary, looked *int, limit int) *Result {
	if s.AfterRun == "" && !s.AfterFirst {
		r := nothing(WhyOrder, "%s does not say which run it started after", lines[at].Run)
		return &r
	}
	for j := at - 1; j >= 0; j-- {
		if err := ctx.Err(); err != nil {
			r := nothing(WhyLaterRun, "the reading was cancelled: %v", err)
			return &r
		}
		if s.AfterRun != "" && lines[j].Run == s.AfterRun {
			if lines[j].Head != s.AfterHead {
				r := nothing(WhyOrder, "%s names %s with a head chain.log does not hold", lines[at].Run, s.AfterRun)
				return &r
			}
			return nil
		}
		if *looked++; *looked > limit {
			r := nothing(WhyTooManyRuns, "more than %d runs to look at", limit)
			return &r
		}
		own, err := ownedBy(filepath.Join(req.Root, lines[j].Run), req.Facts.Identity)
		switch {
		case err != nil:
			r := nothing(WhyLaterRun, "%s: %v", lines[j].Run, err)
			return &r
		case own:
			r := nothing(WhyOrder, "%s, a run of this agent, lies in chain.log between %s and the run it started after", lines[j].Run, lines[at].Run)
			return &r
		}
	}
	if s.AfterRun != "" {
		r := nothing(WhyOrder, "%s started after %s, which chain.log does not hold before it", lines[at].Run, s.AfterRun)
		return &r
	}
	return nil
}

// repeatDoubt is a doubt about a line that came more than once. A repeat can only matter where it can touch the proof: a
// repeated line whose last place lies before the line of the run the newest says it started after cannot change which run
// is the agent's newest ended run, and is ignored, whoever's run it names and whether or not its directory is still there.
// From that line on (the whole file when the newest says it started first), a repeat of a run of this agent, or of a run whose
// directory cannot be read and so is not known to be another agent's, is a doubt, and nothing carries. nil is no doubt.
func repeatDoubt(req Request, lines []ledger.AnchorLine, s record.StandingSummary) *Result {
	start := 0
	if s.AfterRun != "" {
		for _, l := range lines {
			if l.Run == s.AfterRun {
				start = l.At
			}
		}
	}
	for _, l := range lines {
		if !l.Repeated || l.LastAt < start || l.Run == req.Self {
			continue
		}
		if own, err := ownedBy(filepath.Join(req.Root, l.Run), req.Facts.Identity); err != nil || own {
			r := nothing(WhyOrder, "chain.log holds the line of %s more than once, after the line of the run the newest one followed", l.Run)
			return &r
		}
	}
	return nil
}

// differs names the first fact of s that is not f's, or "". An empty fact on either side differs.
func differs(s record.StandingSummary, f Facts) string {
	for _, c := range [...]struct {
		name      string
		got, want string
	}{
		{"identity", s.Identity, string(f.Identity)},
		{"contract", s.Contract, f.Contract},
		{"effective", s.Effective, f.Effective},
		{"commit", s.Commit, f.Commit},
		{"tier", s.Tier, f.Tier},
		{"host", s.Host, f.Host},
		{"command", s.CommandSHA256, f.CommandSHA256},
		{"cwd", s.Cwd, f.Cwd},
	} {
		if c.got == "" || c.want == "" || c.got != c.want {
			return c.name
		}
	}
	switch {
	case s.KeyV != record.StandingKeyVersion:
		return "key_v"
	case s.UID != f.UID:
		return "uid"
	case s.RunCommandGrant != f.RunCommandGrant:
		return "run_command_grant"
	}
	return ""
}

// admit validates the whole summary and returns the entries still in time. One entry that would not have been admitted
// refuses all of them.
func admit(s record.StandingSummary, req Request) (entries []record.StandingEntry, expired int, err error) {
	if len(s.Entries) > record.MaxStandingEntries {
		return nil, 0, fmt.Errorf("%d entries, more than %d", len(s.Entries), record.MaxStandingEntries)
	}
	type key struct{ op, rule, target, target2 string }
	seen := make(map[key]bool, len(s.Entries))
	for i, e := range s.Entries {
		k := key{e.Op, e.Rule, e.Target, e.Target2}
		switch {
		case record.ValidateStandingEntry(e) != nil:
			return nil, 0, fmt.Errorf("entry %d is not one a broker keeps: %w", i, record.ValidateStandingEntry(e))
		case !ask.StandingKeyOK(e.Op, e.Target2):
			return nil, 0, fmt.Errorf("entry %d is for an operation no standing answer is kept for", i)
		case seen[k]:
			return nil, 0, fmt.Errorf("entry %d repeats the key of an earlier one", i)
		case e.At.After(req.Now.Add(slack)):
			return nil, 0, fmt.Errorf("entry %d was given after this run began", i)
		case e.Approved && req.Relaxed != nil && req.Relaxed(e.Rule):
			return nil, 0, fmt.Errorf("entry %d allows a read of a built-in credential entry, which is asked once in every run", i)
		}
		seen[k] = true
	}
	for _, e := range s.Entries {
		if !req.Now.Before(e.At.Add(req.Remember)) {
			expired++
			continue
		}
		entries = append(entries, e)
	}
	return slices.Clip(entries), expired, nil
}
