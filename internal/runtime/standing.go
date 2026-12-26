// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/runtime/askcarry"
	"github.com/attention-span-ai/tego/internal/runtime/budgetwindow"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ErrAskRemember is a run whose contract sets ask.remember and whose answers cannot be kept across the agent's restarts
// as asked, refused before run_start (ADR 0175): the contract names no agent across restarts, the machine's retention
// would remove the runs the answers are read from, or another run of the agent is live. The CLI exits 125 [ask-remember]
// with the cause and the fix.
var ErrAskRemember = errors.New("runtime: ask remember")

// standingRun is what a run with ask.remember holds of the answers across restarts: what it was started with, and the
// facts its own summary is written under.
type standingRun struct {
	remember time.Duration
	facts    askcarry.Facts
	// relaxed are the fs.ask_read rules that open a built-in credential entry to asking.
	relaxed map[string]bool
	res     askcarry.Result
	// off is why the run takes no answer and passes none on, "" when it does: it is not a start the person can refuse.
	off string
}

// The reasons a run keeps no answers although its contract asks to.
const (
	standingOffRootOnly = "the run's local approvals are root-only: no standing answer exists there"
	standingOffRoot     = "the agent runs as root: root can set the clock an answer's time is read on"
	standingOffSetuid   = "the contract sets setuid: the agent may become root, which can set the clock an answer's time is read on"
)

// hostName is the machine's name, read when a run starts; a variable so a test can change it.
var hostName = os.Hostname

// invokingUID is the account the agent runs as; a variable so a test can run as the root agent it cannot be.
var invokingUID = config.InvokingUID

// standingOffReason is why a run keeps no answers although its contract asks to, "" when it does: only root may answer
// once under the root-only approval floor, and root, or an agent that may become root, can set the clock an answer's
// time is read on.
func standingOffReason(ownerOnly bool, uid int, setuid bool) string {
	switch {
	case ownerOnly:
		return standingOffRootOnly
	case uid == 0:
		return standingOffRoot
	case setuid:
		return standingOffSetuid
	}
	return ""
}

// openStanding reads the answers the agent's newest earlier run passes on, for a contract whose ask.remember keeps them,
// and holds the agent's lock for the run. It runs after the run's ledger is open and before anything the run starts, so a
// refusal leaves no process behind. A run that cannot keep answers (root-only approvals, a root agent) is not refused: it
// starts with none, and says so.
func (r *runner) openStanding(ctx context.Context) error {
	cfg := r.rt.AskConfig
	if cfg == nil || cfg.Remember <= 0 {
		return nil
	}
	span := time.Duration(cfg.Remember)
	st := &standingRun{remember: span}
	r.standing = st
	id, ok := budgetwindow.IdentityOf(r.deps.ContractSource)
	if !ok {
		return fmt.Errorf("%w: ask.remember keeps answers across restarts of one agent, and this run's contract names none: it was not "+
			"started from a registry name or a contract file. Fix: start it with tego run --agent NAME, or from a contract file, "+
			"or remove ask.remember", ErrAskRemember)
	}
	if m := r.deps.Config; m != nil && m.Retention.Value < span && m.Retention.Value != KeepForever {
		return fmt.Errorf("%w: ask.remember is %s and the machine's retention is %s, so tego gc removes the runs the answers are read from "+
			"while they still stand. Fix: set retention to at least %s, or shorten ask.remember",
			ErrAskRemember, config.FormatDuration(span), config.FormatDuration(m.Retention.Value), config.FormatDuration(span))
	}
	uid, _ := invokingUID()
	st.off = standingOffReason(r.localAuthority.OwnerOnly(), uid, r.rt.Contract != nil && r.rt.Contract.Setuid)
	if st.off != "" {
		return nil
	}
	if r.deps.Enforce != nil && r.deps.Enforce.Tier() == backend.TierObserve {
		return fmt.Errorf("%w: ask.remember cannot protect its answers in a record-only run (tego run --observe, or a tier that holds nothing "+
			"back): the agent could reach its earlier records and plant an answer. Fix: run it held, which is the default, or remove ask.remember", ErrAskRemember)
	}
	root, err := LedgerRoot(r.deps.Config)
	if err != nil {
		return err
	}
	// The facts are checked against the record's own rules before anything is kept: a summary the record refuses would leave
	// the run with no closing line. A run that cannot record one of them keeps no answers, and says which.
	st.facts = r.standingFacts(id, uint32(uid))
	if why := factRefusal(st.facts); why != "" {
		st.off = why
		return nil
	}
	if err := r.holdAgent(root, id); err != nil {
		return askRememberErr(err)
	}
	st.relaxed = map[string]bool{}
	for _, x := range r.rt.AskReadRelaxes {
		st.relaxed[x.Rule] = true
	}
	anchorPath := r.deps.AnchorPath
	if anchorPath == "" {
		anchorPath = ledger.DefaultAnchorPath(r.dir)
	}
	st.res = askcarry.Read(ctx, askcarry.Request{Root: root, AnchorPath: anchorPath, Self: string(r.id), Facts: st.facts, Now: r.deps.Clock.Now(),
		Remember: span, Relaxed: func(rule string) bool { return st.relaxed[rule] }})
	return nil
}

// factRefusal is why the facts f cannot be written to a run's closing line, "" when they can. It names the fact, never its
// value.
func factRefusal(f askcarry.Facts) string {
	sum := summaryOf(f)
	err := record.ValidateStandingFacts(sum)
	if err == nil {
		return ""
	}
	var fe *record.FieldError
	if errors.As(err, &fe) {
		return "a fact the answers are bound to cannot be recorded: " + fe.Why
	}
	return "a fact the answers are bound to cannot be recorded"
}

// summaryOf is the summary that holds the facts f and no answer.
func summaryOf(f askcarry.Facts) record.StandingSummary {
	return record.StandingSummary{KeyV: record.StandingKeyVersion, Identity: string(f.Identity), Contract: f.Contract,
		Effective: f.Effective, Commit: f.Commit, Tier: f.Tier, UID: f.UID, Host: f.Host, CommandSHA256: f.CommandSHA256,
		RunCommandGrant: f.RunCommandGrant, Cwd: f.Cwd, Entries: []record.StandingEntry{}}
}

// askRememberErr turns the agent lock's refusals into ErrAskRemember, keeping the lock's own text.
func askRememberErr(err error) error {
	switch {
	case errors.Is(err, budgetwindow.ErrLive):
		return fmt.Errorf("%w: %w. Fix: wait for it to end, or stop it with tego session stop; two runs of one agent would each start from "+
			"the answers of the run before them, and an answer taken back in one would come back in the other", ErrAskRemember, err)
	case errors.Is(err, budgetwindow.ErrLockFile):
		return fmt.Errorf("%w: %w. No run's ledger is at fault: the agent's lock file in the ledger root, which holds nothing, cannot be opened, "+
			"usually because its mode was taken (tego restores it when a run starts, so this is a mode taken again just after, or a file of "+
			"another account's). Fix: chmod u+rw that file, or remove it", ErrAskRemember, err)
	}
	return fmt.Errorf("%w: %w", ErrAskRemember, err)
}

// standingFacts are the facts a summary is written under and read against: who the agent is, which contract, build, tier,
// user, host, program and folder the answers were given under.
func (r *runner) standingFacts(id budgetwindow.Identity, uid uint32) askcarry.Facts {
	cwd := r.deps.Cwd
	if cwd == "" {
		cwd = kernelCwd()
	}
	host, _ := hostName()
	tier := ""
	if r.deps.Enforce != nil {
		tier = string(r.deps.Enforce.Tier())
	}
	argv, _ := json.Marshal(r.cmd)
	sum := sha256.Sum256(argv)
	return askcarry.Facts{Identity: id, Contract: hex.EncodeToString(r.rt.Hash[:]), Effective: hex.EncodeToString(r.rt.EffectiveHash[:]),
		Commit: r.deps.Build.Version + " " + r.deps.Build.Commit + " " + r.deps.Build.BPFHash, Tier: tier, UID: uid, Host: host, CommandSHA256: hex.EncodeToString(sum[:]),
		RunCommandGrant: r.rt.RunCommandGrant, Cwd: cwd}
}

// askBrokerOptions adds what a run with ask.remember tells its broker: its id, how long an answer stands, and the answers
// it starts with.
func (r *runner) askBrokerOptions(opts *ask.Options) {
	opts.Run, opts.Now = string(r.id), r.deps.Clock.Now
	if st := r.standing; st != nil && st.off == "" {
		opts.Remember = st.remember
		if st.res.Carried() {
			opts.Carried = st.res.Entries
		}
	}
}

// runStartAskRemember is run_start.ask_remember: the span a run that keeps answers keeps them for, "" for every other run.
func (r *runner) runStartAskRemember() string {
	if st := r.standing; st != nil && st.off == "" {
		return st.remember.String()
	}
	return ""
}

// startedRun is what the Started hook is told of the run: its id and directory, and the answers it started with.
func (r *runner) startedRun() StartedRun {
	s := StartedRun{ID: r.id, Dir: r.dir}
	if st := r.standing; st != nil && st.off == "" && len(st.res.Entries) > 0 {
		s.Kept, s.KeptFrom, s.KeptFor = len(st.res.Entries), st.res.From, st.remember
	}
	return s
}

// emitStandingGap says, right after run_start, that this run began with the answers of the agent's earlier run, or with
// none although its contract asks to keep them, and why. A first run, which has nothing to carry, says nothing.
func (r *runner) emitStandingGap() {
	st := r.standing
	if st == nil {
		return
	}
	switch {
	case st.off != "":
		r.emitStanding(record.GapStandingNotCarried, record.StandingChange{Detail: st.off})
	case len(st.res.Entries) > 0:
		r.emitStanding(record.GapStandingCarried, record.StandingChange{Run: st.res.From, Head: st.res.Head, Count: len(st.res.Entries)})
	case st.res.Why == askcarry.WhyFirstRun:
	case !st.res.Carried():
		r.emitStanding(record.GapStandingNotCarried, record.StandingChange{Detail: plainDetail(st.res.Why + ": " + st.res.Detail)})
	case st.res.Expired > 0:
		r.emitStanding(record.GapStandingNotCarried, record.StandingChange{Detail: fmt.Sprintf("expired: the %d answers kept had all run out", st.res.Expired)})
	}
}

// plainDetail is s as a gap's detail may be written: no control character, at most record.MaxStandingText bytes.
func plainDetail(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > record.MaxStandingText {
		s = strings.ToValidUTF8(s[:record.MaxStandingText], "")
	}
	return s
}

func (r *runner) emitStanding(why string, c record.StandingChange) {
	ev := &record.Event{Kind: record.KindGap, Source: record.SourceSupervisor}
	if err := ev.SetPayload(record.GapPayload{What: record.GapEnforce, Why: why, Standing: &c}); err == nil && r.queue != nil {
		r.queue.Emit(ev)
	}
}

// emitForget writes a standing answer's forget as a gap line, synchronously, before the broker removes the answer: a
// person's act of taking one back is in the record first. Before run_start there is no record to write it to, and the
// forget is refused.
func (r *runner) emitForget(e ask.Event) error {
	if r.writer == nil || e.Forgotten == nil {
		return ask.ErrUnavailable
	}
	select {
	case <-r.started:
	default:
		return fmt.Errorf("%w: a standing answer cannot be taken back before the run has started; try again in a moment", ask.ErrUnavailable)
	}
	ev := &record.Event{V: record.Version, TS: r.deps.Clock.Now(), MonoNS: r.deps.Clock.MonoNS(), PID: os.Getpid(), TID: syscall.Gettid(), Cgroup: r.cg.ID, Source: record.SourceSupervisor, Kind: record.KindGap}
	if err := ev.SetPayload(record.GapPayload{What: record.GapEnforce, Why: record.GapStandingForgotten,
		Standing: &record.StandingChange{Entry: e.Forgotten, By: plainDetail(e.By)}}); err != nil {
		return err
	}
	if err := r.writer.RedactStage(ledger.Sink(r.writer.Append))(ev); err != nil {
		r.ledgerFailed(err)
		return err
	}
	// The line that takes an answer back is durable before the answer stops standing: a power loss must not leave the answer
	// standing in the next start's eyes.
	if err := syncLedger(r.writer); err != nil {
		r.ledgerFailed(err)
		return err
	}
	return nil
}

// syncLedger makes what the writer holds durable; a variable so a test can count the calls.
var syncLedger = func(w *ledger.Writer) error { return w.Sync() }

// keepsAnswers reports whether the run takes and passes on standing answers.
func (r *runner) keepsAnswers() bool { return r.standing != nil && r.standing.off == "" }

// standingSummary is run_end.standing: the answers that stood at the end of the run and are a person's, less those that
// must not outlive the run, with the facts a later run holds them to. nil for a run that keeps none. It is built from the
// broker's own map and never from the lines the run wrote.
func (r *runner) standingSummary() *record.StandingSummary {
	st := r.standing
	if st == nil || st.off != "" || r.askBroker == nil {
		return nil
	}
	now := r.deps.Clock.Now()
	var placed int
	if r.liveSet != nil {
		placed = r.liveSet().Placed()
	}
	base := summaryOf(st.facts)
	sum := &base
	if a := st.res.After; a.Known {
		sum.AfterRun, sum.AfterHead, sum.AfterFirst = a.Run, a.Head, a.First
	}
	var kept []record.StandingEntry
	for _, a := range r.askBroker.Standing() {
		e := a.Entry
		switch {
		case a.Kind != askproto.StandingAnswer:
			continue // an alternate is a descriptor and a timeout's refusal nobody gave: neither is a person's answer to carry
		case !now.Before(e.At.Add(st.remember)):
			sum.LeftOut.Expired++
		case e.Approved && st.relaxed[e.Rule]:
			sum.LeftOut.Credential++
		case e.Approved && placed > 0:
			sum.LeftOut.Blocked++
		default:
			kept = append(kept, e)
		}
	}
	sum.Entries = boundedEntries(sum, kept, &sum.LeftOut)
	return sum
}

// boundedEntries are the newest of kept (oldest first) that fit record.MaxStandingBytes with the rest of the summary, in
// their order; the others are counted too_large. The member stays on its line and the run_end can always be written.
func boundedEntries(sum *record.StandingSummary, kept []record.StandingEntry, left *record.StandingLeftOut) []record.StandingEntry {
	room := record.MaxStandingBytes - 4<<10 // the facts and the counts around the entries
	if b, err := json.Marshal(sum); err == nil {
		room = record.MaxStandingBytes - len(b) - 64
	}
	var out []record.StandingEntry
	for i := len(kept) - 1; i >= 0; i-- {
		b, err := json.Marshal(kept[i])
		if err != nil || len(b)+1 > room || len(out) >= record.MaxStandingEntries {
			left.TooLarge++
			continue
		}
		room -= len(b) + 1
		out = append(out, kept[i])
	}
	slices.Reverse(out)
	if out == nil {
		out = []record.StandingEntry{}
	}
	return out
}
