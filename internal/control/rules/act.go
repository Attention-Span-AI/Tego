// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/check/inforce"
	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// Scope is what a rule from one event names: a read or written file's folder level (0 the file, 1 its folder, n an
// ancestor, up to the run's working directory or home), the program's command instead of the whole program, or the
// destination's whole host instead of its host:port.
type Scope struct {
	Level   int
	Command bool
	Host    bool
}

// Choice is one action at one scope, possible (OK, with its Effect and Direction) or not (Why).
type Choice struct {
	Action string // block | ask | allow
	Scope  Scope
	OK     bool
	Why    string
	Effect string
	// Direction is narrows, widens or mixed: which way the choice moves what the next run may do.
	Direction string
}

// ActPlan is what the event details page's "Act on this" panel shows for one line and, when an action is picked,
// its change.
type ActPlan struct {
	Contract string
	Kind     string // read | write | exec | net
	Verb     string
	What     string
	Refused  bool
	// Err says why no rule can be made from the line (a run_start, a model call); the panel then offers nothing.
	Err string
	// Base is the sha256 of the contract text the plan was made on: the preview renders it and the confirm carries
	// it back, so the write lands only on the text the person looked at .
	Base string
	// Levels is a read or write's breadcrumb: Levels[i] is the path Scope.Level i names.
	Levels []string
	// EntryScope is the scope of the ask entry that decided the line (rule.EntryLevel), where "Never allow" opens so
	// the block moves that entry; nil when no ask entry decided it.
	EntryScope *Scope
	// Program is an exec's program path; Command its command entry ("git push"), "" when the run names none.
	Program, Command string
	// Dest is a connection's destination and Host its host, "" for a unix socket.
	Dest, Host string
	// Choices are every action at every scope the event's kind has.
	Choices []Choice
	// The picked action's change; empty when none is picked or PickErr says why it cannot be made.
	Action                string
	Scope                 Scope
	Summary, Effect, Diff string
	// Direction is the picked change's: narrows, widens or mixed, from the compiled comparison of the contract before and
	// after (a Choice's own Direction is only the action's: a block narrows, an allow widens).
	Direction string
	// Review lists what the picked change newly allows and the families whose change Tego cannot order, which the
	// confirmation of a change that is not a narrowing names.
	Review []string
	// Sentences are the picked change in words, before and after (rule.Result.Sentences); empty for a change of a
	// list the words do not cover (a command entry), where Effect says it.
	Sentences []Sentence
	// Cwd and Home are the run's working directory and the invoking user's home, for display only: the page writes
	// paths under them short ("./a/b", "~/x").
	Cwd, Home string
	// Ack is the acknowledgement of the picked change (ack.go): the confirm of a change that is not a narrowing
	// carries it back, and a write whose plan computes another writes nothing.
	Ack string
	// NewBase is the sha256 of the text a Saved change wrote: Undo carries it, so it undoes only that text.
	NewBase string
	// UndoAck is the acknowledgement of the Undo of a Saved change (Revert), which its form carries when undoing is
	// not a narrowing.
	UndoAck string
	// Now are the live blocks "Also apply now" can place for the picked change on running runs of the contract.
	Now []NowOption
	// Unresolved are the host names the picked change adds to net.allow or net.ask that did not resolve here
	// (hosts.go): a warning, never a refusal. A preview looks them up; a confirm does not.
	Unresolved []UnresolvedHost
	// Saved is set when the change was written: ID is its journal entry, Bak the old file, Live what "also apply
	// now" did.
	Saved   bool
	ID, Bak string
	Live    []LiveResult
	PickErr string
	// Nothing is set when PickErr says the contract already does what was picked (not a failure); Stale when the
	// confirm's base is not what the file holds (it changed since the preview); NeedsAck when a change that is not a
	// narrowing was confirmed without the acknowledgement (ErrNeedsAck), so nothing was written; AckMismatch, with
	// NeedsAck, when an acknowledgement was posted but made for another change (ErrAckMismatch: the dashboard
	// restarted, or the day's dated comment changed the text, between the preview and the confirm).
	Nothing, Stale, NeedsAck, AckMismatch bool
}

// ActReq is one "Act on this": line Seq of Run, an action at a scope and, with Write, the confirm.
type ActReq struct {
	Run    string
	Seq    uint64
	Action string // "" lists the choices only
	Scope  Scope
	// Write confirms the picked change. Base must be the ActPlan.Base the preview showed: a write on any other text
	// is refused as stale.
	Write bool
	Base  string
	// AlsoNow are the runs to place the change's live blocks on (ActPlan.Now), each a running run of the contract.
	AlsoNow []string
	// Ack is the person's acknowledgement of a change that is not a narrowing: the ActPlan.Ack the preview showed,
	// posted by the event page's required checkbox naming the After sentence. A Write of such a change whose plan
	// computes another Ack (none, or one made for another change) writes nothing (ActPlan.NeedsAck), as ApplyChange,
	// ApplyRaw and Revert refuse one.
	Ack string
	// Hint, when set, is where the dashboard's read model saw line Seq start in the run's events file: a view (no
	// Write) reads run_start and that one line (rulefile.FindAt, which checks the hint and falls back to the scan)
	// instead of every line before it. A Write ignores it and reads the line as it always has (rulefile.FindIn).
	Hint *LineHint
}

// LineHint is where a line starts in its run's events file, and the file as the reader saw it (rulefile.Hint).
type LineHint = rulefile.Hint

// ActOn reads line r.Seq of r.Run, every action at every scope for it and, with r.Action set, the change at r.Scope;
// with r.Write it writes it on r.Base, as tego rule does (the compiler's last word in the run's context, a .bak, a
// dated comment, a journal line), then places the live blocks of r.AlsoNow. A write that is not a narrowing wants
// r.Ack, the plan's own Ack; without it the plan comes back with NeedsAck and PickErr (ErrNeedsAck's words) and
// nothing is written.
func (s *Service) ActOn(ctx context.Context, r ActReq) (*ActPlan, error) {
	if s.remote() {
		return remoteService[*ActPlan](s, ctx, "ActOn", struct{ R ActReq }{r})
	}
	hint := r.Hint
	if r.Write {
		hint = nil // the write's authority re-reads the line from the start, as tego rule does
	}
	found, cc, err := s.found(r.Run, r.Seq, hint)
	if err != nil {
		return nil, err
	}
	a := &actRun{s: s, ctx: ctx, r: r, found: found, cc: cc, date: s.date()}
	return a.plan()
}

// actRun is one ActOn: the line found, its run's compile context, and the plan being built.
type actRun struct {
	s     *Service
	ctx   context.Context
	r     ActReq
	found *rulefile.Found
	cc    CheckContext
	date  string
	p     *ActPlan
	t     rule.Target
	cwd   string
}

// request is the change of action at scope sc on the line found; check, when set, is the compiler's last word on it.
func (a *actRun) request(act rule.Action, sc Scope, check func([]byte) error) rule.Request {
	q := a.found.Request(act, false, a.s.Home, a.date, check)
	q.Level, q.Command, q.HostOnly = sc.Level, sc.Command, sc.Host
	return q
}

// plan lists the choices the line offers and, when an action is picked, the change it makes and, on a confirmed write,
// writes it.
func (a *actRun) plan() (*ActPlan, error) {
	s, found, r := a.s, a.found, a.r
	a.p = &ActPlan{Contract: found.Contract, Base: found.Base()}
	p := a.p
	t, err := rule.TargetOf(found.Event)
	a.t = t
	p.Kind, p.Verb, p.What, p.Refused = string(t.Kind), t.Verb(), t.What(), t.Refused
	if err != nil {
		p.Err = err.Error()
		return p, nil
	}
	a.cwd = found.Cwd
	if a.cwd == "" {
		a.cwd = filepath.Dir(found.Contract)
	}
	p.Cwd, p.Home = a.cwd, s.Home
	a.offerChoices(a.scopes())
	if r.Action == "" {
		return p, nil
	}
	p.Action, p.Scope = r.Action, r.Scope
	return a.pick()
}

// scopes are the scopes the line's target can be acted on at, and fills in what the page shows of them.
func (a *actRun) scopes() []Scope {
	t, p := a.t, a.p
	var scopes []Scope
	switch t.Kind {
	case rule.KindRead, rule.KindWrite:
		p.Levels = rule.Ancestors(t.Path, a.cwd, a.s.Home)
		for i := range p.Levels {
			scopes = append(scopes, Scope{Level: i})
		}
		if l := rule.EntryLevel(t, a.cwd, a.s.Home); l >= 0 {
			p.EntryScope = &Scope{Level: l}
		}
	case rule.KindExec:
		p.Program = t.Path
		p.Command = rule.CommandEntry(t)
		scopes = []Scope{{}, {Command: true}}
	case rule.KindNet:
		p.Dest, p.Host = t.Dest, rule.HostOf(t.Dest)
		scopes = []Scope{{}, {Host: true}}
	}
	return scopes
}

// offerChoices adds to the plan what each action at each scope would do. A socket a built-in refusal always refuses
// (ADR 0113) can be neither allowed nor asked about: the compiler refuses the entry as a contradiction, and a choice
// that fails at the confirm is not one to offer. Only such a line pays for the compile, once per choice.
func (a *actRun) offerChoices(scopes []Scope) {
	t := a.t
	unixLine := t.Kind == rule.KindNet && strings.HasPrefix(t.Dest, "unix:")
	for _, sc := range scopes {
		for _, act := range []rule.Action{rule.Block, rule.Ask, rule.Allow} {
			var chk func([]byte) error
			if unixLine && act != rule.Block || act == rule.Block && (t.Kind == rule.KindRead || t.Kind == rule.KindWrite) {
				// A refusal of a name must be one the compiler accepts: a deny_read or deny_write entry for a name
				// that is not there yet is refused (path-missing), so the effect shown for it is not one a person
				// can have. The choice says so instead of offering it.
				chk = a.s.check(a.ctx, a.cc)
			}
			res, err := rule.Apply(a.request(act, sc, chk))
			c := Choice{Action: string(act), Scope: sc, OK: err == nil}
			if err != nil {
				c.Why = builtinWhy(err)
			} else {
				c.Effect, c.Direction = res.Effect, string(res.Direction)
			}
			a.p.Choices = append(a.p.Choices, c)
		}
	}
}

// pick plans the change the person picked: what it would do to the contract, in which direction, and whether it needs
// an acknowledgement; with r.Write it goes on to write it.
func (a *actRun) pick() (*ActPlan, error) {
	s, p, r := a.s, a.p, a.r
	pick := a.request(rule.Action(r.Action), r.Scope, s.check(a.ctx, a.cc))
	res, err := rule.Apply(pick)
	if err != nil {
		p.PickErr, p.Nothing = builtinWhy(err), errors.Is(err, rule.ErrNothing)
		return p, nil
	}
	cmp := &ChangePlan{}
	direction, ok := a.direction(pick, res, cmp)
	if !ok {
		return p, nil
	}
	p.Summary, p.Effect, p.Diff, p.Direction = res.Summary, res.Effect, res.Diff, string(direction)
	ref, newSum := actRef(r.Run, r.Seq), rulefile.Sum(res.Text)
	p.Ack = s.ack(ref, p.Base, newSum)
	p.Sentences = append(p.Sentences, sentencesOf(res.Sentences, cmp)...)
	if direction == rule.Narrows {
		p.Now = s.nowOptions(a.ctx, s.liveRunsOf(a.found.Contract), res.Changes, a.cwd, s.restOf(res.Text, a.cwd))
	}
	if !r.Write {
		p.Unresolved = s.unresolved(a.ctx, res.Changes)
		return p, nil
	}
	return a.write(res, direction, ref, newSum)
}

// direction is the picked change's direction, the compiled comparison's, as the Change rules form's is; the action's
// own word (a block narrows, an allow widens) stays only on the menu of choices and where a test compiler is set. ok is
// false when the plan says why nothing is proposed.
func (a *actRun) direction(pick rule.Request, res *rule.Result, cmp *ChangePlan) (direction rule.Direction, ok bool) {
	s, p := a.s, a.p
	var cmpErr error
	cmp.NewlyAllows, cmpErr = s.newlyAllows(a.ctx, a.cc, pick.Contract, res.Text, cmp)
	direction, review := res.Direction, false
	switch {
	case cmpErr != nil:
		p.PickErr = "Tego could not compare what the contract allows before and after this change, so it proposes nothing: " + cmpErr.Error()
		return direction, false
	case cmp.compared:
		direction, _ = compiledDirection(cmp.rows)
		review = len(cmp.NewlyAllows) > 0 || len(cmp.ComparisonReview) > 0
		p.Review = append(slices.Clone(cmp.NewlyAllows), cmp.ComparisonReview...)
	case cmp.repair:
		direction, review = rule.Mixed, true
	case s.testCompiler():
	default:
		p.PickErr = "Tego could not compare what the contract allows before and after this change, so it proposes nothing"
		return direction, false
	}
	if direction == rule.Narrows && review {
		direction = rule.Mixed
	}
	return direction, true
}

// write is the confirm: it writes the picked change on the base the preview showed, then places the live blocks the
// person asked for.
func (a *actRun) write(res *rule.Result, direction rule.Direction, ref, newSum string) (*ActPlan, error) {
	s, p, r, found := a.s, a.p, a.r, a.found
	if r.Base == "" || r.Base != p.Base {
		p.PickErr, p.Stale = "the contract changed since you looked (or the confirm carried no base): nothing was written; "+
			"look at the change again", true
		return p, nil
	}
	if direction != rule.Narrows && !s.ackOK(r.Ack, ref, p.Base, newSum) {
		err := ackErr(r.Ack)
		p.PickErr, p.NeedsAck, p.AckMismatch = "nothing was written: "+err.Error(), true, errors.Is(err, ErrAckMismatch)
		return p, nil
	}
	e, err := s.writer().Replace(a.ctx, found.Contract, r.Base, res.Text, rulefile.Change{Via: Via, Run: found.Run,
		Line: found.Event.Seq, Summary: res.Summary, Sentences: sentenceLines(p.Sentences), Direction: string(direction)})
	if e != nil {
		p.ID, p.Bak, p.NewBase = e.ID, e.Bak, e.NewSHA256
	}
	if errors.Is(err, rulefile.ErrJournal) {
		p.ID = "" // written, not journaled: no journal line holds the ID, so the page offers the .bak and no Undo
	}
	if p.ID != "" && p.NewBase != "" {
		p.UndoAck = s.ack(revertRef(p.ID), p.NewBase, r.Base) // the Undo writes back the text the change was made on
	}
	if err != nil && !errors.Is(err, rulefile.ErrJournal) {
		p.PickErr, p.Stale = err.Error(), errors.Is(err, rulefile.ErrStale)
		return p, nil
	}
	p.Saved = true
	if err != nil {
		p.PickErr = err.Error() // written, not journaled: the page says so and where the old text is
	}
	if len(r.AlsoNow) > 0 {
		var warn string
		p.Live, warn = s.placeJournaled(a.ctx, p.ID, p.Now, r.AlsoNow)
		if warn != "" && p.PickErr == "" {
			p.PickErr = warn
		} else if warn != "" {
			p.PickErr += "; " + warn
		}
	}
	return p, nil
}

// builtinWhy is err in words for the page. A change the compiler refuses as the contradiction of an entry a built-in
// refusal always refuses ([contradiction] naming builtin.host_ipc or builtin.tego_surface, ADR 0113) is said
// as what it is, with the label the pages give that refusal (inforce.Words: "Host IPC refused", "Tego control
// refused"), not as the compiler's sentence about an entry the person did not write; any other error is its own text.
func builtinWhy(err error) string {
	msg := err.Error()
	if strings.Contains(msg, "["+agent.CodePathMissing+"]") {
		return missingNameWhy(msg)
	}
	if !strings.Contains(msg, "["+agent.CodeContradiction+"]") { // the compile error reaches here as text (nextrun.DiagError)
		return msg
	}
	for _, id := range []string{agent.BuiltinHostIPC, agent.BuiltinTegoSurface} {
		if strings.Contains(msg, "refused by "+id+" in every enforcing run") {
			return "Built in (" + inforce.Words(id) + "): this socket is refused in every run, so no contract line can allow it or ask about it"
		}
	}
	return err.Error()
}

// liveRunsOf is the running runs, newest first, whose contract_source is the contract at path.
func (s *Service) liveRunsOf(path string) []string {
	sts, err := s.starts()
	if err != nil {
		return nil
	}
	want := resolvedPath(filepath.Clean(path))
	var out []string
	for _, st := range sts {
		if st.Contract != "" && st.Resolved == want && s.isLive(filepath.Join(s.Ledger, st.Run)) {
			out = append(out, st.Run)
		}
	}
	return out
}

// missingNameWhy is the compiler's path-missing refusal of a rule for a name that is not there, in words that say what
// the person can do: a refusal names something that exists when the run starts, so for a name that does not yet it
// can only name the folder that holds it.
func missingNameWhy(msg string) string {
	name := ""
	if i := strings.Index(msg, "\": "); i >= 0 {
		rest := msg[i+3:]
		if j := strings.Index(rest, " does not exist"); j >= 0 {
			name = rest[:j]
		}
	}
	if name == "" {
		name = "this name"
	}
	return name + " does not exist yet, and Tego can refuse only a name that is there when the run starts. " +
		"Name the folder that holds it, or leave it asking."
}
