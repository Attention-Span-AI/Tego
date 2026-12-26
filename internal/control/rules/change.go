// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// The errors ApplyChange, ApplyRaw and Revert refuse with; nothing is written for any of them.
var (
	// ErrStale is a confirm whose base is not what the contract holds: it changed since the person looked.
	ErrStale = errors.New("the contract changed since you looked")
	// ErrNeedsAck is a change that is not a narrowing (it widens, is mixed, or is a free edit) confirmed without the
	// acknowledgement the page asks for.
	ErrNeedsAck = errors.New("this change lets the next run do more: confirm it with the acknowledgement")
	// ErrRefused is a change the core or the compiler refuses, or one that changes nothing.
	ErrRefused = errors.New("refused")
	// ErrNotCompiled is the text a revert would put back, which the compiler no longer accepts. It is returned inside
	// ErrRefused: nothing was written.
	ErrNotCompiled = errors.New("the older text no longer compiles")
	// ErrNotWritable is a contract of the set that fails a write guard (rulefile.Check says why).
	ErrNotWritable = errors.New("the dashboard may not change this contract")
)

// Edit is one entry added to or removed from one list of a contract, or "never" for an ask entry (rule.Edit).
type Edit struct {
	Op    string // add | remove | never
	Key   string // fs.write, fs.deny_read, fs.ask_read, fs.ask, fs.deny_write, exec.allow, net.allow, net.ask
	Entry string
}

// EditKeys is the lists an Edit may change, in the order a form offers them.
func EditKeys() []string { return rule.EditKeys() }

// MaxEntry is the longest entry an Edit adds, in bytes (rule.MaxEntry).
const MaxEntry = rule.MaxEntry

// MaxEdits is the most edits one ChangeReq may hold, all written or none (rule.MaxEdits).
const MaxEdits = rule.MaxEdits

// Sentence is one change in words: what the next run did before and does after, and which way that moves.
type Sentence struct {
	Before, After string
	Direction     string
	// key is the list the sentence is about, for the tests that hold each sentence to its own family.
	key string
	// Note says in one clause why the words are the file's own reading and not the compiled rules' ("" when they are the
	// compiled rules').
	Note string
}

// ChangeReq is one change of one contract of the set (Contracts), named by its Ref.
type ChangeReq struct {
	// Session is supplied by the authenticated handler.
	Session string
	// PreviewOnly renders a read-only plan without minting or retaining a review.
	// The authenticated handler sets it when the peer cannot Save.
	PreviewOnly bool
	Ref         string
	// Base is the sha256 of the text the person looked at (ContractRef.Base, ChangePlan.Base).
	Base  string
	Edits []Edit
	// AlsoNow are the running runs to place the change's live blocks on (ChangePlan.Now).
	AlsoNow []string
	// Ack is the person's acknowledgement of a change that is not a narrowing: the ChangePlan.Ack of the preview
	// they confirmed (ack.go).
	Ack string
}

// ChangePlan is a change planned and not written: the preview.
type ChangePlan struct {
	// ReviewID names this save-eligible Preview alone; PreviewOnly leaves it empty.
	ReviewID     string
	dependencies string
	sources      string
	old          []byte
	directory    registry.DirectoryIdentity
	// beforeRecorded says the compared "before" is a run's recorded copy (draftcompile.Request.BeforeRecorded).
	beforeRecorded bool

	// probe is a refusal to read back from the compiled table (ActOn's "never allow"), and probed, probeHeld and probeBy
	// what the compile found (draftcompile.Result); a test compiler returns no table, so nothing is probed.
	probe             *draftcompile.Probe
	probed, probeHeld bool
	probeBy           string

	// NewlyAllows is computed by the exhaustive compiled-family comparison in pkg/spec/agentdiff.
	NewlyAllows      []string
	ComparisonReview []string
	Compiled         string
	// Notes are the notes and warnings the compile gave for the changed contract, as `tego rules check` prints them.
	Notes []string
	// Families is every compiled family the change moved, in words (FamilyChange): the structured preview's sentences
	// cover the lists the edit form changes, and this covers every rule family the comparison orders, so no family
	// the change moves goes unsaid. A whole-text edit has no other sentence.
	Families []FamilyChange

	Ref      string
	Contract string // the path, for display
	Agent    string
	// Base is the sha256 of the text the plan was made on, which the confirm carries back.
	Base string
	// Stale says the request's base was not that text: the plan is on the text now, and the page says it changed.
	Stale bool
	// Raw marks a free edit (PlanRaw): the full new text, which cannot be classified.
	Raw   bool
	Edits []Edit
	// Diff is the file's line diff, removed lines first; Sentences the change in words.
	Diff      string
	Sentences []Sentence
	// Summary is the change in one line, as the journal records it.
	Summary string
	// Direction is narrows, widens or mixed; Why what decided it. NeedsAck is every direction but narrows.
	Direction string
	Why       string
	NeedsAck  bool
	// JournalWord is the word the journal gets for the change: Direction, but mixed for a widening in which a family
	// also gives an entry up. No gate reads it: an undo's direction is computed from its two texts (compareUndo).
	JournalWord string
	// Ack is the acknowledgement of this exact change (ack.go), set for a save-eligible plan: the confirm of one
	// that needs it carries it back.
	Ack string
	// Now are the live blocks "Also apply now" offers on running runs of the contract (narrowings only).
	Now []NowOption
	// Err is why the change cannot be made (empty when it can); Nothing marks "the contract already says so".
	Err     string
	Nothing bool
	// EnvRefused marks a free edit refused because its text changes env.set values (PlanRaw).
	EnvRefused bool
	// Unresolved are the host names the change adds to net.allow or net.ask that did not resolve here (hosts.go): a
	// warning, never a refusal. PlanChange and PlanRaw look them up; a write does not.
	Unresolved []UnresolvedHost

	// rows are the compiled families ordered before and after (agentdiff.Compare); compared says they were computed,
	// repair that the old text did not compile and so there was nothing to compare with.
	rows     []agentdiff.Result
	compared bool
	repair   bool

	// ask is what the preview asks the helper for beside the comparison (askFacts), and facts and placeFacts what it
	// answered: the compiled verdict at each entry's places, and at the extra places asked.
	ask        factAsk
	facts      []agentdiff.EntryFact
	placeFacts []agentdiff.EntryFact
	// afterTier is the tier the helper compiled the new text for, the tier its facts are read at.
	afterTier string
	// factsUnread is why the helper left the facts out of an answer whose comparison is whole (it ran out of time reading them).
	factsUnread string

	input   []byte        // the raw editor input whose review selected these bytes
	text    []byte        // the new text, for Apply
	changes []rule.Change // the list changes, whose added hosts a preview looks up
}

// Applied is a change written.
type Applied struct {
	Plan *ChangePlan
	// ID is the journal entry; Bak the old file.
	ID, Bak string
	// Live is what "also apply now" did.
	Live []LiveResult
	// Warn says what went wrong after the write (the journal line or the live blocks' line), when something did.
	Warn string
}

// PlanChange plans req's edits on the contract req.Ref names and writes nothing: the preview of the Change rules
// form. A ref outside the set is ErrNoContract; an edit the core or the compiler refuses is the plan's Err. A host
// name the change adds that does not resolve here is the plan's Unresolved, a warning: the change can still be made.
func (s *Service) PlanChange(ctx context.Context, req ChangeReq) (*ChangePlan, error) {
	if s.remote() {
		return remoteService[*ChangePlan](s, ctx, "PlanChange", struct{ Req ChangeReq }{req})
	}

	ctx = draftcompile.WithBudget(ctx)
	c, f, err := s.writable(req.Ref)
	if err != nil {
		return nil, err
	}
	p := s.planEdits(ctx, c, f, req)
	p.Unresolved = s.unresolved(ctx, p.changes)
	if !req.PreviewOnly {
		s.keepChange(req.Session, p, nil)
	}
	return p, nil
}

// ApplyChange revalidates the acknowledged server-held proposal and writes its exact bytes. It refuses when
// req.Base is not the current text (ErrStale), when the change is not a narrowing and req.Ack is not this plan's Ack (ErrNeedsAck), and when the plan
// has an Err (ErrRefused). The write is guarded, base-checked under the contract's lock and journaled; then the live
// blocks of req.AlsoNow are placed and journaled after it.
func (s *Service) ApplyChange(ctx context.Context, req ChangeReq) (*Applied, error) {
	if s.remote() {
		return remoteWrite[*Applied](s, ctx, "ApplyChange", struct{ Req ChangeReq }{req},
			LostWrite{Ref: req.Ref, Base: req.Base, ack: req.Ack, session: req.Session})
	}

	ctx = draftcompile.WithBudget(ctx)
	c, p, err := s.savedChange(ctx, req.Session, req.Ack, req.Ref, req.Base, req.Edits, nil, false)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, c, p, req.Base, req.Ack, req.AlsoNow)
}

// writable is the contract ref names and its text, read through the guards.
func (s *Service) writable(ref string) (*contractInfo, *rulefile.File, error) {
	c, err := s.contract(ref)
	if err != nil {
		return nil, nil, err
	}
	f, err := s.readContract(c)
	return c, f, err
}

// readContract reads c's file through the guards, refused when the recorded path now resolves to another file than
// the one the run here ran: a folder symlink on it was retargeted since. The write and its journal entry would land on
// a file outside the bounded set, keyed where History and Undo never look.
func (s *Service) readContract(c *contractInfo) (*rulefile.File, error) {
	f, err := s.writer().Read(c.newest.Contract)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	if f.Path != c.newest.Resolved {
		return nil, fmt.Errorf("%w: the contract's folder now points elsewhere (%s, not %s); run it again from there",
			ErrNotWritable, f.Path, c.newest.Resolved)
	}
	return f, nil
}

func (s *Service) planEdits(ctx context.Context, c *contractInfo, f *rulefile.File, req ChangeReq) *ChangePlan {
	if s.proposalBuilt != nil {
		s.proposalBuilt("structured")
	}
	p := &ChangePlan{Ref: c.Ref, Contract: f.Path, Agent: c.Agent, Base: f.SHA256, Stale: req.Base != "" && req.Base != f.SHA256,
		Edits: req.Edits, directory: f.DirectoryIdentity}
	cc := c.context(s)
	edits := make([]rule.Edit, 0, len(req.Edits))
	for _, e := range req.Edits {
		if e.Key == "net.ask" && rule.Op(e.Op) == rule.OpAdd {
			e.Entry = rule.AskEntry(e.Entry, agent.ProtoTCP)
		}
		edits = append(edits, rule.Edit{Op: rule.Op(e.Op), Key: e.Key, Entry: e.Entry})
	}
	for _, e := range edits {
		switch e.Op {
		case rule.OpAdd, rule.OpRemove, rule.OpNever:
		default:
			p.Err = fmt.Sprintf("unknown edit %q: add, remove or never", e.Op)
			return p
		}
	}
	check, snapshot := s.editChecks(ctx, cc, f.Text)
	res, err := rule.ApplyEdits(rule.EditRequest{Contract: f.Text, ContractPath: cc.Contract, Cwd: cc.Cwd, Home: s.Home,
		Edits: edits, Date: s.date(), Via: Via, Check: check})
	if err != nil {
		p.Err, p.Nothing = err.Error(), errors.Is(err, rule.ErrNothing)
		return p
	}
	p.text, p.changes = res.Text, res.Changes
	p.ask = s.askFacts(cc, f.Text, res.Text)
	p.Diff = shownDiff(filepath.Base(cc.Contract), f.Text, res.Text, res.Diff)
	if compiled, checked := snapshot(); compiled != nil && bytes.Equal(checked, res.Text) {
		p.NewlyAllows = comparisonResult(*compiled, f.Text, p)
	} else {
		p.NewlyAllows, err = s.newlyAllows(ctx, cc, f.Text, res.Text, p)
	}
	if err != nil {
		p.Err = err.Error()
		return p
	}
	direction, ok := s.editDirection(p, res)
	if !ok {
		return p
	}
	var parts []string
	for _, ch := range res.Changes {
		parts = append(parts, ch.String())
	}
	p.Summary = strings.Join(parts, "; ")
	p.Sentences = append(p.Sentences, sentencesOf(res.Sentences, p)...)
	if direction == rule.Narrows {
		cwd := cwdOf(cc)
		p.Now = s.nowOptions(ctx, c.Live, res.Changes, cwd, s.restOf(res.Text, cwd), p.allowedAfterFor(s))
	}
	return p
}

// editChecks are the compile check ApplyEdits asks of a draft, and a way to read the compiled snapshot it last took (nil
// when the service's own compiler did not run). With the machine's compiler the rule validation and the family
// comparison consume one snapshot: recompiling each independently wastes the total budget and could pair different
// dependency reads within the same preview.
func (s *Service) editChecks(ctx context.Context, cc CheckContext, before []byte) (check func([]byte) error, snapshot func() (*draftcompile.Result, []byte)) {
	check = s.check(ctx, cc)
	var compiled *draftcompile.Result
	var checked []byte
	snapshot = func() (*draftcompile.Result, []byte) { return compiled, checked }
	if s.noRealCompiler() {
		return check, snapshot
	}
	check = func(text []byte) error {
		if compiled != nil && bytes.Equal(text, checked) {
			return nil
		}
		ask := s.askFacts(cc, before, text)
		r, err := draftcompile.Check(ctx, draftcompile.Request{Machine: s.Machine, Context: s.nextrunContext(cc), Text: text, Before: before, Compare: true,
			Entries: ask.entries, Places: ask.places, FactsWithin: s.factsWithin})
		if err != nil {
			return err
		}
		compiled, checked = &r, bytes.Clone(text)
		return nil
	}
	return check, snapshot
}

// editDirection settles the direction of an edit from the compiled comparison, which alone decides it; the file's own
// reading only words the sentences. ok is false when the plan says why nothing is proposed. A narrowing that needs
// review is mixed.
func (s *Service) editDirection(p *ChangePlan, res *rule.EditResult) (direction rule.Direction, ok bool) {
	switch {
	case p.compared:
		p.Families = familyChanges(p.rows)
		direction, p.Why = rule.CompiledDirection(p.rows)
		p.Direction = string(direction)
		if len(res.Notes) > 0 {
			p.Why += "; " + strings.Join(res.Notes, "; ")
		}
	case p.repair:
		direction = rule.Mixed
		p.Direction, p.Why = string(direction), "the previous file does not compile, so there is nothing to compare the repaired contract with"
	case s.testCompiler():
		// A test compiler returns no table, so nothing is compared and the edit is confirmed like a widening.
		direction = rule.Mixed
		p.Direction, p.Why = string(direction), "a test compiler answered, so there is no compiled comparison"
	default:
		// Fail closed: no comparison, no proposal.
		p.Err = "Tego could not compare what the contract allows before and after this change, so it proposes nothing"
		return direction, false
	}
	p.NeedsAck = direction != rule.Narrows || len(p.NewlyAllows) > 0 || len(p.ComparisonReview) > 0
	if direction == rule.Narrows && p.NeedsAck {
		direction = rule.Mixed
		p.Direction = string(direction)
		p.Why += "; the compiled comparison requires review"
	}
	p.JournalWord = string(rule.JournaledDirection(direction, p.rows))
	return direction, true
}

// apply writes the plan p on base: the guards shared by a structured and a free edit.
func (s *Service) apply(ctx context.Context, c *contractInfo, p *ChangePlan, base, ack string, alsoNow []string) (*Applied, error) {
	switch {
	case base == "" || p.Stale:
		return nil, fmt.Errorf("%w: nothing was written; look at the change again", ErrStale)
	case p.Err != "":
		return nil, fmt.Errorf("%w: %s", ErrRefused, p.Err)
	case !s.reviewOK(ack, p.reviewed()):
		if ack == "" {
			return nil, ackErr(ack)
		}
		return nil, fmt.Errorf("%w: the reviewed draft or destination changed, or the rules this contract inherits changed since you reviewed it; review the new preview", ackErr(ack))
	}
	e, err := s.boundWriter(p.directory, func() error { return s.verifySources(ctx, c.context(s), p.text, p.old, p.sources) }).Replace(ctx, c.newest.Contract, base, p.text, rulefile.Change{Via: Via, Summary: p.Summary,
		Sentences: sentenceLines(p.Sentences), Direction: p.journalWord()})
	switch {
	case errors.Is(err, rulefile.ErrStale):
		return nil, fmt.Errorf("%w: %v", ErrStale, err)
	case errors.Is(err, rulefile.ErrSame):
		return nil, fmt.Errorf("%w: %v", ErrRefused, err)
	case err != nil && !errors.Is(err, rulefile.ErrJournal):
		return nil, err
	}
	a := &Applied{Plan: p}
	if e != nil {
		a.ID, a.Bak = e.ID, e.Bak
	}
	if err != nil {
		// Written, not journaled: no journal line holds the ID, so the page offers the .bak and no Undo.
		a.ID, a.Warn = "", err.Error()
	}
	if len(alsoNow) > 0 {
		var warn string
		a.Live, warn = s.placeJournaled(ctx, a.ID, p.Now, alsoNow)
		if warn != "" && a.Warn == "" {
			a.Warn = warn
		} else if warn != "" {
			a.Warn += "; " + warn
		}
	}
	return a, nil
}

// journalWord is the word the change is journaled with: Direction where no comparison set one (a free edit).
func (p *ChangePlan) journalWord() string {
	if p.JournalWord != "" {
		return p.JournalWord
	}
	return p.Direction
}

// sentenceLines is the journal's form of sentences (rulefile.SentenceLine, which `tego rule` journals too): "before →
// after".
func sentenceLines(ss []Sentence) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, rulefile.SentenceLine(s.Before, s.After))
	}
	return out
}
