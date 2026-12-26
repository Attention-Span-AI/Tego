// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/control/pathcheck"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// A write whose answer is lost. The helper renames the new text into place, journals it and then answers, so on a busy
// disk a rules file can hold a change whose answer never came. That write is a *LostAnswer, which says neither that it
// was made nor that it was not. Became says which, in a later request with time of its own: the journal entry with the
// texts of that write is the evidence, and the file's own text where the journal has no line for it.

// ErrNoAnswer is a write that was asked for and not answered in time (pathcheck.ErrNoAnswer).
var ErrNoAnswer = pathcheck.ErrNoAnswer

// LostWrite names one write for Became: what it was to put where, and since when.
type LostWrite struct {
	// Method is the service's method that was asked.
	Method string
	// Ref is the contract's (ApplyChange, ApplyRaw); File the new contract's path (CreateNew); Undo the journal entry a
	// Revert was to undo; Act the line and the choice of an ActOn.
	Ref, File, Undo string
	Act             ActReq
	// Lift says a Revert was also to lift the live blocks its change had placed (RevertReq.Lift).
	Lift bool
	// Base and New are the sha256 of the text the write was made on and of the text it was to write. New is "" where
	// Became works it out (ActOn, Revert), and where no review was held, so that nothing could be written.
	Base, New string
	// At is when the write was asked: an older entry with the same texts is another write. Date is the day its dated
	// comment carries.
	At   time.Time
	Date string

	// ack and session name the review the write was to use.
	ack, session string
}

// LostAnswer is the error of a write that was not answered in time, in the exchange's own words. It is ErrNoAnswer.
type LostAnswer struct {
	Write LostWrite
	// Plan is the reviewed change of an ApplyChange or ApplyRaw, Draft the reviewed new contract of a CreateNew, as the
	// person saw them; nil for the others.
	Plan  *ChangePlan
	Draft *NewPlan
	err   error
}

func (e *LostAnswer) Error() string { return e.err.Error() }
func (e *LostAnswer) Unwrap() error { return e.err }

// review takes from the reviews that went to the helper the one the write was to use: its text's sum and its plan.
func (e *LostAnswer) review(sent *draftTransfer) {
	if sent == nil {
		return
	}
	var r reviewedDraft
	held, ok := sent.Entries[reviewIdentity(e.Write.ack)]
	if !ok || json.Unmarshal(held.Payload, &r) != nil || !hmac.Equal([]byte(r.Session), []byte(e.Write.session)) {
		return
	}
	e.Write.New, e.Plan, e.Draft = rulefile.Sum(r.Text), r.Change, r.New
	if r.New != nil {
		e.Write.New, e.Write.File = rulefile.Sum(r.New.Text), r.New.File
	}
}

// Outcome is what became of a write whose answer was lost.
type Outcome struct {
	// There says the write was made: the journal holds its entry, or the file holds its text.
	There bool
	// Ref, Contract and Agent are the contract's.
	Ref, Contract, Agent string
	// ID is its journal entry, "" when it is not there or the journal has no line for it (then it has no Undo); Bak the
	// old file, Direction the entry's, Live the live blocks the journal records for it.
	ID, Bak, Direction string
	Live               []LiveResult
	// Kept is, for an undo, the live blocks of the undone change that still hold and that the undo says nothing of.
	Kept []LiftOption
	// Plan is the change of an ActOn, read again from the text it was made on; nil for the others.
	Plan *ChangePlan
}

// Became says what became of the lost write w, from the contract's file and journal now. It writes nothing. An error is
// that they cannot be read, so it is not known. A write that is not there now can still land while its helper waits for
// a disk, so a page asks again each time it is shown.
func (s *Service) Became(ctx context.Context, w LostWrite) (*Outcome, error) {
	if s.remote() {
		return remoteService[*Outcome](s, ctx, "Became", struct{ W LostWrite }{w})
	}
	switch w.Method {
	case "ApplyChange", "ApplyRaw":
		c, err := s.contract(w.Ref)
		if err != nil {
			return nil, err
		}
		out, _, err := s.outcomeOf(c, w, func(e rulefile.Entry) bool { return e.Op == rulefile.OpChange && e.OldSHA256 == w.Base })
		return out, err
	case "ActOn":
		return s.actBecame(ctx, w)
	case "Revert":
		return s.revertBecame(w)
	case "CreateNew":
		return s.createBecame(ctx, w)
	}
	return nil, fmt.Errorf("%q writes no rules file", w.Method)
}

// outcomeOf looks for w in the contract c: the newest entry since w was asked that is one of its kind and wrote w.New,
// else the file's own text. A file that holds the text by an earlier entry, the last one, has it from the same change
// confirmed in another window, whose entry is then the outcome's. It returns the contract's history with it. The file is
// read before the journal, since a write renames the file first: an entry missing from the journal then was missing after
// the file was read.
func (s *Service) outcomeOf(c *contractInfo, w LostWrite, kind func(rulefile.Entry) bool) (*Outcome, []rulefile.Entry, error) {
	out := &Outcome{Ref: c.Ref, Contract: c.Path, Agent: c.Agent}
	f, unread := s.readContract(c)
	es, err := rulefile.History(s.Ledger, c.newest.Resolved)
	if err != nil {
		return nil, nil, err
	}
	if w.New == "" {
		return out, es, nil
	}
	i := slices.IndexFunc(es, func(e rulefile.Entry) bool { return kind(e) && e.NewSHA256 == w.New && !e.At.Before(w.At) })
	switch {
	case i >= 0:
		out.of(es[i])
	case unread != nil:
		return nil, nil, unread
	case f.SHA256 == w.New && len(es) > 0 && kind(es[0]) && es[0].NewSHA256 == w.New:
		out.of(es[0])
	default:
		out.There = f.SHA256 == w.New
	}
	return out, es, nil
}

// of is the outcome of a write whose journal entry is e.
func (o *Outcome) of(e rulefile.Entry) {
	o.There, o.ID, o.Bak, o.Direction = true, e.ID, e.Bak, e.Direction
	for _, l := range e.Live {
		o.Live = append(o.Live, liveResult(l))
	}
}

// actBecame is Became for a rule made from a line: the change is made again on the text it was asked on, compiled by
// nobody, for its text's sum and its words.
func (s *Service) actBecame(ctx context.Context, w LostWrite) (*Outcome, error) {
	found, cc, err := s.found(w.Act.Run, w.Act.Seq, nil)
	if err != nil {
		return nil, err
	}
	c, err := s.contractOfPath(resolvedPathContext(ctx, filepath.Clean(found.Contract)))
	if err != nil {
		return nil, err
	}
	if found.Base() != w.Base {
		if found.Text, err = rulefile.Blob(s.Ledger, w.Base); err != nil {
			return nil, fmt.Errorf("the text the change was made on cannot be read: %w", err)
		}
	}
	a := &actRun{s: s, ctx: ctx, r: w.Act, found: found, cc: cc, date: w.Date}
	res, err := rule.Apply(a.request(rule.Action(w.Act.Action), w.Act.Scope, nil))
	if err == nil { // else the write was refused as this is, and wrote nothing
		w.New = rulefile.Sum(res.Text)
	}
	out, _, err := s.outcomeOf(c, w, func(e rulefile.Entry) bool {
		return e.Op == rulefile.OpChange && e.OldSHA256 == w.Base && e.Run == w.Act.Run && e.Line == w.Act.Seq
	})
	if err != nil || !out.There {
		return out, err
	}
	out.Plan = &ChangePlan{Ref: c.Ref, Contract: c.Path, Agent: c.Agent, Base: w.Base, Diff: res.Diff, Summary: res.Summary,
		Direction: out.Direction}
	for _, sn := range res.Sentences {
		out.Plan.Sentences = append(out.Plan.Sentences, Sentence{Before: sn.Before, After: sn.After})
	}
	if len(out.Plan.Sentences) == 0 {
		out.Plan.Sentences = []Sentence{{After: "The next run will " + res.Effect}}
	}
	return out, nil
}

// revertBecame is Became for an undo: its entry names the one it undid, and the file gets that one's old text back.
func (s *Service) revertBecame(w LostWrite) (*Outcome, error) {
	undone, err := s.revertEntry(w.Undo)
	if err != nil {
		return nil, err
	}
	c, err := s.contractOfPath(undone.Contract)
	if err != nil {
		return nil, err
	}
	w.New = undone.OldSHA256
	out, es, err := s.outcomeOf(c, w, func(e rulefile.Entry) bool { return e.Op == rulefile.OpRevert && e.Reverts == w.Undo })
	if err != nil || !out.There {
		return out, err
	}
	if i := slices.IndexFunc(es, func(e rulefile.Entry) bool { return e.ID == w.Undo }); i >= 0 {
		for _, o := range s.liftable(es[i], es) {
			if !slices.ContainsFunc(out.Live, func(l LiveResult) bool { return l.Run == o.Run && l.Block == o.Block }) {
				out.Kept = append(out.Kept, o)
			}
		}
	}
	return out, nil
}

// createBecame is Became for a new contract: its create entry, else its file. The registry's entries are in no journal.
func (s *Service) createBecame(ctx context.Context, w LostWrite) (*Outcome, error) {
	out := &Outcome{Contract: w.File}
	if w.New == "" {
		return out, nil
	}
	sum, unread := fileSum(ctx, w.File)
	es, err := rulefile.History(s.Ledger, w.File)
	if err != nil {
		return nil, err
	}
	created := func(e rulefile.Entry) bool { return e.Op == rulefile.OpCreate && e.NewSHA256 == w.New }
	i := slices.IndexFunc(es, func(e rulefile.Entry) bool { return created(e) && !e.At.Before(w.At) })
	if i < 0 && unread == nil && sum == w.New && len(es) > 0 && created(es[0]) {
		i = 0 // the same contract, confirmed in another window a moment earlier
	}
	switch {
	case i >= 0:
		out.of(es[i])
		out.Ref = refOf(es[i].Contract)
	case errors.Is(unread, os.ErrNotExist):
	case unread != nil:
		return nil, unread
	default:
		out.There = sum == w.New
	}
	return out, nil
}

// fileSum is the sha256 of the regular file at path, no link followed at its last name.
func fileSum(ctx context.Context, path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // read-only
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", errors.Join(err, fmt.Errorf("%s is not a regular file that can be read", path))
	}
	b, err := config.ReadRulesFile(ctx, f, path, agent.MaxContractSize+1)
	if err != nil {
		return "", err
	}
	return rulefile.Sum(b), nil
}
