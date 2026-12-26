// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/attention-span-ai/tego/internal/control/pathcheck"
	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/control/rulesview"
)

// A write of a rules file whose answer was lost (rules.LostAnswer) may have been made. No page says that it failed. The
// form that asked for it goes to a page that says what became of it, worked out in that page's own request, which has
// its own time (rules.Service.Became): a change that is there is shown as every saved change is, with its Undo; one
// that is not there is said not to be there now; and where the file or its history cannot be read, that is not known.
// The page asks again each time it is shown, and offers no second save of its own.

// LostWriteService is the rule service's lookup of a write whose answer was lost (rules.Service.Became); a Config.Rules
// or Config.Setup without it leaves what became of the write not known.
type LostWriteService interface {
	Became(ctx context.Context, w rules.LostWrite) (*rules.Outcome, error)
}

// noAnswerLine is a form's line when the answer to it was lost.
const noAnswerLine = "No answer came in time · this page shows whether it was done"

// busyDisk ends the words of a write that is not there now: its helper may still be waiting for a disk.
const busyDisk = " A busy disk can still finish the write, so look again before you "

// lostSave is a save or an undo whose answer was lost, kept for its page (Server.keep).
type lostSave struct {
	answer *rules.LostAnswer
	undo   bool
	// asked are the runs "Also apply now" was ticked for; back the page that shows the change before it is saved.
	asked []string
	back  string
}

// lostAnswer answers a save or an undo whose answer was lost, and reports whether err is one.
func (s *Server) lostAnswer(w http.ResponseWriter, r *http.Request, err error, l lostSave) bool {
	if !errors.As(err, &l.answer) {
		return false
	}
	dest := lostSavePage(l.answer.Write.Ref, s.keep(l))
	s.redirectBack(w, r, dest, flash{Text: noAnswerLine, Go: dest})
	return true
}

// lostSavePage is the Saved page of the lost write kept under id; ref is "" for one that named no contract.
func lostSavePage(ref, id string) string {
	q := url.Values{"id": {id}}
	if ref != "" {
		q.Set("c", ref)
	}
	return "/rules/change/saved?" + q.Encode()
}

// becameOf asks svc what became of the lost write w.
func becameOf(ctx context.Context, svc any, w rules.LostWrite) (*rules.Outcome, error) {
	b, ok := svc.(LostWriteService)
	if !ok {
		return nil, errors.New("this dashboard cannot look it up")
	}
	return b.Became(ctx, w)
}

// notKnown is the words of a lost write that cannot be looked for now.
func notKnown(err error) string {
	why := pathcheck.Words(err)
	if why == "" {
		why = plainErr(err)
	}
	return "Not known: no answer came in time, and the contract file or its history cannot be read now (" + why + ")."
}

// lostSaved is the Saved page of the lost write l, kept under id, by what became of it now.
func (s *Server) lostSaved(ctx context.Context, l lostSave, id string) savedData {
	lost := l.answer
	d := savedData{Ref: lost.Write.Ref, LostBack: l.back, LostAt: lostSavePage(lost.Write.Ref, id)}
	if lost.Plan != nil {
		d.Contract, d.Agent = lost.Plan.Contract, lost.Plan.Agent
	}
	o, err := becameOf(ctx, s.cfg.Rules, lost.Write)
	if err != nil {
		d.Lost = notKnown(err)
		return d
	}
	d.Ref, d.Contract, d.Agent = o.Ref, o.Contract, o.Agent
	switch {
	case !o.There && l.undo:
		d.Lost = "The contract file does not have its old text back now." + busyDisk + "undo it a second time."
		return d
	case !o.There:
		d.Lost = "The contract file does not hold the change now." + busyDisk + "save it a second time."
		return d
	}
	d.UndoID, d.CLI = o.ID, []string{"tego rules check " + shellWord(o.Contract)}
	if o.ID == "" {
		d.Warn = "its history has no line for this, so there is no Undo here"
	}
	if l.undo {
		d.Reverted = s.revertedOf(o, lost.Write)
		d.UndoLive = undoLiveLine(d.Reverted)
		return d
	}
	plan := lost.Plan
	if plan == nil {
		plan = o.Plan
	}
	d.Applied = &rules.Applied{Plan: plan, ID: o.ID, Bak: o.Bak, Live: o.Live}
	d.Asked, d.UndoWords = l.asked, beforeWords(plan.Sentences)
	return d
}

// revertedOf is the lost undo w as its journal entry tells it. A lift that was begun, or asked for and not begun, stays
// Pending: not known. So does a block whose return was begun, unless its run's overlay says whether it holds it.
func (s *Server) revertedOf(o *rules.Outcome, w rules.LostWrite) *rules.Reverted {
	rv := &rules.Reverted{ID: o.ID, Of: w.Undo, Ref: o.Ref, Contract: o.Contract, Bak: o.Bak, Direction: o.Direction}
	for _, l := range o.Live {
		if l.Lift {
			rv.Lifted = append(rv.Lifted, l)
			continue
		}
		if unknown := s.settleBegun(&l); l.Pending && !l.OK && !unknown {
			l.Pending, l.Err = false, "not confirmed as put back: no answer came in time, and its run does not hold it now"
		}
		rv.Restored = append(rv.Restored, l)
	}
	for _, k := range o.Kept {
		if w.Lift && k.Mine {
			rv.Lifted = append(rv.Lifted, rules.LiveResult{Run: k.Run, Block: k.Block, Lift: true, Pending: true})
		} else {
			rv.Kept = append(rv.Kept, k)
		}
	}
	return rv
}

// lostNew fills d, a new contract whose answer was lost, by what became of it now. at is the page's own address.
func (s *Server) lostNew(ctx context.Context, d *newData, at string) {
	lost := d.answer
	d.LostAt = at
	o, err := becameOf(ctx, s.cfg.Setup, lost.Write)
	switch {
	case err != nil:
		d.Lost = notKnown(err)
	case !o.There:
		d.Lost = "The contract is not there now." + busyDisk + "save it a second time."
	default:
		p := lost.Draft
		s.written(d, &rules.Created{ID: o.ID, Ref: o.Ref, Path: o.Contract, Dir: p.Dir, Name: p.Name, Command: p.Command,
			Ignore: p.Ignore, Registry: p.Registry})
		if o.ID == "" && !p.Registry {
			d.Err = "Written, but its history has no line for this."
		}
		return
	}
	if lost.Draft != nil {
		d.Text = rulesview.RedactEnvText(string(lost.Draft.Text))
	}
}
