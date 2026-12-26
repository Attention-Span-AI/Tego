// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/pathcheck"
	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// losingService is the rule service in its real helper, whose exchange for each method in lose is lost: made says
// whether the helper did the work before its answer was lost, and refused what it then said, "" for work that was done.
type losingService struct {
	*Service
	lose    map[string]bool
	made    bool
	refused string
}

func newLosingService(t *testing.T, f *fixture) *losingService {
	t.Helper()
	machine := config.Builtin()
	machine.Home = f.s.Home
	machine.LedgerRoot.Value = f.ledger
	machine.Registry.Value = filepath.Join(f.dir, "registry")
	l := &losingService{lose: map[string]bool{}, made: true}
	l.Service = &Service{Ledger: f.ledger, Home: f.s.Home, Machine: machine, PATH: "/usr/bin:/bin"}
	l.Exchange = func(ctx context.Context, op string, in, out any) error {
		if !l.lose[in.(serviceRequest).Method] {
			return pathcheck.Call(ctx, op, in, out)
		}
		if l.made {
			if err := pathcheck.Call(ctx, op, in, out); err != nil {
				t.Fatal(err)
			}
			l.refused = out.(*serviceReply).Error
		}
		return contracts.CheckUnavailable(context.DeadlineExceeded)
	}
	return l
}

// lostOf is err as the lost answer it must be.
func lostOf(t *testing.T, err error) *LostAnswer {
	t.Helper()
	var lost *LostAnswer
	if !errors.As(err, &lost) || !errors.Is(err, ErrNoAnswer) || !pathcheck.IsUnanswered(err) {
		t.Fatalf("a write whose answer was lost is %T: %v", err, err)
	}
	return lost
}

// edit reviews and asks to save one edit of the contract, and returns the answer that was lost.
func (l *losingService) edit(t *testing.T, f *fixture, e Edit) *LostAnswer {
	t.Helper()
	cur, err := l.Current(RefLexical(f.contract))
	if err != nil {
		t.Fatal(err)
	}
	req := ChangeReq{Session: "s", Ref: cur.Ref, Base: cur.Base, Edits: []Edit{e}}
	plan, err := l.PlanChange(t.Context(), req)
	if err != nil || plan.Err != "" || plan.Ack == "" {
		t.Fatalf("review: %+v %v", plan, err)
	}
	req.Ack = plan.Ack
	_, err = l.ApplyChange(t.Context(), req)
	lost := lostOf(t, err)
	if lost.Plan == nil || lost.Plan.Diff != plan.Diff || lost.Write.New == "" || l.refused != "" {
		t.Errorf("the lost answer does not carry the reviewed change: %+v %s", lost, l.refused)
	}
	if _, err := l.ApplyChange(t.Context(), req); !errors.Is(err, ErrNoAnswer) || l.made && l.refused != ErrReviewGone.Error() {
		t.Errorf("the second try of a review that was used: %v %q", err, l.refused)
	}
	l.refused = ""
	return lost
}

// TestBecameOfALostSave: a save whose answer was lost is a lost answer and no refusal. Became finds it by its journal
// entry, with the id an Undo needs, and the same for the Undo of it. One that was not made is not there, one whose
// entry the journal misses is there with no id, and one that cannot be looked for is an error.
func TestBecameOfALostSave(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	l := newLosingService(t, f)
	l.lose["ApplyChange"], l.lose["Revert"] = true, true
	before, err := os.ReadFile(f.contract)
	if err != nil {
		t.Fatal(err)
	}

	l.made = false
	lost := l.edit(t, f, Edit{Op: "remove", Key: "exec.allow", Entry: "cat"})
	if o, err := l.Became(t.Context(), lost.Write); err != nil || o.There || o.ID != "" {
		t.Fatalf("a save that was not made: %+v %v", o, err)
	}

	l.made = true
	lost = l.edit(t, f, Edit{Op: "remove", Key: "exec.allow", Entry: "cat"})
	saved, err := l.Became(t.Context(), lost.Write)
	if err != nil || !saved.There || saved.ID == "" || saved.Bak == "" || saved.Contract != f.contract {
		t.Fatalf("a save that was made: %+v %v", saved, err)
	}
	if es, err := rulefile.ReadJournal(f.ledger); err != nil || len(es) != 1 {
		t.Errorf("the second try wrote again: %d entries, %v", len(es), err)
	}

	hs, err := l.History(lost.Write.Ref)
	if err != nil || len(hs) != 1 {
		t.Fatalf("history: %+v %v", hs, err)
	}
	_, err = l.Revert(t.Context(), RevertReq{ID: saved.ID, Base: lost.Write.New, Ack: hs[0].Ack})
	undo := lostOf(t, err)
	undone, err := l.Became(t.Context(), undo.Write)
	if err != nil || !undone.There || undone.ID == "" || undone.ID == saved.ID {
		t.Fatalf("an undo that was made: %+v %v", undone, err)
	}
	if now, err := os.ReadFile(f.contract); err != nil || string(now) != string(before) {
		t.Errorf("the undo did not give the old text back: %v", err)
	}
	// The same change saved again and not made is not the first one, which has the same two texts.
	l.made = false
	again := l.edit(t, f, Edit{Op: "remove", Key: "exec.allow", Entry: "cat"})
	if o, err := l.Became(t.Context(), again.Write); err != nil || o.There {
		t.Errorf("a second save that was not made is taken for the first: %+v %v", o, err)
	}

	journal := filepath.Join(f.ledger, rulefile.JournalDirName)
	if err := os.Rename(journal, journal+".aside"); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(filepath.Join(journal+".aside", rulefile.BlobsDir, lost.Write.New+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.contract, string(blob))
	if o, err := l.Became(t.Context(), lost.Write); err != nil || !o.There || o.ID != "" {
		t.Errorf("a file that holds the text, with no journal line: %+v %v", o, err)
	}
	if err := os.Rename(f.contract, f.contract+".aside"); err != nil {
		t.Fatal(err)
	}
	if o, err := l.Became(t.Context(), lost.Write); err == nil {
		t.Errorf("a file that cannot be read is an answer: %+v", o)
	}
}

// TestBecameOfAChangeMadeInAnotherWindow: two windows review one change and both confirm it, and the second gets no answer.
// Its page finds the change in the file with the entry the first one made, so it can offer the Undo; once another change
// followed, that entry no longer tells what the file holds.
func TestBecameOfAChangeMadeInAnotherWindow(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	l := newLosingService(t, f)
	review := func(session string, e Edit) ChangeReq {
		cur, err := l.Current(RefLexical(f.contract))
		if err != nil {
			t.Fatal(err)
		}
		req := ChangeReq{Session: session, Ref: cur.Ref, Base: cur.Base, Edits: []Edit{e}}
		plan, err := l.PlanChange(t.Context(), req)
		if err != nil || plan.Err != "" || plan.Ack == "" {
			t.Fatalf("review in window %s: %+v %v", session, plan, err)
		}
		req.Ack = plan.Ack
		return req
	}
	remove := Edit{Op: "remove", Key: "exec.allow", Entry: "cat"}
	first, second := review("one", remove), review("two", remove)
	saved, err := l.ApplyChange(t.Context(), first)
	if err != nil || saved.ID == "" {
		t.Fatalf("the first window's save: %+v %v", saved, err)
	}
	l.lose["ApplyChange"] = true
	_, err = l.ApplyChange(t.Context(), second)
	lost := lostOf(t, err)
	if l.refused == "" {
		t.Fatal("the second window's save was made too")
	}
	if o, err := l.Became(t.Context(), lost.Write); err != nil || !o.There || o.ID != saved.ID || o.Bak != saved.Bak {
		t.Errorf("a change the other window made (entry %s): %+v %v", saved.ID, o, err)
	}
	l.lose["ApplyChange"] = false
	if _, err := l.ApplyChange(t.Context(), review("one", Edit{Op: "remove", Key: "exec.allow", Entry: "ls"})); err != nil {
		t.Fatal(err)
	}
	if o, err := l.Became(t.Context(), lost.Write); err != nil || o.There || o.ID != "" {
		t.Errorf("a change another one followed: %+v %v", o, err)
	}
}

// TestBecameOfALostRuleFromALine: a rule made from a line, asked with no acknowledgement (a narrowing posts none), is
// found by the text that change makes on its base, and comes back in words.
func TestBecameOfALostRuleFromALine(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	l := newLosingService(t, f)
	l.lose["ActOn"] = true
	view, err := func() (*ActPlan, error) {
		l.lose["ActOn"] = false
		defer func() { l.lose["ActOn"] = true }()
		return l.ActOn(t.Context(), ActReq{Run: runA, Seq: 2, Action: "block"})
	}()
	if err != nil || view.PickErr != "" {
		t.Fatalf("preview: %+v %v", view, err)
	}
	ask := ActReq{Run: runA, Seq: 2, Action: "block", Write: true, Base: view.Base, Ack: view.Ack}

	l.made = false
	_, err = l.ActOn(t.Context(), ask)
	if o, err := l.Became(t.Context(), lostOf(t, err).Write); err != nil || o.There {
		t.Fatalf("a rule that was not made: %+v %v", o, err)
	}
	l.made = true
	_, err = l.ActOn(t.Context(), ask)
	o, err := l.Became(t.Context(), lostOf(t, err).Write)
	if err != nil || !o.There || o.ID == "" || o.Plan == nil || len(o.Plan.Sentences) == 0 || o.Plan.Diff != view.Diff {
		t.Fatalf("a rule that was made: %+v %v", o, err)
	}
}

// TestBecameOfALostNewContract: a new contract is found by its create entry in a project folder, and by its file in the
// registry, which no journal records.
func TestBecameOfALostNewContract(t *testing.T) {
	t.Parallel()
	for _, registry := range []bool{false, true} {
		f := newFixture(t)
		l := newLosingService(t, f)
		l.lose["CreateNew"] = true
		dir := filepath.Join(f.dir, "fresh")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		req := NewReq{Session: "s", Dir: dir, Name: "fresh", Presets: []string{"no-secrets"}, Command: "/usr/bin/true", Registry: registry, PrepareDirectories: true}
		create := func() *LostAnswer {
			p, err := l.PlanNew(t.Context(), req)
			if err != nil || !p.OK || p.Base == "" {
				t.Fatalf("review (registry %v): %v %v", registry, p.Problems, err)
			}
			_, err = l.CreateNew(t.Context(), req, p.Base)
			lost := lostOf(t, err)
			if lost.Draft == nil || lost.Draft.File != p.File || lost.Write.File != p.File {
				t.Fatalf("the lost answer does not carry the reviewed contract: %+v", lost)
			}
			return lost
		}
		l.made = false
		if o, err := l.Became(t.Context(), create().Write); err != nil || o.There {
			t.Fatalf("a contract that was not written (registry %v): %+v %v", registry, o, err)
		}
		l.made = true
		o, err := l.Became(t.Context(), create().Write)
		if err != nil || !o.There || (o.ID == "") != registry || (o.Ref == "") != registry || !strings.HasSuffix(o.Contract, ".yaml") {
			t.Errorf("a contract that was written (registry %v): %+v %v", registry, o, err)
		}
	}
}

// TestPlacedBlockCarriesPartly: the answer of a rules change's placement says that the block is only partly in force, as
// the live-block writer said it (runact.Blocked.Partly); a block the run held already is not this change's to say.
func TestPlacedBlockCarriesPartly(t *testing.T) {
	f := newFixture(t)
	for _, fresh := range []bool{true, false} {
		f.s.block = func(context.Context, string, string, string) (runact.Blocked, error) {
			return runact.Blocked{Fresh: fresh, Partly: true, Serial: 3}, nil
		}
		out := f.s.applyNow(t.Context(), []NowOption{{Run: runA, Kind: "path", Value: "/p", Block: "path:/p", OK: true}}, []string{runA})
		if len(out) != 1 || out[0].OK != fresh || out[0].Partly != fresh {
			t.Errorf("fresh %v: %+v", fresh, out)
		}
	}
}

// TestNoHelperStartedIsNoLostAnswer: a write whose helper never started keeps its own words, since nothing was asked;
// and a read that was not answered is no lost write.
func TestNoHelperStartedIsNoLostAnswer(t *testing.T) {
	s := &Service{Ledger: t.TempDir(), Home: t.TempDir()}
	busy := &pathcheck.RemoteError{Message: pathcheck.Busy}
	s.Exchange = func(context.Context, string, any, any) error { return busy }
	if _, err := s.Revert(t.Context(), RevertReq{ID: "x"}); !errors.Is(err, busy) || errors.Is(err, ErrNoAnswer) {
		t.Errorf("no helper started: %v", err)
	}
	s.Exchange = func(context.Context, string, any, any) error {
		return contracts.CheckUnavailable(context.DeadlineExceeded)
	}
	if _, err := s.Current("x"); err == nil || errors.Is(err, ErrNoAnswer) {
		t.Errorf("a read is a lost write: %v", err)
	}
}
