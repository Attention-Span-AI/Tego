// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// An undo's direction is computed from the text the file holds now and the text the undo gives back: the undo asks
// unless the compiled comparison finds nothing the next run may do more.

const undoHead = directionHead + "fs:\n  write: [./out/]\n"

// undoFixture is the real compiler over a contract that writes ./out/, with the folders the tests' entries name.
func undoFixture(t *testing.T) (*fixture, ContractRef) {
	t.Helper()
	f := realFixture(t)
	if err := os.MkdirAll(filepath.Join(f.proj, "more"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, f.contract, undoHead)
	return f, f.ref(t, f.contract)
}

// change saves edits as one change, with the acknowledgement its preview carries.
func (f *fixture) change(t *testing.T, c ContractRef, edits ...Edit) *Applied {
	t.Helper()
	req := ChangeReq{Ref: c.Ref, Base: c.Base, Edits: edits}
	req.Ack = changeAck(t, f.s, req)
	a, err := f.s.ApplyChange(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

var (
	swapEdits   = []Edit{{"remove", "fs.write", "./out/"}, {"add", "fs.write", "./more/"}}
	addEdits    = []Edit{{"add", "fs.write", "./more/"}}
	removeEdits = []Edit{{"remove", "fs.write", "./out/"}}
)

// undoNeedsAck says whether the undo of entry id is refused without an acknowledgement and succeeds with History's.
func undoNeedsAck(t *testing.T, f *fixture, id string) bool {
	t.Helper()
	c := f.ref(t, f.contract)
	before := f.text(t)
	_, err := f.s.Revert(t.Context(), RevertReq{ID: id, Base: c.Base})
	if err == nil {
		return false
	}
	if !errors.Is(err, ErrNeedsAck) {
		t.Fatalf("an undo with no acknowledgement: %v", err)
	}
	if f.text(t) != before {
		t.Fatal("a refused undo wrote")
	}
	if _, err := f.s.Revert(t.Context(), RevertReq{ID: id, Base: c.Base, Ack: historyAck(t, f.s, c.Ref, id)}); err != nil {
		t.Fatalf("the undo with its acknowledgement: %v", err)
	}
	return true
}

// A change that removes one entry and adds another of one family is undone with the acknowledgement.
func TestUndoOfAnEntrySwapAsksForTheAcknowledgement(t *testing.T) {
	t.Parallel()
	f, c := undoFixture(t)
	a := f.change(t, c, swapEdits...)
	if !undoNeedsAck(t, f, a.ID) {
		t.Fatal("the undo of a change that removes one entry and adds another needs no acknowledgement")
	}
	if f.text(t) != undoHead {
		t.Fatalf("the undo gave back %q", f.text(t))
	}
}

// What only added entries is undone without one; what only removed entries needs it, as before.
func TestUndoNeedsTheAcknowledgementOnlyWhereTheNextRunMayDoMore(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		edits []Edit
		asks  bool
	}{
		{"an added entry", addEdits, false},
		{"a removed entry", removeEdits, true},
		{"an entry swapped", swapEdits, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := undoFixture(t)
			a := f.change(t, c, tc.edits...)
			if got := undoNeedsAck(t, f, a.ID); got != tc.asks {
				t.Fatalf("the undo asks for an acknowledgement: %v, want %v", got, tc.asks)
			}
		})
	}
}

// The word a change is journaled with: an entry swapped in one family is mixed, an add-only change widens and a
// remove-only change narrows. The forward preview asks for the acknowledgement in each case it did before.
func TestJournalWordOfAChange(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		edits []Edit
		want  string
		asks  bool
	}{
		{"swap", swapEdits, "mixed", true},
		{"add", addEdits, "widens", true},
		{"remove", removeEdits, "narrows", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := undoFixture(t)
			p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: c.Ref, Base: c.Base, Edits: tc.edits})
			if err != nil || p.Err != "" || p.NeedsAck != tc.asks {
				t.Fatalf("the preview of %s: %+v %v", tc.name, p, err)
			}
			a := f.change(t, c, tc.edits...)
			es := f.journal(t)
			if got := es[len(es)-1]; got.ID != a.ID || got.Direction != tc.want {
				t.Fatalf("journaled as %q, want %q", got.Direction, tc.want)
			}
		})
	}
}

// An entry's undo is decided from its two texts, whatever word the entry was journaled with: here the word disagrees
// with the texts.
func TestUndoIsDecidedFromTheTextsWhateverWordTheEntryHas(t *testing.T) {
	for _, word := range []string{"widens", "narrows", "mixed", ""} {
		t.Run("journaled "+word, func(t *testing.T) {
			f, c := undoFixture(t)
			text := []byte(directionHead + "fs:\n  write: [./more/]\n")
			e, err := f.s.writer().Replace(t.Context(), f.contract, c.Base, text, rulefile.Change{Via: Via, Direction: word})
			if err != nil {
				t.Fatal(err)
			}
			if !undoNeedsAck(t, f, e.ID) {
				t.Fatalf("the undo of an entry journaled as %q needs no acknowledgement", word)
			}
		})
	}
	// The same fixture for what needs none: an entry journaled as "narrows" that only added an entry.
	t.Run("a narrows that only added", func(t *testing.T) {
		f, c := undoFixture(t)
		e, err := f.s.writer().Replace(t.Context(), f.contract, c.Base, []byte(directionHead+"fs:\n  write: [./out/, ./more/]\n"), rulefile.Change{Via: Via, Direction: "narrows"})
		if err != nil {
			t.Fatal(err)
		}
		if undoNeedsAck(t, f, e.ID) {
			t.Fatal("the undo of an added entry asked, though it only takes an entry away")
		}
	})
}

// The undo of an undo (a redo) is decided the same way: from the two texts it moves between.
func TestRedoIsDecidedFromTheTwoTexts(t *testing.T) {
	t.Parallel()
	f, c := undoFixture(t)
	a := f.change(t, c, addEdits...)
	c = f.ref(t, f.contract)
	r, err := f.s.Revert(t.Context(), RevertReq{ID: a.ID, Base: c.Base}) // takes an entry away: no acknowledgement
	if err != nil {
		t.Fatal(err)
	}
	// The redo gives the added entry back: it asks.
	if !undoNeedsAck(t, f, r.ID) {
		t.Fatal("the redo of an undo that took an entry away needs no acknowledgement")
	}
}

// A comparison that cannot be made is not a narrowing.
func TestUndoWithoutAComparisonIsNotANarrowing(t *testing.T) {
	t.Parallel()
	f, c := undoFixture(t)
	a := f.change(t, c, addEdits...)
	f.s.Machine = nil
	c = f.ref(t, f.contract)
	hs, err := f.s.History(c.Ref)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if h.ID == a.ID && h.UndoDirection() == "narrows" {
			t.Fatalf("an undo that cannot be compared is shown as narrowing: %+v", h)
		}
	}
	if _, err := f.s.Revert(t.Context(), RevertReq{ID: a.ID, Base: c.Base}); err == nil {
		t.Fatal("an undo that cannot be compared was made with no acknowledgement")
	}
}

// "Act on this" gives its Saved panel the undo direction of the entry it wrote, the one History gives: the undo of an
// allow that is mixed is mixed, the undo of a block is a widening.
func TestActSavedUndoWordIsHistorys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ action, undo string }{{"allow", "mixed"}, {"block", "widens"}} {
		action := tc.action
		t.Run(action, func(t *testing.T) {
			f := realFixture(t)
			writeFile(t, f.contract, directionHead+"fs:\n  ask_read: [./docs/]\n")
			f.ref(t, f.contract)
			ctx := t.Context()
			choices, err := f.s.ActOn(ctx, ActReq{Run: runA, Seq: 1})
			if err != nil || choices.EntryScope == nil {
				t.Fatalf("%+v %v", choices, err)
			}
			req := ActReq{Run: runA, Seq: 1, Action: action, Scope: Scope{Level: 1}}
			pick, err := f.s.ActOn(ctx, req)
			if err != nil || pick.PickErr != "" {
				t.Fatalf("%+v %v", pick, err)
			}
			req.Write, req.Base, req.Ack = true, pick.Base, pick.Ack
			w, err := f.s.ActOn(ctx, req)
			if err != nil || !w.Saved || w.ID == "" {
				t.Fatalf("%+v %v", w, err)
			}
			c := f.ref(t, f.contract)
			hs, err := f.s.History(c.Ref)
			if err != nil || len(hs) == 0 || hs[0].ID != w.ID {
				t.Fatalf("history %+v %v", hs, err)
			}
			if w.UndoWord != tc.undo || hs[0].UndoDirection() != tc.undo {
				t.Fatalf("the Saved panel says the undo is %q, the history %q, want %q", w.UndoWord, hs[0].UndoDirection(), tc.undo)
			}
		})
	}
}

// An undo that lifts a live block (Lift) and the redo that puts the block back go through the same decision: the lift
// asks whatever the comparison finds, the undo of a narrowing asks, and the redo (a narrowing again) asks for nothing.
func TestUndoWithLiftAndItsRedoAreDecidedFromTheTwoTexts(t *testing.T) {
	t.Parallel()
	lf := newLiftFixture(t)
	lf.useRealCompiler(t)
	lf.live[runA2] = true
	ctx := t.Context()
	id := lf.narrowNow(t, "cat")
	c, h := lf.current(t)
	if h.ID != id || h.UndoDirection() == "narrows" {
		t.Fatalf("the undo of a narrowing is shown as %q", h.UndoDirection())
	}
	if _, err := lf.s.Revert(ctx, RevertReq{ID: id, Base: c.Base, Lift: true}); !errors.Is(err, ErrNeedsAck) {
		t.Fatalf("the undo with a lift and no acknowledgement: %v", err)
	}
	r, err := lf.s.Revert(ctx, RevertReq{ID: id, Base: c.Base, Ack: h.Ack, Lift: true})
	if err != nil || len(r.Lifted) != 1 {
		t.Fatalf("the undo with a lift: %+v %v", r, err)
	}
	c, h = lf.current(t)
	if h.ID != r.ID || h.UndoDirection() != "narrows" {
		t.Fatalf("the redo is shown as %q", h.UndoDirection())
	}
	redo, err := lf.s.Revert(ctx, RevertReq{ID: r.ID, Base: c.Base})
	if err != nil || redo.Direction != "narrows" || len(redo.Restored) != 1 || !redo.Restored[0].OK {
		t.Fatalf("the redo with no acknowledgement: %+v %v", redo, err)
	}
}

// A revert is written only against the inherited sources its comparison was made with: a profile the contract extends
// that changes between the comparison and the write refuses the undo and writes nothing.
func TestUndoIsBoundToTheInheritedSourcesItWasComparedWith(t *testing.T) {
	t.Parallel()
	f, _ := undoFixture(t)
	profiles := f.newProject(t, "undo-profiles")
	profile := filepath.Join(profiles, "base.yaml")
	writeFile(t, profile, "# first\nnet: {allow: []}\n")
	f.s.Machine.Profiles.Value = profiles
	head := directionHead + "extends: base\nfs:\n  write: [./out/]\n"
	writeFile(t, f.contract, head)
	c := f.ref(t, f.contract)
	a := f.change(t, c, addEdits...)
	c = f.ref(t, f.contract)
	changed := f.text(t)
	f.s.undoCompared = func() { writeFile(t, profile, "# edited between the comparison and the write\nnet: {allow: []}\n") }
	if _, err := f.s.Revert(t.Context(), RevertReq{ID: a.ID, Base: c.Base}); !errors.Is(err, ErrStale) {
		t.Fatalf("an undo written against other inherited bytes: %v", err)
	}
	if f.text(t) != changed {
		t.Fatal("a refused undo wrote")
	}
	f.s.undoCompared = nil
	if _, err := f.s.Revert(t.Context(), RevertReq{ID: a.ID, Base: c.Base}); err != nil || f.text(t) != head {
		t.Fatalf("the undo on the next try: %v", err)
	}
}

// What the rows of a comparison say of an undo: no rows is no comparison and reads as mixed; rows with nothing changed
// or only narrowed read as narrows; a widened or unclassifiable family does not.
func TestUndoWordOfTheRows(t *testing.T) {
	row := func(d agentdiff.Direction) agentdiff.Result {
		return agentdiff.Result{Family: "filesystem", Direction: d}
	}
	for _, tc := range []struct {
		name string
		rows []agentdiff.Result
		want string
		made bool
	}{
		{"no rows", nil, "mixed", false},
		{"an empty list", []agentdiff.Result{}, "mixed", false},
		{"nothing changed", []agentdiff.Result{row(agentdiff.Unchanged)}, "narrows", true},
		{"narrowed", []agentdiff.Result{row(agentdiff.Unchanged), row(agentdiff.Narrowed)}, "narrows", true},
		{"widened", []agentdiff.Result{row(agentdiff.Widened)}, "widens", true},
		{"widened and narrowed", []agentdiff.Result{row(agentdiff.Widened), row(agentdiff.Narrowed)}, "mixed", true},
		{"cannot be ordered", []agentdiff.Result{row(agentdiff.CannotClassify)}, "mixed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, made := undoWordOf(tc.rows); string(got) != tc.want || made != tc.made {
				t.Fatalf("%s, made %v; want %s, made %v", got, made, tc.want, tc.made)
			}
		})
	}
}

// The Undo direction is computed for the one entry that can be undone and for no other, and not at all for a reader that
// only lists (HistoryList).
func TestHistoryComputesTheUndoDirectionOnlyForTheEntryThatCanBeUndone(t *testing.T) {
	t.Parallel()
	f, c := undoFixture(t)
	a := f.change(t, c, addEdits...)
	c = f.ref(t, f.contract)
	if _, err := f.s.Revert(t.Context(), RevertReq{ID: a.ID, Base: c.Base}); err != nil { // a is undone now
		t.Fatal(err)
	}
	c = f.ref(t, f.contract)
	b := f.change(t, c, removeEdits...)
	c = f.ref(t, f.contract)
	hs, err := f.s.History(c.Ref)
	if err != nil || len(hs) != 3 {
		t.Fatalf("history %+v %v", hs, err)
	}
	for _, h := range hs {
		computed := h.UndoWord != "" || h.UndoCompared
		if want := h.ID == b.ID; computed != want {
			t.Errorf("entry %s (undone by %q, current %v): an Undo direction computed: %v, want %v", h.ID, h.UndoneBy, h.Current, computed, want)
		}
	}
	list, err := f.s.HistoryList(c.Ref)
	if err != nil || len(list) != 3 {
		t.Fatalf("list %+v %v", list, err)
	}
	for _, h := range list {
		if h.UndoWord != "" || h.UndoCompared {
			t.Errorf("a list computed an Undo direction for %s", h.ID)
		}
	}
}

// The words a page shows are kept for the next view of the entry, and only History reads them: with a kept word changed,
// the page's word follows it, while Revert (its gate compares the two texts when it writes) refuses the undo that
// needs the acknowledgement.
func TestKeptUndoWordIsDisplayOnly(t *testing.T) {
	t.Parallel()
	f, c := undoFixture(t)
	a := f.change(t, c, swapEdits...)
	c = f.ref(t, f.contract)
	hs, err := f.s.History(c.Ref)
	if err != nil || hs[0].ID != a.ID || !hs[0].UndoCompared || hs[0].UndoDirection() == "narrows" {
		t.Fatalf("first view %+v %v", hs, err)
	}
	k := undoMemoKey(c.Ref, a.ID)
	f.s.undoMu.Lock()
	m, ok := f.s.undoWord[k]
	f.s.undoWord[k] = undoMemo{"narrows", m.at}
	f.s.undoMu.Unlock()
	if !ok {
		t.Fatal("the shown word was not kept")
	}
	hs, err = f.s.History(c.Ref)
	if err != nil || hs[0].UndoDirection() != "narrows" {
		t.Fatalf("the second view does not follow the kept word: %+v %v", hs, err)
	}
	changed := f.text(t)
	if _, err := f.s.Revert(t.Context(), RevertReq{ID: a.ID, Base: c.Base}); !errors.Is(err, ErrNeedsAck) || f.text(t) != changed {
		t.Fatalf("a kept word let an undo through: %v", err)
	}
	// The refusal took the kept word back: the page that reloads after it shows the direction the texts give, and so
	// the box to tick, not a form with nothing to tick for another minute.
	hs, err = f.s.History(c.Ref)
	if err != nil || hs[0].UndoDirection() == "narrows" {
		t.Fatalf("the view after the refusal still shows the kept word: %+v %v", hs, err)
	}
	// A word older than the time it is kept for is not used.
	f.s.undoMu.Lock()
	f.s.undoWord[k] = undoMemo{"narrows", m.at.Add(-2 * undoShownFor)}
	f.s.undoMu.Unlock()
	hs, err = f.s.History(c.Ref)
	if err != nil || hs[0].UndoDirection() == "narrows" {
		t.Fatalf("an old kept word was shown: %+v %v", hs, err)
	}
}

// A word the caller sent along is shown as it came, never re-kept as if a comparison had just made it: one that ran out
// while the request was running would otherwise be kept for another minute without being compared again.
func TestAWordTheCallerSentIsNotKeptAgain(t *testing.T) {
	t.Parallel()
	f, c := undoFixture(t)
	a := f.change(t, c, swapEdits...)
	c = f.ref(t, f.contract)
	es, err := f.s.historyOf(t.Context(), historyArgs{Ref: c.Ref, Undo: true, Known: map[string]string{a.ID: "narrows"}})
	if err != nil || len(es) != 1 || es[0].UndoWord != "narrows" || es[0].UndoCompared {
		t.Fatalf("the entry the caller sent a word for: %+v %v", es, err)
	}
	k := undoMemoKey(c.Ref, a.ID)
	was := time.Now().Add(-2 * undoShownFor)
	f.s.undoMu.Lock()
	f.s.undoWord = map[string]undoMemo{k: {"narrows", was}}
	f.s.undoMu.Unlock()
	f.s.rememberUndoWords(c.Ref, es)
	f.s.undoMu.Lock()
	m := f.s.undoWord[k]
	f.s.undoMu.Unlock()
	if !m.at.Equal(was) {
		t.Errorf("a word that ran out was kept again without a new comparison: kept at %v", m.at)
	}
}
