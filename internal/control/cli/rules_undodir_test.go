// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/internal/runscope"
	"github.com/attention-span-ai/tego/internal/testutil/answertest"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// `tego rules undo` asks where the next run may do more after the undo, decided from the compiled comparison of the
// file's text now and the text the undo gives back.

// swap is a change that removes one fs.write entry and adds another, saved as one change; it returns the journal id.
func (f *undoFix) swap(t *testing.T) string {
	t.Helper()
	c := f.ref(t)
	req := rules.ChangeReq{Ref: c.Ref, Base: c.Base, Edits: []rules.Edit{
		{Op: "remove", Key: "fs.write", Entry: "./out/"}, {Op: "add", Key: "fs.write", Entry: "./more/"}}}
	p, err := f.svc.PlanChange(t.Context(), req)
	if err != nil || p.Err != "" {
		t.Fatalf("plan: %+v %v", p, err)
	}
	req.Ack = p.Ack
	a, err := f.svc.ApplyChange(t.Context(), req)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return a.ID
}

// storedAs journals the swap with the direction word given.
func (f *undoFix) storedAs(t *testing.T, word string) string {
	t.Helper()
	text := strings.Replace(undoBaseText, `write: ["./out/"]`, `write: ["./more/"]`, 1)
	e, err := rulefile.Replace(t.Context(), rulefile.Guard{LedgerRoot: f.root, NoSymlinks: true}, f.contract, f.ref(t).Base,
		[]byte(text), rulefile.Change{Via: rules.Via, Direction: word})
	if err != nil {
		t.Fatal(err)
	}
	return e.ID
}

func TestRulesUndoOfAnEntrySwapAsksLikeAWidening(t *testing.T) {
	for name, mk := range map[string]func(*undoFix, *testing.T) string{
		"a swap journaled mixed":   (*undoFix).swap,
		"a swap journaled widens":  func(f *undoFix, t *testing.T) string { return f.storedAs(t, "widens") },
		"a swap journaled narrows": func(f *undoFix, t *testing.T) string { return f.storedAs(t, "narrows") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newUndoFix(t)
			id := mk(f, t)
			changed := f.text(t)

			// No terminal: it needs --yes.
			code, out, errs := run(t, user, "rules", "undo", "tester", id)
			if code != identity.ExitUsage || out != "" || !strings.Contains(errs, "--yes") || f.text(t) != changed {
				t.Fatalf("no terminal: exit %d stdout %q stderr %q", code, out, errs)
			}
			// A terminal: the word is typed.
			stdinIsTerminal = func() bool { return true }
			f.confirm.WriteString("yes\n")
			code, out, errs = run(t, user, "rules", "undo", "tester", id)
			if code != identity.ExitFinding || !strings.Contains(errs, "[not-confirmed]") || !strings.Contains(out, "lets the next run do more") || f.text(t) != changed {
				t.Fatalf("the wrong word: exit %d stdout %q stderr %q", code, out, errs)
			}
			// From inside a run it is refused.
			selfGoverned = func() runscope.Answer { return answertest.Inside(runscope.CauseGoverned) }
			code, out, errs = run(t, user, "rules", "undo", "tester", id, "--yes")
			if code != identity.ExitFinding || !strings.Contains(errs, "[governed]") || out != "" || f.text(t) != changed {
				t.Fatalf("inside a run: exit %d stdout %q stderr %q", code, out, errs)
			}
			// Outside, with the word typed, it is written and journaled under the command line's writer.
			selfGoverned = answertest.Outside
			f.confirm.Reset()
			f.confirm.WriteString("undo\n")
			code, out, errs = run(t, user, "rules", "undo", "tester", id)
			if code != identity.ExitOK || f.text(t) != undoBaseText {
				t.Fatalf("the word: exit %d stdout %q stderr %q", code, out, errs)
			}
			es, err := rulefile.History(f.root, f.ref(t).Path)
			if err != nil || es[0].Via != rules.ViaCLI || es[0].Direction != "mixed" {
				t.Errorf("journal %+v (%v)", es, err)
			}
		})
	}
}

// The undo of a command entry added beside another of its tool takes it away again, which narrows, so `tego rules
// undo` writes it from no terminal with no word and no --yes; the undo of that entry's removal lets the next run do
// more, so it needs --yes. The compiles find a stand-in kubectl on the service's PATH.
func TestRulesUndoOfACommandEntryFollowsItsDirection(t *testing.T) {
	f := newUndoFix(t)
	bin := filepath.Join(f.base, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.svc.PATH = bin + ":/usr/bin:/bin"
	text := strings.Replace(undoBaseText, "allow: [sh, cat, ls]", "allow: [sh, cat, ls, kubectl get]", 1)
	if err := os.WriteFile(f.contract, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	added := f.change(t, "add", "exec.allow", "kubectl set resources")
	if code, out, errs := run(t, user, "rules", "undo", "tester", added); code != identity.ExitOK || f.text(t) != text {
		t.Fatalf("the undo of the added entry: exit %d stdout %q stderr %q, text\n%s", code, out, errs, f.text(t))
	}
	f.change(t, "add", "exec.allow", "kubectl set resources")
	with := f.text(t)
	removed := f.change(t, "remove", "exec.allow", "kubectl set resources")
	if code, out, errs := run(t, user, "rules", "undo", "tester", removed); code != identity.ExitUsage || !strings.Contains(errs, "--yes") || f.text(t) == with {
		t.Fatalf("the undo of the removal: exit %d stdout %q stderr %q", code, out, errs)
	}
}

// An undo the command line read as narrowing sends no acknowledgement: the service's own comparison at write time is
// its gate. Here the history the command read says "narrows" for an entry whose texts do not (the file moved between
// the read and the write): the service refuses with its own words and nothing is written.
func TestRulesUndoReadAsNarrowingIsCheckedAgainByTheService(t *testing.T) {
	f := newUndoFix(t)
	id := f.swap(t)
	changed := f.text(t)
	c := f.ref(t)
	hs, err := f.svc.History(c.Ref)
	if err != nil || len(hs) != 1 || hs[0].ID != id || hs[0].UndoDirection() == "narrows" {
		t.Fatalf("history %+v %v", hs, err)
	}
	hs[0].UndoWord = "narrows" // what the command read
	var out, errs bytes.Buffer
	code := undoChange(t.Context(), f.svc, &c, hs, id, false, &out, &errs)
	if code != identity.ExitFinding || !strings.Contains(errs.String(), "[not-confirmed]") || !strings.Contains(errs.String(), "acknowledgement") || f.text(t) != changed {
		t.Fatalf("exit %d stdout %q stderr %q", code, out.String(), errs.String())
	}
	if es, err := rulefile.History(f.root, c.Path); err != nil || len(es) != 1 || es[0].UndoneBy != "" {
		t.Errorf("an undo was journaled: %+v %v", es, err)
	}
}

// An undo that does not narrow is refused inside a governed run before anything is sent: nothing is written or journaled,
// with the word typed or --yes given.
func TestRulesUndoNotNarrowingInsideARunSendsNothing(t *testing.T) {
	f := newUndoFix(t)
	f.swap(t)
	changed := f.text(t)
	selfGoverned = func() runscope.Answer { return answertest.Inside(runscope.CauseGoverned) }
	code, out, errs := run(t, user, "rules", "undo", "tester", "--yes")
	if code != identity.ExitFinding || !strings.Contains(errs, "[governed]") || out != "" || f.text(t) != changed {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	if es, err := rulefile.History(f.root, f.ref(t).Path); err != nil || len(es) != 1 {
		t.Errorf("an undo was journaled: %+v %v", es, err)
	}
}
