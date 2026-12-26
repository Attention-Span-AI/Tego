// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/rulefile"
)

// The Undo form of a saved change asks for the acknowledgement exactly where the next run may do more after the undo:
// the direction comes from the compiled comparison of the two texts (rules.HistoryEntry.UndoDirection), on the Saved
// page, on the history list of the change page and of the Saved page's reload.

// revertForm is the Undo form of page: from its action to its closing tag.
func revertForm(t *testing.T, page string) string {
	t.Helper()
	_, after, ok := strings.Cut(page, `action="/rules/revert"`)
	if !ok {
		t.Fatalf("the page has no Undo form:\n%s", page)
	}
	form, _, _ := strings.Cut(after, "</form>")
	return form
}

// get2 is the page at target.
func (f *changeFix) get2(t *testing.T, target string) string {
	t.Helper()
	_, page := f.get(t, target)
	return page
}

// saveEdits previews and saves edits (op, key, entry) as one change and returns the Saved page.
func (f *changeFix) saveEdits(t *testing.T, edits [][3]string) (loc, page string) {
	t.Helper()
	ref := f.ref(t, f.source)
	form := url.Values{"c": {ref.Ref}, "base": {ref.Base}}
	for _, e := range edits {
		form.Add("op", e[0])
		form.Add("key", e[1])
		form.Add("v", e[2])
	}
	_, preview := f.get(t, "/rules/change/preview?"+form.Encode())
	m := regexp.MustCompile(`name="ack" value="((?:[0-9a-f]{48}\.)?[0-9a-f]{64})"`).FindStringSubmatch(preview)
	if m == nil {
		t.Fatalf("the preview carries no acknowledgement:\n%s", preview)
	}
	form.Set("ack", m[1])
	return f.save(t, "/rules/change", form)
}

func TestUndoFormAsksWhereTheNextRunMayDoMore(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		edits [][3]string
		asks  bool
	}{
		{"an entry added", [][3]string{{"add", "fs.write", "./more/"}}, false},
		{"an entry removed", [][3]string{{"remove", "fs.write", "./out/"}}, true},
		{"one entry for another", [][3]string{{"remove", "fs.write", "./out/"}, {"add", "fs.write", "./more/"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newChangeFix(t)
			loc, page := f.saveEdits(t, tc.edits)
			if !strings.HasPrefix(loc, "/rules/change/saved?") {
				t.Fatalf("the change went to %q:\n%s", loc, page)
			}
			if got := strings.Contains(revertForm(t, page), `name="ack"`); got != tc.asks {
				t.Errorf("the Saved page's Undo carries the acknowledgement box: %v, want %v", got, tc.asks)
			}
			// The reload of the Saved page and the change page's history list say the same.
			reload, _, _ := strings.Cut(loc, "&flash=")
			if got := strings.Contains(revertForm(t, f.get2(t, reload)), `name="ack"`); got != tc.asks {
				t.Errorf("the reloaded Saved page's Undo carries the acknowledgement box: %v, want %v", got, tc.asks)
			}
			ref := f.ref(t, f.source)
			if got := strings.Contains(revertForm(t, f.get2(t, "/rules/change?c="+ref.Ref)), `name="ack"`); got != tc.asks {
				t.Errorf("the history list's Undo carries the acknowledgement box: %v, want %v", got, tc.asks)
			}
		})
	}
}

// An Undo of the swap posted with no acknowledgement writes nothing and asks for it.
func TestUndoOfAnEntrySwapIsNotWrittenWithoutTheAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newChangeFix(t)
	before := readText(t, f.source)
	loc, page := f.saveEdits(t, [][3]string{{"remove", "fs.write", "./out/"}, {"add", "fs.write", "./more/"}})
	if !strings.HasPrefix(loc, "/rules/change/saved?") {
		t.Fatalf("the change went to %q", loc)
	}
	changed := readText(t, f.source)
	form := revertForm(t, page)
	id := regexp.MustCompile(`name="id" value="([^"]+)"`).FindStringSubmatch(form)
	base := regexp.MustCompile(`name="base" value="([0-9a-f]+)"`).FindStringSubmatch(form)
	if id == nil || base == nil {
		t.Fatalf("no Undo id or base: %s", form)
	}
	ref := f.ref(t, f.source)
	undo := url.Values{"c": {ref.Ref}, "id": {id[1]}, "base": {base[1]}}
	if _, body := f.save(t, "/rules/revert", undo); !strings.Contains(body, "Next run may do more") || readText(t, f.source) != changed {
		t.Fatalf("an unacknowledged Undo was written, or did not ask:\n%s", body)
	}
	undo.Set("ack", ackIn(t, page))
	f.save(t, "/rules/revert", undo)
	if readText(t, f.source) != before {
		t.Error("the acknowledged Undo did not give the text back")
	}
	es, err := rulefile.ReadJournal(f.root)
	if err != nil || len(es) != 2 || es[0].Direction != "mixed" {
		t.Errorf("the journal: %+v %v", es, err)
	}
}

// wordedAct is the rule service with the direction it reports for the Undo of a saved change set by the test.
type wordedAct struct {
	*rules.Service
	word string
}

func (w wordedAct) ActOn(ctx context.Context, r rules.ActReq) (*rules.ActPlan, error) {
	p, err := w.Service.ActOn(ctx, r)
	if p != nil && p.Saved {
		p.UndoWord = w.word
	}
	return p, err
}

// The event page's Undo carries the acknowledgement box exactly when the Undo's direction (ActPlan.UndoWord) is not
// narrows, and says what comes back where it is.
func TestEventPageUndoAsksFromTheUndoDirection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		word string
		asks bool
	}{{"narrows", false}, {"widens", true}, {"mixed", true}, {"", true}} {
		t.Run("undo "+tc.word, func(t *testing.T) {
			s, c, _, _ := askServer(t)
			s.cfg.Rules = wordedAct{s.cfg.Rules.(*rules.Service), tc.word}
			line := "/runs/" + actRun + "/lines/3"
			preview := do(s, "GET", line+"?a=allow&level=1", "127.0.0.1:8484", c).Body.String()
			form := url.Values{"csrf": {s.csrf}, "a": {"allow"}, "level": {"1"}, "base": {baseOf(t, preview)}, "ack": {ackIn(t, preview)}}
			saved := follow(t, s, c, post(s, line, form, own, "", c))
			mustContain(t, "the saved state", saved, "ev-saved", `id="act-undo"`)
			_, undoPart, _ := strings.Cut(saved, `id="act-undo"`)
			undoPart, _, _ = strings.Cut(undoPart, "</form>")
			if got := strings.Contains(undoPart, `name="ack"`); got != tc.asks {
				t.Errorf("the Undo carries the acknowledgement box: %v, want %v", got, tc.asks)
			}
			if got := strings.Contains(undoPart, "Undo brings back"); got == tc.asks {
				t.Errorf("the Undo names what it brings back: %v, with the box %v", got, tc.asks)
			}
		})
	}
}
