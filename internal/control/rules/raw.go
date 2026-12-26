// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// RawReq is a free edit: the whole new text of the contract req.Ref names, from the advanced editor.
type RawReq struct {
	// Session is supplied by the authenticated handler.
	Session string
	Ref     string
	// Base is the sha256 of the text the editor was opened on.
	Base string
	Text []byte
	// Ack is the person's acknowledgement: a free edit is always confirmed like a widening, with the Ack of the
	// check (PlanRaw) that showed this text's diff (ack.go).
	Ack string
	// AlsoNow are the running runs to place the edit's live blocks on (ChangePlan.Now): the narrowings among its list
	// changes that map to one.
	AlsoNow []string
}

// freeWhy is what a free edit's plan says of its direction before the compiled comparison names what it moves: a text
// is confirmed like a widening whatever it does, since the page cannot read intent from a whole file.
const freeWhy = "Free edit: confirm it like a widening"

// freeSummary is a free edit's one line (the journal's Summary): the compiled families it moved, or that none did.
func freeSummary(fs []FamilyChange) string { return "free edit: " + familySummary(fs) }

// freeWhyOf is freeWhy with what the compiled comparison found, so the line says what the text does.
func freeWhyOf(fs []FamilyChange) string {
	return freeWhy + "; the compiled contract before and after: " + familySummary(fs)
}

// PlanRaw plans a free edit and writes nothing: the text is compiled in the contract's run context, as a structured
// change is, and shown as a diff. It cannot be classified: its Direction is mixed and it always
// needs the acknowledgement. Its list changes (rawChanges: each entry of an editable list the old text has and the
// new one lacks, or the other way) are offered "also apply now" one by one where they narrow and map to a live block
// (nowOptions), and every other one says why it waits for the next run. The text may hold rulesview.Hidden for each env.set
// value, as Current.Editor shows it: each is put back from the file, and any other change to env.set but removing a
// variable is refused (EnvRefused), so a value is never carried by a page. A host name the text adds to net.allow or
// net.ask that does not resolve here is the plan's Unresolved, a warning: the text can still be saved.
func (s *Service) PlanRaw(ctx context.Context, req RawReq) (*ChangePlan, error) {
	if s.remote() {
		return remoteService[*ChangePlan](s, ctx, "PlanRaw", struct{ Req RawReq }{req})
	}

	ctx = draftcompile.WithBudget(ctx)
	p, err := s.planRaw(ctx, req)
	if err != nil {
		return nil, err
	}
	p.Unresolved = s.unresolved(ctx, p.changes)
	s.keepChange(req.Session, p, req.Text)
	return p, nil
}

// planRaw builds a preview without looking up the host names it adds. Save uses the retained plan instead.
func (s *Service) planRaw(ctx context.Context, req RawReq) (*ChangePlan, error) {
	if s.proposalBuilt != nil {
		s.proposalBuilt("raw")
	}
	c, f, err := s.writable(req.Ref)
	if err != nil {
		return nil, err
	}
	cc := c.context(s)
	p := &ChangePlan{Ref: c.Ref, Contract: f.Path, Agent: c.Agent, Base: f.SHA256, Stale: req.Base != "" && req.Base != f.SHA256,
		input: bytes.Clone(req.Text), Raw: true, Direction: string(rule.Mixed), Why: freeWhy, NeedsAck: true, Summary: "free edit of the whole text", directory: f.DirectoryIdentity}
	switch {
	case len(req.Text) == 0:
		p.Err = "the new text is empty"
	case len(req.Text) > agent.MaxContractSize:
		p.Err = fmt.Sprintf("the new text is %d bytes, more than a contract may be (%d)", len(req.Text), agent.MaxContractSize)
	case !utf8.Valid(req.Text) || bytes.IndexByte(req.Text, 0) >= 0:
		p.Err = "the new text is not UTF-8 text"
	case bytes.Equal(req.Text, f.Text):
		p.Err, p.Nothing = "the new text is what the contract already holds", true
	}
	if p.Err != "" {
		return p, nil
	}
	// The editor's own text posted back as it was opened: nothing to save, even where putting the hidden env.set
	// values back would not give the file's bytes (a value over several lines is put back on one).
	if ed, _, _ := editorOf(f.Text); ed != nil && bytes.Equal(req.Text, ed) {
		p.Err, p.Nothing = "the new text is what the contract already holds", true
		return p, nil
	}
	// The editor opened on the text with every env.set value hidden (Current.Editor): put them back, and refuse any
	// other change to env.set, since a page never carries a value.
	text, restored, err := rulesview.RestoreEnv(string(req.Text), string(f.Text))
	if err != nil {
		p.Err, p.EnvRefused = envRefusal, true
		return p, nil
	}
	switch {
	case text == string(f.Text):
		p.Err, p.Nothing = "the new text is what the contract already holds", true
		return p, nil
	case len(text) > agent.MaxContractSize:
		p.Err = fmt.Sprintf("the new text is %d bytes with its env.set values, more than a contract may be (%d)", len(text), agent.MaxContractSize)
		return p, nil
	}
	name := filepath.Base(cc.Contract)
	p.text, p.Diff = []byte(text), shownDiff(name, f.Text, []byte(text), rule.Diff(name, f.Text, []byte(text)))
	p.ask = s.askFacts(cc, f.Text, p.text)
	p.NewlyAllows, err = s.newlyAllows(ctx, cc, f.Text, p.text, p)
	if err != nil {
		p.Err = compileFailure(err, restored)
		return p, nil
	}
	switch {
	case p.compared:
		p.Families = familyChanges(p.rows)
		p.Summary, p.Why = freeSummary(p.Families), freeWhyOf(p.Families)
	case p.repair:
		p.Summary = "free edit: the previous file did not compile, so nothing was compared"
		p.Why = freeWhy + "; the previous file does not compile, so there is nothing to compare the repaired contract with"
	}
	if p.changes = rawChanges(f.Text, p.text); len(p.changes) > 0 {
		cwd := cwdOf(cc)
		p.Now = s.nowOptions(ctx, c.Live, p.changes, cwd, s.restOf(p.text, cwd), p.allowedAfterFor(s))
	}
	return p, nil
}

// rawChanges is the list changes from the text old to the text new: every entry of an editable list (rule.Entries)
// old spells and new does not (removed), then every one new spells and old does not (added), each in file order. A
// text that does not parse has none. An entry moved within its list, or spelled again, is no change.
func rawChanges(old, new []byte) []rule.Change {
	a, errA := rule.Entries(old)
	b, errB := rule.Entries(new)
	if errA != nil || errB != nil {
		return nil
	}
	var out []rule.Change
	for _, k := range rule.EditKeys() {
		for _, e := range a[k] {
			if !slices.Contains(b[k], e) {
				out = append(out, rule.Change{Remove: true, Key: k, Entry: e})
			}
		}
	}
	for _, k := range rule.EditKeys() {
		for _, e := range b[k] {
			if !slices.Contains(a[k], e) {
				out = append(out, rule.Change{Key: k, Entry: e})
			}
		}
	}
	return out
}

// envRefusal is a free edit's plan error when its text changes env.set beyond removing variables.
const envRefusal = "this text changes environment values (env.set). A page never shows or carries them: keep each as " +
	rulesview.Hidden + " (saving puts it back) or remove it, and set a value in a terminal; nothing was written"

// compileFailure is the plan's refusal for a text the compiler did not accept. A compile that did not finish (it ran
// out of time, or the caller gave up) is not a contract that does not compile: it says so in its own words, which
// carry no contract text, and nothing was written either way.
func compileFailure(err error, restored []string) string {
	if words, ok := rule.NotFinishedWords(err); ok {
		return words + "; nothing was written; try again"
	}
	return "the new contract does not compile, so nothing was written: " + scrub(err.Error(), restored)
}

// wholeWordBelow is the length in bytes under which a value is hidden only where it is no part of a longer word: a
// short value is a run of letters found all over a message, and cutting each would leave no sentence. A value the
// compiler prints (a place, identity envtext.go rule (c)) stands alone or between separators.
const wholeWordBelow = 8

// scrub is msg with every value of vals (env.set values put back) replaced by rulesview.Hidden, as written and as %q
// writes it: a compile error may quote a value, and the page shows the error. Occurrences that lie in or over one
// another are hidden as one, so no part of a longer value is left beside a shorter one. Privacy also takes precedence
// over diagnostic line numbers.
func scrub(msg string, vals []string) string {
	hidden := make([]bool, len(msg))
	for _, v := range vals {
		quoted := strconv.Quote(v)
		for _, form := range []string{v, quoted[1 : len(quoted)-1]} {
			for from := 0; form != ""; {
				i := strings.Index(msg[from:], form)
				if i < 0 {
					break
				}
				start, end := from+i, from+i+len(form)
				before, _ := utf8.DecodeLastRuneInString(msg[:start])
				after, _ := utf8.DecodeRuneInString(msg[end:])
				startsWord := !wordRune(before) || quotedEscape.MatchString(msg[max(0, start-10):start])
				if len(v) >= wholeWordBelow || (startsWord && !wordRune(after)) {
					for j := start; j < end; j++ {
						hidden[j] = true
					}
				}
				from = start + 1
			}
		}
	}
	var out strings.Builder
	for i := 0; i < len(msg); i++ {
		switch {
		case !hidden[i]:
			out.WriteByte(msg[i])
		case i == 0 || !hidden[i-1]:
			out.WriteString(rulesview.Hidden)
		}
	}
	return out.String()
}

// quotedEscape is an escape %q writes at the end of a text. Its letters are no part of the word that follows.
var quotedEscape = regexp.MustCompile(`\\([abfnrtv]|x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})$`)

// wordRune reports whether r is part of a word; utf8.RuneError, which the ends of a message decode to, is not.
func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// ApplyRaw writes a free edit under every guard of ApplyChange: a stale base, an acknowledgement that is not the
// Ack of this text's check, a text that does not compile are refused, and the write is base-checked under the
// contract's lock and journaled.
func (s *Service) ApplyRaw(ctx context.Context, req RawReq) (*Applied, error) {
	if s.remote() {
		return remoteWrite[*Applied](s, ctx, "ApplyRaw", struct{ Req RawReq }{req},
			LostWrite{Ref: req.Ref, Base: req.Base, ack: req.Ack, session: req.Session})
	}

	ctx = draftcompile.WithBudget(ctx)
	c, p, err := s.savedChange(ctx, req.Session, req.Ack, req.Ref, req.Base, nil, req.Text, true)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, c, p, req.Base, req.Ack, req.AlsoNow)
}
