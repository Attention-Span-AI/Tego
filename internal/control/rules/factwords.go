// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// What a sentence says of an entry comes from the compiled rows where they say it: the draft-compile helper reads, for
// each entry the change adds or removes, what the table before and the table after do at the place the entry names
// (agentdiff.EntryFact). A side the rows cannot say (Unknown) keeps the words the file's own reading gives and the
// sentence says in one clause why the compiled answer was not read. A fact may add a refusal, a block or a warning to
// what the file's reading says; it never takes one away (ADR 0100's amendment, C1): the direction of the whole
// change, the acknowledgement it asks for and the live blocks that follow are never loosened by a sentence's words.

// The words of an entry the compiled rows say are unchanged.
const (
	sameTail = ", because another entry (for example one in a profile it extends) still covers it. If that entry goes, "
	// noChangeWords is the sentence of an entry whose access is the same before and after.
	noChangeWords = "No change: the compiled contract allows the same" + sameTail + "this access goes with it, and this contract no longer says it"
	// noRefusalChangeWords is the same where the access is refused before and after.
	noRefusalChangeWords = "No change: the compiled contract refuses the same" + sameTail + "this refusal goes with it, and this contract no longer says it"
	// noQuestionChangeWords is the same where a person is asked before and after.
	noQuestionChangeWords = "No change: the compiled contract asks about the same" + sameTail + "this question goes with it, and this contract no longer says it"
	// patternMatchesNothing is a pattern entry no file matched when the contract compiled.
	patternMatchesNothing = "Matches no file now, so it does nothing yet (a file created later is not covered)"
	// unreadNote starts the clause that says why a sentence is not worded from the compiled rows.
	unreadNote = "Worded from the file, not from the compiled rules: "
	// openedMoreTail ends the sentence of an entry whose two sides the rows read as one, while the compiled comparison counts the
	// family it belongs to as widened or mixed: the one place read does not show everything the entry grants.
	openedMoreTail = "The compiled comparison counts this change as opening more than the one place read"
	// unsureMoreTail is the same where the comparison cannot order the family.
	unsureMoreTail = "The compiled comparison cannot tell whether this change opens more than the one place read"
	// alreadyRefused is a refusal that compiled to no row of its own and the compiled rules hold already.
	alreadyRefused = "No change: the compiled contract refuses it already, so this entry adds nothing yet"
)

// overCapWhy is the reason a change over the helper's cap is worded from the file.
const overCapWhy = "this change names more entries than one check reads the compiled rules for"

// maxAsked is the most entries, and the most places, one preview asks the helper about.
const maxAsked = draftcompile.MaxEntries

// patternLimit is what is true of a pattern's refusal: the compiler expands it over the files there when the run starts.
const patternLimit = " that exist when the agent starts (a file created later is not covered)"

// entryReading is one entry as the facts say it: its two sides over all the places it names (Unknown, with its reason,
// where one place or the table does not say), and whether it compiled to no row in either table.
type entryReading struct {
	before, after agentdiff.Side
	noRow         bool
	places        int
}

// reading is the facts of the entry (key, entry), false where none were asked for it.
func (p *ChangePlan) reading(key, entry string) (entryReading, bool) {
	var before, after []agentdiff.Side
	var r entryReading
	for _, f := range p.facts {
		if f.Entry != (agentdiff.Entry{Key: key, Spelling: entry}) {
			continue
		}
		if f.At != "" {
			r.places++
		}
		before, after = append(before, f.Before), append(after, f.After)
	}
	if len(before) == 0 {
		return r, false
	}
	r.before, r.after = combine(before), combine(after)
	r.noRow = r.places == 0 && strings.HasPrefix(r.after.Why, agentdiff.NoRowWhy)
	if r.places == 0 {
		if probe, ok := p.probeOf(key, entry); ok {
			r.before, r.after = probe.Before, probe.After
		}
	}
	return r, true
}

// combine is one side for all the places of one entry: their verdict where every place has the same one, Unknown
// where one place is or where they differ.
func combine(ss []agentdiff.Side) agentdiff.Side {
	for _, s := range ss {
		switch {
		case s.Verdict == agentdiff.Unknown:
			return s
		case s.Verdict != ss[0].Verdict:
			return agentdiff.Side{Verdict: agentdiff.Unknown, Why: "the places this entry covers are not decided alike"}
		}
	}
	return ss[0]
}

// probeOf is the answer at the place the file's own reading gives an entry that compiled to no row (askFacts probes it).
func (p *ChangePlan) probeOf(key, entry string) (agentdiff.EntryFact, bool) {
	at, ok := p.ask.probes[agentdiff.Entry{Key: key, Spelling: entry}]
	if !ok {
		return agentdiff.EntryFact{}, false
	}
	for _, f := range p.placeFacts {
		if f.Op == at.Op && f.At == at.At {
			return f, f.Before.Verdict != agentdiff.Unknown || f.After.Verdict != agentdiff.Unknown
		}
	}
	return agentdiff.EntryFact{}, false
}

// verdictWords says what the table does with an entry's operation, as the sentence says it: "May read ./x", "Asks you
// before it changes ./x", "Cannot run cat". Both refusals of a read are "Can never read"; a write or a program the
// rows refuse by a deny entry or a built-in protection is "Can never", one no entry grants is "Cannot".
func verdictWords(key string, s agentdiff.Side, what string) string {
	deny := strings.HasPrefix(s.By, "fs.deny_") || strings.HasPrefix(s.By, "exec.deny") || strings.HasPrefix(s.By, "builtin.")
	var allows, asks, refuses, cannot string
	switch key {
	case "fs.write", "fs.ask", "fs.deny_write":
		allows, asks, refuses, cannot = "May change ", "Asks you before it changes ", "Can never change ", "Cannot change "
	case "fs.deny_read", "fs.ask_read":
		allows, asks, refuses, cannot = "May read ", "Asks you before it reads ", "Can never read ", "Can never read "
	case "exec.allow":
		allows, asks, refuses, cannot = "May run ", "Cannot run ", "Can never run ", "Cannot run "
	default:
		allows, asks, refuses, cannot = "May connect to ", "Asks you before it connects to ", "Cannot connect to ", "Cannot connect to "
	}
	switch {
	case s.Verdict == agentdiff.Allows:
		return allows + what
	case s.Verdict == agentdiff.Asks:
		return asks + what
	case deny:
		return refuses + what
	}
	return cannot + what
}

// isPattern says an fs entry names the files it matches, not one place.
func isPattern(key, entry string) bool {
	return strings.HasPrefix(key, "fs.") && strings.ContainsAny(entry, "*?[")
}

// sideWords is one known side of a sentence about the entry.
func sideWords(key, entry string, s agentdiff.Side) string {
	if !isPattern(key, entry) {
		return verdictWords(key, s, entry)
	}
	what := "files matching " + entry
	if key == "fs.deny_read" && s.Verdict == agentdiff.Refuses {
		return "Refuses reads of the " + what + patternLimit
	}
	return verdictWords(key, s, what)
}

// rank orders the verdicts by how much they let through.
func rank(v agentdiff.Verdict) int {
	switch v {
	case agentdiff.Allows:
		return 2
	case agentdiff.Asks:
		return 1
	case agentdiff.Refuses, agentdiff.Unknown:
	}
	return 0
}

// sameWords is the "No change" sentence of a verdict.
func sameWords(v agentdiff.Verdict) string {
	switch v {
	case agentdiff.Refuses:
		return noRefusalChangeWords
	case agentdiff.Asks:
		return noQuestionChangeWords
	case agentdiff.Allows, agentdiff.Unknown:
	}
	return noChangeWords
}

// factSentence words sn from the facts of its entry. d and after are what the compiled families say of it (sentencesOf):
// a known side replaces its words, two known sides give the direction, and a side that is Unknown keeps the words of the
// file's own reading and the sentence says why in its note. unchanged is true when the two known sides are one.
func (p *ChangePlan) factSentence(sn rule.Sentence, d, after string, unordered bool) (out Sentence, ok bool) {
	r, ok := p.reading(sn.Key, sn.Entry)
	if !ok && p.factsUnread != "" {
		return Sentence{Before: sn.Before, After: after, Direction: d, Note: unreadNote + p.factsUnread}, true
	}
	if !ok {
		return Sentence{}, false
	}
	out = Sentence{Before: sn.Before, After: after, Direction: d}
	bk, ak := r.before.Verdict != agentdiff.Unknown, r.after.Verdict != agentdiff.Unknown
	if isPattern(sn.Key, sn.Entry) && r.noRow && !bk && !ak {
		out.After = patternMatchesNothing
		return out, true
	}
	if bk {
		out.Before = sideWords(sn.Key, sn.Entry, r.before)
	}
	if ak {
		out.After = sideWords(sn.Key, sn.Entry, r.after)
	} else {
		out.After = sn.After
	}
	// A fact may make a sentence narrower only where the comparison does not widen its family: where it says widens or mixed
	// the sentence keeps that direction, and never says "No change" (C1).
	floor := d == string(rule.Widens) || d == string(rule.Mixed)
	switch {
	case bk && ak && r.before.Verdict == r.after.Verdict && floor:
		tail := openedMoreTail
		if d == string(rule.Mixed) {
			tail = unsureMoreTail
		}
		out.After, out.Direction = out.After+". "+tail, d
	case bk && ak && r.before.Verdict == r.after.Verdict:
		out.After, out.Direction = sameWords(r.before.Verdict), string(rule.Narrows)
		if r.places == 0 && r.before.Verdict == agentdiff.Refuses {
			out.After = alreadyRefused
		}
	case bk && ak && rank(r.after.Verdict) < rank(r.before.Verdict):
		out.Direction = string(rule.Narrows)
	case bk && ak:
		out.Direction = string(rule.Widens)
	}
	if floor {
		out.Direction = d
	}
	if out.Direction == string(rule.Narrows) && unordered {
		out.Direction = string(rule.Mixed)
	}
	if why := unreadWhy(r, bk, ak); why != "" {
		out.Note = unreadNote + why
	}
	return out, true
}

// unreadWhy is the reason a side of the entry was not read, "" when both were.
func unreadWhy(r entryReading, bk, ak bool) string {
	switch {
	case !ak:
		return r.after.Why
	case !bk:
		return r.before.Why
	}
	return ""
}

// factPlace is the one place a probe asks for an entry the file's reading resolves itself.
func factPlace(key, entry, cwd, home string) (agentdiff.Place, bool) {
	switch {
	case isPattern(key, entry):
		return agentdiff.Place{}, false
	case key == "fs.deny_read" || key == "fs.ask_read":
		at, why := fsPath(entry, cwd, home)
		return agentdiff.Place{Op: agentdiff.OpRead, At: at}, why == ""
	case strings.HasPrefix(key, "fs."):
		at, why := fsPath(entry, cwd, home)
		return agentdiff.Place{Op: agentdiff.OpWrite, At: at}, why == ""
	case strings.HasPrefix(key, "net."):
		at := strings.TrimPrefix(entry, "tcp://")
		return agentdiff.Place{Op: agentdiff.OpConnect, At: at}, !strings.ContainsAny(at, "*/@ ") && strings.Contains(at, ":")
	}
	return agentdiff.Place{}, false
}

// factAsk is what a preview asks the helper beside the comparison: the entries the change adds or removes, and the
// places no entry names that a sentence or a check reads. probes maps an entry to the place the file's reading gives it.
type factAsk struct {
	entries []agentdiff.Entry
	places  []agentdiff.Place
	probes  map[agentdiff.Entry]agentdiff.Place
	// unread says why nothing was asked, where it was not for want of entries to ask about.
	unread string
}

// askFacts is the ask for the change from before to after, with the extra places (an event's file). Over the helper's
// cap nothing is asked: every sentence then keeps the file's own reading, and says so.
func (s *Service) askFacts(cc CheckContext, before, after []byte, extra ...agentdiff.Place) factAsk {
	return s.askFactsOf(cc, rawChanges(before, after), s.restOf(after, cwdOf(cc)), extra...)
}

// cwdOf is the folder a check context's relative entries are read in.
func cwdOf(cc CheckContext) string {
	if cc.Cwd != "" {
		return cc.Cwd
	}
	return filepath.Dir(cc.Contract)
}

// askFactsOf is askFacts for the changes given, with the live blocks' reading of the file as it stands (rest).
func (s *Service) askFactsOf(cc CheckContext, changes []rule.Change, rest map[string][]string, extra ...agentdiff.Place) factAsk {
	cwd := cwdOf(cc)
	a := factAsk{probes: map[agentdiff.Entry]agentdiff.Place{}}
	for _, c := range changes {
		e := agentdiff.Entry{Key: c.Key, Spelling: c.Entry}
		if slices.Contains(a.entries, e) {
			continue
		}
		a.entries = append(a.entries, e)
		if pl, ok := factPlace(c.Key, c.Entry, cwd, s.Home); ok {
			a.probes[e] = pl
			if !slices.Contains(a.places, pl) {
				a.places = append(a.places, pl)
			}
		}
	}
	for _, c := range changes {
		blockOf(c, cwd, s.Home, rest, func(key, entry string) bool {
			if e := (agentdiff.Entry{Key: key, Spelling: entry}); !slices.Contains(a.entries, e) {
				a.entries = append(a.entries, e)
			}
			return false
		})
	}
	for _, pl := range extra {
		if !slices.Contains(a.places, pl) {
			a.places = append(a.places, pl)
		}
	}
	if len(a.entries) > maxAsked || len(a.places) > maxAsked {
		return factAsk{unread: overCapWhy} // more than the helper reads in one request: the file's own reading stands, and says so
	}
	return a
}

// allowedAfterFor is the reading the live blocks drop a block by: the compiled rules, read at the tier a live run runs
// at, allow the place of an entry once the change is made. It says yes only where the preview was compared, the run runs
// at the tier the helper read the facts at (the tier of the new text's table, which a pin in the text may change from the
// recorded run's), and every place of the entry is allowed after.
func (p *ChangePlan) allowedAfterFor(s *Service) allowedAfter {
	if !p.compared || p.afterTier == "" {
		return nil
	}
	return func(run, key, entry string) bool {
		if st, err := readStart(filepath.Join(s.Ledger, run)); err != nil || st.Tier != p.afterTier {
			return false
		}
		return p.allowsAfter(key, entry)
	}
}

// allowsAfter says the entry has places and the table after allows each.
func (p *ChangePlan) allowsAfter(key, entry string) bool {
	n := 0
	for _, f := range p.facts {
		if f.Entry != (agentdiff.Entry{Key: key, Spelling: entry}) {
			continue
		}
		if f.At == "" || f.After.Verdict != agentdiff.Allows {
			return false
		}
		n++
	}
	return n > 0
}
