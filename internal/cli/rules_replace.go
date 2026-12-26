// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/subpath"
)

// Saved rules that new ones take the place of (tego rules import, tego setup) are replaced as an edit is: compared with
// the new ones first, in the compiled comparison's words, and written through the writer that keeps the change
// history, so tego rules history lists the replacement and tego rules undo gives the old rules back.

// replacedRules is a file of the user registry that new rules are about to replace.
type replacedRules struct {
	path string // the file
	text []byte // what it holds now
	// guard is where the replacement is journaled, and why says why it cannot be ("" when it can).
	guard rulefile.Guard
	why   string
	// compared is the new text compare was given: no other text is written, so what was said is what is saved.
	compared []byte
}

// openReplaced reads the saved rules at path. Rules that cannot be read are not replaced: their text could not be kept.
func openReplaced(m *config.Machine, path string) (*replacedRules, error) {
	r := &replacedRules{path: path}
	r.guard, r.why = editGuard(m)
	if r.why == "" {
		f, err := rulefile.Read(path, r.guard)
		if err == nil {
			r.text = f.Text
			return r, nil
		}
		r.why = "the writer that keeps the history refuses this file: " + err.Error()
	}
	text, err := readRulesPath(path)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read, so its text could not be kept (%w): move it away first", path, err)
	}
	r.text = text
	return r, nil
}

// compare compiles the rules there now and text in dir, the folder the agent starts in, both as the file at r.path, and
// says in lines what the next run may do more and less. The direction is the journal's word: mixed wherever something
// could not be compared.
func (r *replacedRules) compare(ctx context.Context, m *config.Machine, text []byte, dir string) (lines []string, direction rule.Direction) {
	before, after, why := r.compile(ctx, m, text, dir)
	if why != "" {
		return []string{why}, rule.Mixed
	}
	c, left := compareRules(before, after)
	return comparisonLines(c, left...), c.Journal
}

// lastingTemp is the folder for temporary files that outlive a restart: a variable, so that a test compiles rules for a
// folder of its own and not for all that lies in the machine's.
var lastingTemp = "/var/tmp"

// compareAnywhere is compare for rules whose folder nobody knows yet: the lines name what the rules name by that
// folder the same way (./out). An empty folder stands in for it, one the other text does not hold: under a granted
// /tmp, new rules that allow the agent's own folder would seem to allow nothing new.
func (r *replacedRules) compareAnywhere(ctx context.Context, m *config.Machine, text []byte) (lines []string, direction rule.Direction) {
	for _, parent := range []string{os.TempDir(), lastingTemp, m.Home} {
		dir, remove, err := emptyFolder(parent)
		if err != nil {
			continue
		}
		before, after, why := r.compile(ctx, m, text, dir)
		remove()
		if why != "" {
			return []string{why}, rule.Mixed
		}
		if before.holds(dir) && after.namesOwnFolder() || after.holds(dir) && before.namesOwnFolder() {
			continue
		}
		before, after = before.anywhere(), after.anywhere()
		c, left := compareRules(before, after)
		words := relativeWords(dir, before.table, after.table)
		relative := false
		for _, grants := range [][]string{c.More, c.Less} {
			for i, g := range grants {
				grants[i] = words(g)
				relative = relative || grants[i] != g
			}
		}
		lines = comparisonLines(c, left...)
		if relative {
			lines = append(lines, "./ is the folder the agent is started in")
		}
		return lines, c.Journal
	}
	r.compared = text
	return []string{"The new rules were not compared with the ones there now, because Tego found no folder to compare them in: read the new ones first"}, rule.Mixed
}

// emptyFolder makes an empty folder in parent and returns its path with no link in it, and what removes it.
func emptyFolder(parent string) (dir string, remove func(), err error) {
	made, err := os.MkdirTemp(parent, "tego-import-")
	if err != nil {
		return "", nil, err
	}
	remove = func() { _ = os.RemoveAll(made) }
	if dir, err = filepath.EvalSymlinks(made); err != nil {
		remove()
		return "", nil, err
	}
	return dir, remove, nil
}

// comparedRules are rules compiled for the comparison: the table, and the entries it does not show because something is
// not on this machine.
type comparedRules struct {
	table *agent.RuleTable
	// left are the entries that name what is not here.
	left []string
	// refused are the fs.deny_write entries, and rowless those the table has no row for: a refused write has one only
	// where the rules let the agent write or ask to.
	refused, rowless []string
	// unplaced says why a rowless entry may refuse writes all the same: a write entry is left out, or the folder the
	// rules are for is not known (anywhere). It is "" when such an entry refuses nothing.
	unplaced string
}

// anywhere is c, compiled in a folder that only stands in for the agent's: there an entry named from that folder and one
// written in full never meet, though they may where the agent runs.
func (c comparedRules) anywhere() comparedRules {
	if c.unplaced == "" {
		c.unplaced = "Tego does not know the folder the agent starts in"
	}
	return c
}

// newComparedRules is c, compiled to rt, whose loading and compiling said ds.
func newComparedRules(c *agent.Contract, rt *agent.RuleTable, ds []agent.Diagnostic) comparedRules {
	r := comparedRules{table: rt, left: entriesLeftOut(ds)}
	if c.FS == nil {
		return r
	}
	if slices.ContainsFunc(r.left, func(e string) bool { return strings.HasPrefix(e, "fs.write ") }) {
		r.unplaced = "a folder that fs.write names is not here"
	}
	rows := slices.Concat(rt.DenyWrite, rt.AskDenyWrite)
	for _, raw := range c.FS.DenyWrite {
		entry := "fs.deny_write " + strconv.Quote(raw)
		r.refused = append(r.refused, entry)
		if !slices.ContainsFunc(rows, func(row agent.FSRule) bool { return !row.BuiltIn && row.Raw == raw }) {
			r.rowless = append(r.rowless, entry)
		}
	}
	return r
}

// compile compiles the rules there now and text in dir; why is the sentence for a person when one does not compile.
func (r *replacedRules) compile(ctx context.Context, m *config.Machine, text []byte, dir string) (before, after comparedRules, why string) {
	r.compared = text
	one := func(text []byte) (comparedRules, error) {
		c, _, err := compiledTable(ctx, m, r.path, text, agent.WithCwd(dir), agent.DeferMissingPaths())
		return c, err
	}
	before, err := one(r.text)
	if err != nil {
		return before, after, "The rules there now have a mistake in them, so the new ones were not compared with them: read the new ones first"
	}
	if after, err = one(text); err != nil {
		return before, after, "The new rules do not compile here yet, so they were not compared with the ones there now"
	}
	return before, after, ""
}

// leftOutEntry is the entry a diagnostic of a missing path or program begins with: fs.write "./out/logs/".
var leftOutEntry = regexp.MustCompile(`^(?:[a-z_.]+|mcp "(?:[^"\\]|\\.)*" command) "(?:[^"\\]|\\.)*"`)

// entriesLeftOut are the entries ds says name nothing on this machine, each once. The compiler leaves them out of the
// table, except a refused write, whose row stays while the entry it lies in has one (comparedRules.rowless).
func entriesLeftOut(ds []agent.Diagnostic) []string {
	var out []string
	for _, d := range ds {
		if d.Code != agent.CodePathMissing && d.Code != agent.CodeExecNotOnPath {
			continue
		}
		e := leftOutEntry.FindString(d.Message)
		if e != "" && !strings.HasPrefix(e, "fs.deny_write ") && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// holds reports whether a write or ask entry of the rules holds dir, one that does not name it from the agent's folder.
func (c comparedRules) holds(dir string) bool {
	return slices.ContainsFunc(c.places(), func(r agent.FSRule) bool {
		return !relativeEntry(r.Raw) && (subpath.Within(dir, r.Path) || subpath.Within(dir, r.Resolved))
	})
}

// namesOwnFolder reports whether a write or ask entry of the rules is named from the folder the agent starts in.
func (c comparedRules) namesOwnFolder() bool {
	return slices.ContainsFunc(c.places(), func(r agent.FSRule) bool { return relativeEntry(r.Raw) })
}

// places are the places the rules let the agent write in, or ask to.
func (c comparedRules) places() []agent.FSRule {
	return slices.DeleteFunc(slices.Concat(c.table.FS, c.table.FSAsk), func(r agent.FSRule) bool {
		return r.Kind != agent.FSWrite && r.Kind != agent.FSAsk
	})
}

// relativeEntry reports whether a rule's entry is a path taken from the folder the agent starts in.
func relativeEntry(raw string) bool { return raw != "" && raw[0] != '/' && raw[0] != '~' }

// relativeWords is the wording of a grant for rules compiled in dir, a stand-in for the folder the agent starts in: a
// path an entry names from that folder is written as the entry has it, and any other path in dir from "./".
func relativeWords(dir string, tables ...*agent.RuleTable) func(grant string) string {
	entries := map[string]string{} // by the path the entry compiled to
	add := func(raw string, paths ...string) {
		if !relativeEntry(raw) {
			return
		}
		e := filepath.Clean(raw)
		switch {
		case e == ".":
			e = "./"
		case e != ".." && !strings.HasPrefix(e, "../"):
			e = "./" + e
		}
		for _, p := range paths {
			entries[p] = e
		}
	}
	for _, t := range tables {
		for _, r := range slices.Concat(t.FS, t.FSAsk, t.DenyWrite, t.AskDenyWrite) {
			add(r.Raw, r.Path, r.Resolved)
		}
		for _, r := range t.Exec {
			if strings.Contains(r.Raw, "/") { // a bare name is looked up on PATH
				add(r.Raw, r.Path)
			}
		}
	}
	return func(grant string) string {
		i := strings.Index(grant, " /") // the path is what follows the verb, with an aside behind it or nothing
		if i < 0 {
			return grant
		}
		verb, rest := grant[:i+1], grant[i+1:]
		best := ""
		for p := range entries {
			if len(p) > len(best) && (rest == p || strings.HasPrefix(rest, p+" ")) {
				best = p
			}
		}
		if best != "" {
			return verb + entries[best] + rest[len(best):]
		}
		if below, ok := strings.CutPrefix(rest, dir+"/"); ok {
			return verb + "./" + below
		}
		return grant
	}
}

// leftOut are entries only one of two compared rules has and the comparison does not show, with the title that says why.
type leftOut struct {
	title   string
	entries []string
}

// compareRules compares two compiled rules. With an entry left out the change is mixed, since nothing shows which way
// the entry moves it.
func compareRules(before, after comparedRules) (c rule.Comparison, left []leftOut) {
	c = rule.CompareTables(before.table, after.table)
	add := func(title string, have, other []string) {
		var only []string
		for _, e := range have {
			if !slices.Contains(other, e) {
				only = append(only, e)
			}
		}
		if len(only) > 0 {
			left = append(left, leftOut{title, only})
			c.Journal = rule.Mixed
		}
	}
	for _, s := range []struct {
		whose       string
		have, other comparedRules
	}{{"the new rules", after, before}, {"the rules there now", before, after}} {
		add("Not compared, because what these entries of "+s.whose+" name is not here:", s.have.left, s.other.left)
		if s.have.unplaced != "" {
			add("Not compared, because "+s.have.unplaced+", and these entries of "+s.whose+" may refuse writes in it:", s.have.rowless, s.other.refused)
		}
	}
	return c, left
}

// titled is title and the items beneath it in words, maxEditGrants at most; nothing when there are none.
func titled(title string, items []string, words func(string) string) []string {
	if len(items) == 0 {
		return nil
	}
	lines := []string{title}
	for i, it := range items {
		if i == maxEditGrants {
			return append(lines, fmt.Sprintf("  and %d more", len(items)-i))
		}
		lines = append(lines, "  "+record.Printable(words(it)))
	}
	return lines
}

// comparisonLines are c in words: what the new rules allow more, what less, and what changed that Tego cannot order.
// left are the entries compareRules left out, which come last.
func comparisonLines(c rule.Comparison, left ...leftOut) []string {
	lines := titled("The new rules allow more than the ones there now:", c.More, moreWords)
	lines = append(lines, titled("The new rules allow less than the ones there now:", c.Less, lessWords)...)
	if len(c.Unordered) > 0 {
		lines = append(lines, "The new rules also change what Tego cannot compare: "+strings.Join(c.Unordered, ", "))
	}
	for _, l := range left {
		lines = append(lines, titled(l.title, l.entries, func(entry string) string { return entry })...)
	}
	if len(lines) == 0 {
		lines = append(lines, "The new rules allow the same as the ones there now")
	}
	return lines
}

// moreWords is a newly allowed thing in the words of a file a person reads.
func moreWords(grant string) string {
	if p, ok := plainGrants[grant]; ok {
		return p
	}
	return grant
}

// plainLosses says plainGrants the other way round: which restriction the new rules have that the ones there now lack.
var plainLosses = map[string]string{
	agentdiff.NoDestinationList: "the rules there now say net: {mode: open}, and the new ones list the destinations",
	agentdiff.NoProgramList:     "the rules there now have no exec.allow list, and the new ones list the programs",
	agentdiff.WholeEnvironment:  "the rules there now have no env.pass list, and the new ones list the variables",
	agentdiff.NoRequestList:     "the rules there now have no net.http list, and the new ones list the requests",
}

// lessWords is a thing the new rules no longer allow, in the words of a file a person reads.
func lessWords(grant string) string {
	if p, ok := plainLosses[grant]; ok {
		return p
	}
	return rule.LossWords(grant)
}

// replace writes text over the rules r read, as change c, and says where the old text is. It writes only the text that
// was compared, and never over rules that changed since r read them.
func (r *replacedRules) replace(ctx context.Context, user string, text []byte, c rulefile.Change) (note string, err error) {
	if !bytes.Equal(r.compared, text) {
		return "", errors.New("the new rules changed since they were compared with the ones there; nothing was written, try again")
	}
	if bytes.Equal(r.text, text) {
		return "The saved rules held this text already, so nothing was written.", nil
	}
	if r.why != "" {
		return r.replaceUnrecorded(user, text)
	}
	c.Via = "cli"
	e, err := rulefile.Replace(ctx, r.guard, r.path, rulefile.Sum(r.text), text, c)
	switch {
	case errors.Is(err, rulefile.ErrStale):
		return "", errors.New("the saved rules changed since they were compared; nothing was written, try again")
	case errors.Is(err, rulefile.ErrJournal) && e != nil:
		return "Not in the change history, so tego rules undo cannot give the old rules back (" + record.Printable(err.Error()) + ").", nil
	case err != nil:
		return "", err
	}
	return recordedWords(e, r.path), nil
}

// replaceUnrecorded is replace where no history can be kept (no ledger root yet, or a file the history's writer
// refuses): the old text is kept beside the file as <file>.bak, and the note says that nothing else holds it.
func (r *replacedRules) replaceUnrecorded(user string, text []byte) (string, error) {
	rel, err := filepath.Rel(user, r.path)
	if err != nil {
		return "", err
	}
	if now, err := readRulesPath(r.path); err != nil || !bytes.Equal(now, r.text) {
		return "", errors.New("the saved rules changed since they were compared; nothing was written, try again")
	}
	if err := replaceGuideFile(user, rel+".bak", r.text, 0o600); err != nil {
		return "", fmt.Errorf("keep the old rules as %s.bak: %w", r.path, err)
	}
	if err := replaceGuideFile(user, rel, text, 0o600); err != nil {
		return "", err
	}
	return "Not in the change history, so tego rules undo cannot give the old rules back (" + record.Printable(r.why) + "); the old text is " +
		record.Printable(r.path) + ".bak.", nil
}

// recordedWords says that the change e of the file at path is in the history, and how its old text comes back.
func recordedWords(e *rulefile.Entry, path string) string {
	return fmt.Sprintf("Recorded in the change history as %s; the old text is %s.\n"+
		"tego rules undo %s gives it back (history and undo list a rules file once a run here has run it).",
		record.Printable(e.ID), record.Printable(e.Bak), shellQuote(path))
}

// saveGuideRules saves rules in the user registry: new ones through the registry's own writer, and over saved ones
// (over, nil for new rules) as change c of them, after the same checks. note says where the replaced text is.
func saveGuideRules(ctx context.Context, sv registry.Save, over *replacedRules, c rulefile.Change) (path, note string, err error) {
	if over == nil {
		path, err = sv.Write()
		return path, "", err
	}
	if path, err = sv.Check(); err != nil {
		return path, "", err
	}
	if sv.Compile != nil {
		if err := sv.Compile(path, sv.Text); err != nil {
			return path, "", err
		}
	}
	note, err = over.replace(ctx, sv.Places.User, sv.Text, c)
	return path, note, err
}
