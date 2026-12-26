// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"slices"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// A change's direction is the compiled comparison's: both texts are compiled and agentdiff orders each family of the
// two tables (rule.CompiledDirection, which the command line uses too). The edit core's lexical model
// (internal/check/rule direction.go) words the change ("Asks you before it reads X") but does not decide which way it
// moves what the next run may do: it follows no profile, glob or link, and it must never show a looser rule as
// tighter. Only a test compiler (Service.Compile, Service.Check), which returns no table, leaves the lexical direction
// in place.

// keyFamilies are the compiled families an edited list's words are about, for the direction of one sentence.
var keyFamilies = map[string][]string{
	"fs.write":      {"filesystem", "filesystem approvals", "filesystem protection"},
	"fs.deny_read":  {"filesystem", "filesystem approvals", "filesystem protection"},
	"fs.ask_read":   {"filesystem", "filesystem approvals", "filesystem protection", "approval configuration"},
	"fs.ask":        {"filesystem", "filesystem approvals", "filesystem protection", "approval configuration"},
	"fs.deny_write": {"filesystem", "filesystem approvals", "filesystem protection"},
	// An exec.allow entry with words ("git status") is a command rule, and so is every exec.deny and exec.ask entry: each
	// moves the program arguments family. A deny or ask list can also decide whether exec.allow restricts images at all
	// (ExecSection.DenyList), which is the programs family's.
	"exec.allow": {"programs", "program arguments"},
	"exec.deny":  {"programs", "program arguments"},
	"exec.ask":   {"programs", "program arguments"},
	"net.allow":  {"destinations"},
	"net.ask":    {"destination approvals", "approval configuration"},
}

// sentenceDirection is the direction of one sentence about the list key: the compiled families that list's words are
// about, folded alone, and never narrowing while any family of the change cannot be ordered: a sentence agrees with the
// overall direction, so the sentence naming an entry never says "narrows" beside a change the comparison calls mixed.
// A key no family is known for is mixed: it is never called narrowing without a comparison.
func sentenceDirection(rows []agentdiff.Result, key string) rule.Direction {
	fams, ok := keyFamilies[key]
	if !ok {
		return rule.Mixed
	}
	var own []agentdiff.Result
	for _, r := range rows {
		if slices.Contains(fams, r.Family) {
			own = append(own, r)
		}
	}
	d, _ := agentdiff.Fold(own)
	if d == agentdiff.OverallNarrows && hasUnordered(rows) {
		return rule.Mixed
	}
	return rule.Direction(d)
}

// hasUnordered says some family changed that the comparison cannot order.
func hasUnordered(rows []agentdiff.Result) bool {
	return slices.ContainsFunc(rows, func(r agentdiff.Result) bool { return r.Direction == agentdiff.CannotClassify })
}

// sentenceUnchanged says every compiled family the list's words are about came out equal.
func sentenceUnchanged(rows []agentdiff.Result, key string) bool {
	fams, ok := keyFamilies[key]
	if !ok || hasUnordered(rows) {
		return false
	}
	seen := false
	for _, r := range rows {
		if slices.Contains(fams, r.Family) {
			seen = true
			if r.Direction != agentdiff.Unchanged {
				return false
			}
		}
	}
	return seen
}

// sentencesOf is the change's sentences for a page, each in the direction the compiled comparison gives it, and a rule
// the comparison shows unchanged worded so. Where nothing was compared (the previous file did not compile) every
// sentence is mixed.
func sentencesOf(sentences []rule.Sentence, cmp *ChangePlan) []Sentence {
	var out []Sentence
	for _, sn := range sentences {
		d, after := string(rule.Mixed), sn.After
		if cmp.compared {
			d = string(sentenceDirection(cmp.rows, sn.Key))
			if sentenceUnchanged(cmp.rows, sn.Key) {
				after = noChangeWords
			}
			if s, ok := cmp.factSentence(sn, d, after, hasUnordered(cmp.rows)); ok {
				s.key = sn.Key
				out = append(out, s)
				continue
			}
		}
		out = append(out, Sentence{Before: sn.Before, After: after, Direction: d, key: sn.Key})
	}
	return out
}
