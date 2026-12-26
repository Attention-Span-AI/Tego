// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// This file is the one place a written change gets its direction: the two compiled tables, ordered family by family
// (pkg/spec/agentdiff). The dashboard's rule service, tego rule, tego rules edit, tego rules import and tego setup all
// take it from here, so the page, the command line and the journal say one thing of one change. The text's own reading
// (direction.go) and the action's word (actionDirection) follow no profile, glob or link and decide nothing.

// CompiledDirection is rows' one direction, and the sentence that says what decided it: the families that changed, each
// with the way it moved.
func CompiledDirection(rows []agentdiff.Result) (Direction, string) {
	d, _ := agentdiff.Fold(rows)
	var parts []string
	for _, r := range rows {
		switch r.Direction {
		case agentdiff.Narrowed:
			parts = append(parts, r.Family+" narrowed")
		case agentdiff.Widened:
			parts = append(parts, r.Family+" widened")
		case agentdiff.CannotClassify:
			parts = append(parts, r.Family+" changed and cannot be ordered")
		case agentdiff.Unchanged:
		}
	}
	why := "the compiled contract before and after: "
	if len(parts) == 0 {
		why += "nothing it allows changed"
	} else {
		why += strings.Join(parts, ", ")
	}
	return Direction(d), why
}

// JournaledDirection is the word a change is journaled with: d, except that a widening in which a family also gives
// something up (agentdiff.Result.Swapped) is mixed. No gate reads it: an undo's direction is computed again from its
// two texts.
func JournaledDirection(d Direction, rows []agentdiff.Result) Direction {
	if d == Widens && slices.ContainsFunc(rows, func(r agentdiff.Result) bool { return r.Swapped }) {
		return Mixed
	}
	return d
}

// Comparison is what a change of a contract does to the next run, read from its two compiled tables.
type Comparison struct {
	// Direction gates the change (anything but Narrows is confirmed first); Journal is the word its history gets.
	Direction, Journal Direction
	// Why says what decided Direction (CompiledDirection's sentence).
	Why string
	// More names what the next run may newly do and Less what it no longer may, in agentdiff's words (NewlyAllowed and
	// NoLongerAllowed); Unordered the families that changed and cannot be ordered.
	More, Less, Unordered []string
}

// CompareTables compares the table a contract compiles to before a change with the one it compiles to after it.
func CompareTables(before, after *agent.RuleTable) Comparison {
	rows := agentdiff.Compare(before, after)
	var c Comparison
	c.Direction, c.Why = CompiledDirection(rows)
	c.Journal = JournaledDirection(c.Direction, rows)
	for _, r := range rows {
		c.More, c.Less = append(c.More, r.NewlyAllowed...), append(c.Less, r.NoLongerAllowed...)
		if r.Direction == agentdiff.CannotClassify {
			c.Unordered = append(c.Unordered, r.Family)
		}
	}
	return c
}

// beforeWords are the asides that say how a newly allowed thing was before the change.
var beforeWords = strings.NewReplacer(" (it was refused)", "", " (they were refused)", "", " (no longer refused by exec.deny)", "",
	"Run commands the command rules refused before", "Run commands the new command rules refuse")

// LossWords says one of Less: the words are those of the change's undo, so an aside about the rules before it goes.
func LossWords(grant string) string { return beforeWords.Replace(grant) }
