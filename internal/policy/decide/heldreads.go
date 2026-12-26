// SPDX-License-Identifier: AGPL-3.0-only

package decide

import (
	"path/filepath"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// This file is held reads' floor in the decision core (ADR 0069 D3): what a read open the open deputy completes is
// refused for, asked of the object the deputy reached. The supervisor asks it of every held read open
// (supervisor held_reads.go), and Evaluate of a read at a tier whose runs hold their reads, so compile --test and the
// run answer alike (ADR 0028: one model).

// HeldReadIndex is a table's held-read floor, indexed once: its queries allocate one folded copy of the path and
// nothing else. A nil index refuses nothing.
type HeldReadIndex struct {
	rt     *agent.RuleTable
	pinned map[HeldReadID]string
	// literal is every literal deny_read name rule (a built-in home path, a glob with no metacharacter left after its
	// escapes), ASCII folded, to its rule; globs are the rest, as compiled and folded.
	literal map[string]string
	globs   []heldGlob
	// exempt is ADR 0043 D3's exemptions of the built-in .env names: folded final names in each canonical directory.
	exempt map[string]map[string]bool
}

type heldGlob struct{ pattern, folded, rule string }

// HeldReadID identifies a live object. The caller retains its descriptor so an
// unlinked inode cannot be recycled while the index is in use.
type HeldReadID struct{ Dev, Ino uint64 }

// HeldReadPin is a launch-pinned object and the entry that refuses its reads.
type HeldReadPin struct {
	ID   HeldReadID
	Rule string
}

// NewHeldReadIndex indexes rt's held-read floor (agent.RuleTable.Reads), nil for a nil table.
func NewHeldReadIndex(rt *agent.RuleTable, pins ...HeldReadPin) *HeldReadIndex {
	if rt == nil {
		return nil
	}
	x := &HeldReadIndex{rt: rt, literal: map[string]string{}, pinned: map[HeldReadID]string{}}
	for _, p := range pins {
		x.pinned[p.ID] = p.Rule
	}
	for _, p := range rt.Reads.Patterns {
		if lit, ok := literalPattern(p.Pattern); ok {
			if _, dup := x.literal[agent.FoldName(lit)]; !dup {
				x.literal[agent.FoldName(lit)] = p.Rule
			}
			continue
		}
		x.globs = append(x.globs, heldGlob{pattern: p.Pattern, folded: agent.FoldName(p.Pattern), rule: p.Rule})
	}
	for _, e := range rt.Reads.Exempt {
		if x.exempt == nil {
			x.exempt = map[string]map[string]bool{}
		}
		if x.exempt[e.Parent] == nil {
			x.exempt[e.Parent] = map[string]bool{}
		}
		x.exempt[e.Parent][e.Name] = true
	}
	return x
}

// literalPattern is a filepath.Match pattern's literal path when it has no metacharacter but escaped ones.
func literalPattern(p string) (string, bool) {
	out := make([]byte, 0, len(p))
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '\\':
			if i+1 == len(p) {
				return "", false
			}
			i++
			out = append(out, p[i])
		case '*', '?', '[':
			return "", false
		default:
			out = append(out, c)
		}
	}
	return string(out), true
}

// Refusal is the held-read floor of a read open of the object at path, a clean absolute canonical path (dir: the
// object is a directory). It refuses, naming the entry:
//
//	(a) an object at or beneath a deny_read entry that is the nearest entry deciding a read there, whether the
//	    Landlock ruleset enforces it or not (nested in a write entry): a nested target directory itself included;
//	(c) an object a deny_read name rule covers, whenever it was made: a RuleTable.Reads.Patterns entry at it or at an
//	    ancestor, ASCII folded too, or, for a file, a built-in .env name beneath one of the .env scan's roots outside
//	    the dependency directories (ADR 0043 Terms, F3), unless D3 exempts it. A climb that cannot decide within
//	    agent.MaxWalk refuses (fail closed). A write entry nearer the object than the ancestor a name rule matched
//	    reopens its own subtree, as it does under (a).
//
// rules is the table's resolved advisory list where the caller has one (the supervisor's), nil to ask the table by
// scan. RefusalOn also checks (b), the launch-pinned identity; (d), tego's own
// state, is the supervisor's (ownStateOf).
func (x *HeldReadIndex) Refusal(rules *AdvisoryList, path string, dir bool) (rule string, refused bool) {
	return x.RefusalOn(rules, path, dir, HeldReadID{})
}

// RefusalOn checks the retained launch identity before the object's current name.
// This also refuses a hard-link alias or a nameless reopened descriptor.
func (x *HeldReadIndex) RefusalOn(rules *AdvisoryList, path string, dir bool, id HeldReadID) (rule string, refused bool) {
	if x != nil {
		if rule, ok := x.pinned[id]; ok {
			return rule, true
		}
	}
	if x == nil || path == "" || path[0] != '/' {
		return "", false
	}
	// reopen is how many steps above the object the nearest write entry deciding a read there lies, -1 for none: a
	// name rule matched farther up is outvoted by it, as (a)'s nearest entry is (SEMANTICS §2), and one matched at the
	// write entry itself or nearer still refuses (a tie goes to the deny_read, fail closed).
	reopen := -1
	if rules != nil {
		if d := nearestReadIn(rules, path); d != nil {
			if d.DenyRead {
				return d.Name, true
			}
			reopen = advisorySteps(d.Path, path)
		}
	} else if i, ok := heldNearestRead(x.rt, path); ok {
		if x.rt.FS[i].Kind == agent.FSDenyRead {
			return x.rt.FS[i].RuleName(), true
		}
		reopen, _ = ruleSteps(x.rt.FS[i], path)
	}
	if rule, ok := x.nameRefusal(path, dir, reopen); ok {
		return rule, true
	}
	// The same object under the other names the mount table gives the name rules' scope roots (Reads.Aliases): a held
	// read at an alias is asked as the name it shows too, so a file made during the run is refused under every name.
	for _, a := range x.rt.Reads.Aliases {
		if q, ok := underAlias(path, a.Alias, a.Original); ok {
			if rule, ok := x.nameRefusal(q, dir, reopen); ok {
				return rule, true
			}
		}
	}
	return "", false
}

// underAlias is path, at or beneath alias, under original instead, and whether it lies there.
func underAlias(path, alias, original string) (string, bool) {
	switch {
	case path == alias:
		return original, true
	case alias == "/":
		return original + path, true
	case len(path) > len(alias) && path[len(alias)] == '/' && path[:len(alias)] == alias:
		if original == "/" {
			return path[len(alias):], true
		}
		return original + path[len(alias):], true
	}
	return "", false
}

// nameRefusal is (c) of RefusalOn for one spelling of the object, path, with reopen the steps to the write entry
// deciding a read there (-1 for none).
func (x *HeldReadIndex) nameRefusal(path string, dir bool, reopen int) (rule string, refused bool) {
	folded := agent.FoldName(path)
	if len(x.literal) > 0 || len(x.globs) > 0 {
		for end, steps := len(path), 0; end > 0 && (reopen < 0 || steps <= reopen); steps++ {
			q, fq := path[:end], folded[:end]
			if r, ok := x.literal[fq]; ok {
				return r, true
			}
			for _, g := range x.globs {
				if ok, _ := filepath.Match(g.pattern, q); ok {
					return g.rule, true
				}
				if ok, _ := filepath.Match(g.folded, fq); ok {
					return g.rule, true
				}
			}
			end = lastSlash(path, end)
		}
	}
	if dir || len(x.rt.Reads.Names) == 0 {
		return "", false
	}
	i := len(path) - 1
	for i > 0 && path[i] != '/' {
		i--
	}
	name, parent := path[i+1:], path[:i]
	if parent == "" {
		parent = "/"
	}
	for j := range x.rt.Reads.Names {
		e := &x.rt.Reads.Names[j]
		if !e.Matches(name) {
			continue
		}
		if x.exempt[parent][folded[i+1:]] {
			return "", false
		}
		scope, _, covered, unresolved := agent.NameClimbDir(e.Scopes, parent)
		switch {
		case unresolved:
			return e.RuleName(0), true
		case covered:
			return e.RuleName(scope), true
		}
	}
	return "", false
}

// HeldMoveRefused reports whether a rename or a hard link of src to dst, the canonical ends (dir: a directory moves),
// gives a file the table's held reads refuse a name they do not, under which the next run of the same rules could read
// it (supervisor R15d at tier landlock). A file is asked at both names (x.Refusal), and so is a directory that lies in
// a refused one. A directory with refused files beneath it is refused when one of them is an entry's own, which names
// it where it is, or when they are the built-in .env names' and the move takes them out of those names' reach (ADR 0043
// D5); a place that is refused whole takes anything. Files beneath a directory are the entries of the table, never a
// scan: one made since the run started is not seen there. rules is Refusal's, and why the reason of the operation.
func (ix *FSIndex) HeldMoveRefused(x *HeldReadIndex, rules *AdvisoryList, src, dst string, dir bool, why record.Reason) (rule string, reason record.Reason, refused bool) {
	if ix == nil || ix.heldRows == nil || x == nil || src == "" || src == dst {
		return "", "", false
	}
	rule, refused = x.Refusal(rules, src, dir)
	if !refused && dir {
		rule, why, refused = ix.heldBeneath(src, dst, why)
	}
	if !refused {
		return "", "", false
	}
	if _, covered := x.Refusal(rules, dst, dir); covered {
		return "", "", false
	}
	return rule, why, true
}

// heldBeneath is HeldMoveRefused's question of the entries beneath the directory src.
func (ix *FSIndex) heldBeneath(src, dst string, why record.Reason) (rule string, reason record.Reason, refused bool) {
	if ix.move.scan {
		r, ok := ix.rt.DenyReadMoveTarget(src, true) // a spelling no index holds: any entry there refuses
		return r.RuleName(), why, ok
	}
	if i := ix.heldRows.below(src); i >= 0 {
		return ix.rt.FS[i].RuleName(), why, true
	}
	if ix.move.below(src) < 0 {
		return "", "", false
	}
	m, refused := ix.heldNames.MoveRefused(src, dst)
	if !refused {
		return "", "", false
	}
	r := nameMoveRefusal(ix.heldNames, m)
	return r.Rule, r.Reason, true
}

// heldByName reports whether the built-in .env names cover the file the entry r names, so they find it again wherever
// its directory moves within their scopes.
func (ix *FSIndex) heldByName(r *agent.FSRule) bool {
	if !r.BuiltIn && !r.Regular {
		return false
	}
	_, declared := ix.heldNames.Match(r.Path, false)
	_, landed := ix.heldNames.Match(r.Canonical(), false)
	return declared || landed
}

// heldMoveRefusal is HeldMoveRefused as Evaluate's answer for the rename or link a of src to dst at tier, on the
// indexes held gives.
func heldMoveRefusal(rt *agent.RuleTable, a agent.Action, src, dst string, tier backend.Tier, held func() (*FSIndex, *HeldReadIndex)) (agent.EvalResult, bool) {
	if tier != backend.TierLandlock || !rt.ReadsHeldAt(tier) {
		return agent.EvalResult{}, false
	}
	ix, x := held()
	rule, why, refused := ix.HeldMoveRefused(x, nil, src, dst, a.Kind == agent.ActionFSRename && a.Dir, agent.FSReason(a.Kind))
	return agent.EvalResult{Verdict: agent.VerdictRefused, Rule: rule, Reason: why}, refused
}

// lastSlash is the length of path[:end]'s parent: the position of the last "/" before end, 1 for a parent of "/"
// itself, and 0 once "/" was asked.
func lastSlash(path string, end int) int {
	if end == 1 {
		return 0
	}
	for i := end - 1; i > 0; i-- {
		if path[i] == '/' {
			return i
		}
	}
	return 1
}

// heldNearestRead is nearestReadDeciding with no walk bound: a held read is decided in userspace on the object's
// whole path, as Landlock checks every rule up to the root, however deep (evalFSLandlock).
func heldNearestRead(rt *agent.RuleTable, path string) (int, bool) {
	best, bestSteps := -1, 0
	for i := range rt.FS {
		if k := rt.FS[i].Kind; k != agent.FSWrite && k != agent.FSDenyRead {
			continue
		}
		n, covered := ruleSteps(rt.FS[i], path)
		if !covered {
			continue
		}
		if best < 0 || n < bestSteps {
			best, bestSteps = i, n
		}
	}
	return best, best >= 0
}
