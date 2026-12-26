// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"reflect"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// This file orders the refusal side of the filesystem families: the compiled deny_read rows (a refusal, or a question
// when AskRead marks an fs.ask_read entry), the deny_write rows and the deny_read patterns. A grant is ordered by
// containment with nothing of another list between (compareNested); a refusal is ordered the other way, by how strict
// the nearest entry at a path is.
//
// The ordering is deliberately smaller than the decision: it claims Narrowed only when every difference is a refusal
// that was added or made stricter in a place where nothing nearer can reopen it, and Widened when a refusal was
// removed or made looser. Anything it cannot prove (a nearer write grant at the same path, a stricter refusal above
// a new weaker one, a changed attribute of an unchanged refusal, another protection field) is CannotClassify. It
// performs no evaluation: it reads the rows the compiler wrote. A refusal is the same whether the built-in list or the
// contract holds the place, so declaring a built-in read refusal changes nothing, and switching the built-in list off
// (deny_read: []) takes its rows away and widens. Its soundness against the decision engine is checked
// by the property test in internal/policy/decide (TestAgentdiffNeverCallsLooserTighter).

// strictness is how much a refusal takes away at its path: 0 none, 1 a question, 2 a refusal.
type strictness int

func rowStrictness(r agent.FSRule) strictness {
	if r.AskRead {
		return 1
	}
	return 2
}

// splitRefusals separates the deny_read rows from the other non-write rows.
func splitRefusals(rows []agent.FSRule) (refusals, rest []agent.FSRule) {
	for _, r := range rows {
		if r.Kind == agent.FSDenyRead {
			refusals = append(refusals, r)
		} else {
			rest = append(rest, r)
		}
	}
	return
}

// merge is the direction of two orderings of one family: a widening anywhere is a widening.
func merge(a, b Result) Result {
	switch {
	case a.Direction == CannotClassify || b.Direction == CannotClassify:
		return unknown()
	case a.Direction == Widened || b.Direction == Widened:
		added := append(slices.Clone(a.NewlyAllowed), b.NewlyAllowed...)
		slices.Sort(added)
		return Result{Direction: Widened, NewlyAllowed: slices.Compact(added)}
	case a.Direction == Narrowed || b.Direction == Narrowed:
		return Result{Direction: Narrowed}
	}
	return Result{Direction: Unchanged}
}

// byPath groups rows by the path they govern, with the attributes that do not order them cleared.
func byPath(rows []agent.FSRule) map[string][]agent.FSRule {
	m := map[string][]agent.FSRule{}
	for _, r := range rows {
		r = fsAuthority(r)
		// A write grant elsewhere decides whether the kernel can enforce a refusal beneath it; that is the
		// grant's own change, ordered by the write family.
		r.Unenforced = false
		p := fsPath(r)
		if !slices.ContainsFunc(m[p], func(have agent.FSRule) bool { return reflect.DeepEqual(have, r) }) {
			m[p] = append(m[p], r)
		}
	}
	return m
}

// withoutRepeats leaves out each declared write refusal that a built-in one repeats: the built-in one refuses at the
// same place and no write entry reopens it.
func withoutRepeats(rows []agent.FSRule) []agent.FSRule {
	return slices.DeleteFunc(slices.Clone(rows), func(r agent.FSRule) bool {
		if r.BuiltIn {
			return false
		}
		r.BuiltIn = true
		return slices.ContainsFunc(rows, func(have agent.FSRule) bool { return reflect.DeepEqual(have, r) })
	})
}

func levelOf(rows []agent.FSRule) strictness {
	var l strictness
	for _, r := range rows {
		l = max(l, rowStrictness(r))
	}
	return l
}

// nearestAbove is the nearest entry strictly above p among the refusal paths and the write grant paths, and whether it
// is a refusal (with its strictness).
// A refusal and a grant at one place read as the refusal.
func nearestAbove(p string, refusals map[string][]agent.FSRule, grants map[string]bool) (level strictness, grant bool) {
	for q := range holders(p) {
		if q == p {
			continue
		}
		step()
		if rows := refusals[q]; len(rows) > 0 {
			return levelOf(rows), false
		}
		if grants[q] {
			return 0, true
		}
	}
	return 0, false
}

// fsRefusals orders the deny_read rows of two tables. ag and bg are their write grants. ok is false when the change
// cannot be ordered.
func fsRefusals(a, b, ag, bg []agent.FSRule) (Result, bool) {
	am, bm := byPath(a), byPath(b)
	aGrants, bGrants := placesOf(ag, fsPath), placesOf(bg, fsPath)
	var tight, loose []string
	paths := map[string]bool{}
	for p := range am {
		paths[p] = true
	}
	for p := range bm {
		paths[p] = true
	}
	for p := range paths {
		la, lb := levelOf(am[p]), levelOf(bm[p])
		if la == lb {
			if la != 0 && !reflect.DeepEqual(am[p], bm[p]) {
				return Result{}, false // an attribute of an unchanged refusal differs
			}
			continue
		}
		if aGrants[p] || bGrants[p] {
			return Result{}, false // a grant at the same place: which one decides is not ordered here
		}
		if lb > la {
			// The nearest entry above, before the change, must not refuse more than the new row does.
			if above, grant := nearestAbove(p, am, aGrants); la == 0 && !grant && above > lb {
				return Result{}, false
			}
			tight = append(tight, p)
			continue
		}
		// A row that goes where a stricter refusal still covers its path (the question beneath a folder that is now
		// refused) loses nothing: the nearest entry above, with no grant between, refuses at least as much.
		if lb == 0 {
			if above, grant := nearestAbove(p, bm, bGrants); !grant && above >= la {
				continue
			}
		}
		switch {
		case la == 1:
			loose = append(loose, "Read "+p+" without asking")
		case lb == 1:
			loose = append(loose, "Read "+p+" after asking (it was refused)")
		default:
			loose = append(loose, "Read "+p+" (it was refused)")
		}
	}
	switch {
	case len(loose) > 0:
		slices.Sort(loose)
		return Result{Direction: Widened, NewlyAllowed: slices.Compact(loose)}, true
	case len(tight) > 0:
		return Result{Direction: Narrowed}, true
	}
	return Result{Direction: Unchanged}, true
}

// fsProtection orders the protection family: the deny_write rows (writes refused beneath a grant), the approval
// scope's protected rows and the deny_read patterns, each only a refusal, so one added narrows and one removed widens,
// except an approval scope's row that goes together with its scope (writeRefusals). Every other field of the family, and
// a changed attribute of a row that stayed, cannot be ordered. The git directories are among those: one more refuses
// symbolic links in it and lets its files be moved into the others, so a change of the list goes both ways; so are the
// write entries inside them (RuleTable.GitDirLifts), beneath which the rule does not hold, which the filesystem family
// reads as no wider when a write entry above covers them.
func fsProtection(a, b *agent.RuleTable) Result {
	for _, f := range []string{"DenyWriteLinked", "GitDirs", "NameDeny", "NameExempt", "NameLeftOut", "OwnState", "OwnReadable", "AbsentDenyRead", "AskReadRelaxes", "BuiltInRows", "RootOnlyPlaces"} {
		if !compiledEqual(fieldValue(a, f), fieldValue(b, f), map[equalPointerPair]bool{}) {
			return unknown()
		}
	}
	if !slices.Equal(a.GitDirLifts(), b.GitDirLifts()) {
		return unknown()
	}
	// The held-read record repeats the deny_read patterns and lists the refusals inside a write entry; both are
	// ordered below, and the rest of it (mode, name rules, aliases) must be equal.
	ra, rb := a.Reads, b.Reads
	ra.Patterns, ra.Nested, rb.Patterns, rb.Nested = nil, nil, nil, nil
	if !reflect.DeepEqual(ra, rb) {
		return unknown()
	}
	var out Result
	out.Direction = Unchanged
	writes, ok := writeRefusals(a, b)
	if !ok {
		return unknown()
	}
	out = merge(out, writes)
	patterns := func(t *agent.RuleTable) []string {
		var out []string
		for _, p := range append(slices.Clone(t.DenyReadPatterns), t.Reads.Patterns...) {
			out = append(out, p.Pattern+"\x00"+p.Rule)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	pa, pb := patterns(a), patterns(b)
	// Which entry holds a place, a built-in one or a declared one, is its rule's name: the place decides what is held.
	nested := func(t *agent.RuleTable) map[string]agent.NestedRead {
		m := map[string]agent.NestedRead{}
		for _, n := range t.Reads.Nested {
			n.Pos, n.Rule, n.BuiltIn = agent.Pos{}, "", false
			m[nestedKey(n.Path, n.Resolved)] = n
		}
		return m
	}
	na, nb := nested(a), nested(b)
	for k, n := range nb {
		if old, had := na[k]; had && !reflect.DeepEqual(old, n) {
			return unknown()
		}
	}
	out = merge(out, order(readsOpened(b, a, nb, na), readsOpened(a, b, na, nb)))
	var added, removed []string
	before, after := setOf(pa), setOf(pb)
	for _, p := range pb {
		if !before.has(p) {
			added = append(added, p)
		}
	}
	for _, p := range pa {
		if !after.has(p) {
			removed = append(removed, "Read files matching "+strings.SplitN(p, "\x00", 2)[0]+" (they were refused)")
		}
	}
	switch {
	case len(removed) > 0:
		slices.Sort(removed)
		out = merge(out, Result{Direction: Widened, NewlyAllowed: removed})
	case len(added) > 0:
		out = merge(out, Result{Direction: Narrowed})
	}
	return out
}

// readsOpened says which reads t lets through and other refuses, by the read refusals inside a write entry that each
// lists (HeldReads.Nested, given as nested and otherNested; the two agree in every other part of HeldReads). The list
// refuses nothing by itself: a place's own deny_read row does. It says which of those rows the ruleset of tier landlock
// cannot enforce, and while it is not empty a run of fs.reads: auto holds its reads there.
func readsOpened(t, other *agent.RuleTable, nested, otherNested map[string]agent.NestedRead) []string {
	var out []string
	refused, otherRefused := readRefusals(t), readRefusals(other)
	for k, n := range otherNested {
		if _, has := nested[k]; !has && !refused[k] {
			out = append(out, "Read "+n.Path+" (it was refused)")
		}
	}
	if !mayRunAtLandlock(t) || !mayRunAtLandlock(other) {
		return out
	}
	if t.Reads.Mode == agent.ReadsDirect {
		// Nothing is held: a refusal that comes to lie inside a write entry is no longer enforced there.
		for k, n := range nested {
			if _, had := otherNested[k]; !had && otherRefused[k] {
				out = append(out, "Read "+n.Path+" at Basic protection (it was refused)")
			}
		}
	}
	if other.ReadsHeldAt(backend.TierLandlock) && !t.ReadsHeldAt(backend.TierLandlock) {
		// Held reads also refuse what no row names: a file made during the run whose name is refused, and another hard
		// link of a refused file.
		out = append(out, "Read protected files that are made or linked during a run, at Basic protection (they were refused)")
	}
	return out
}

// readRefusals is the places t's deny_read rows refuse a read of, keyed as the held-read record's entries are
// (nestedKey). A row an fs.ask_read entry made is a question, not a refusal.
func readRefusals(t *agent.RuleTable) map[string]bool {
	m := map[string]bool{}
	for _, r := range t.FS {
		if r.Kind == agent.FSDenyRead && !r.AskRead {
			m[nestedKey(r.Path, r.Resolved)] = true
		}
	}
	return m
}

func nestedKey(path, resolved string) string { return path + "\x00" + resolved }

// mayRunAtLandlock reports whether a run of t can be given tier landlock; a table that does not say may be.
func mayRunAtLandlock(t *agent.RuleTable) bool {
	return len(t.Reach) == 0 || slices.Contains(t.Reach, backend.TierLandlock)
}

// writeRefusals orders the two lists of write refusals, the ordinary one and the approval scopes'. A refusal that only
// one table has refuses something there, and lets something through in the other, only as far as the other table's own
// rows go (openPlaces):
//
//   - An approval scope's refusal keeps a question from being asked, so it is missed only where something is asked or
//     allowed. One that goes together with its scope opens nothing.
//   - A deny_write row refuses a change of a file's mode, owner or attributes too, and no write entry is needed for one:
//     every tier allows it wherever no such row lies (decide's evalAttr, SEMANTICS §1). So one that goes always opens
//     that, also together with the write entry above it.
//
// ok is false when a row that stayed changed.
func writeRefusals(a, b *agent.RuleTable) (Result, bool) {
	aw, bw := byPath(a.DenyWrite), byPath(b.DenyWrite)
	aq, bq := byPath(a.AskDenyWrite), byPath(b.AskDenyWrite)
	if changedRefusal(aw, bw) || changedRefusal(aq, bq) {
		return Result{}, false
	}
	return order(writesOpened(b, aw, bw, aq, bq), writesOpened(a, bw, aw, bq, aq)), true
}

func changedRefusal(a, b map[string][]agent.FSRule) bool {
	for p, rows := range b {
		if old, had := a[p]; had && !reflect.DeepEqual(withoutRepeats(old), withoutRepeats(rows)) {
			return true
		}
	}
	return false
}

// writesOpened says what the write refusals of another table that t does not have leave open in t: writes and asks are
// the other table's two lists, tWrites and tAsks t's own.
func writesOpened(t *agent.RuleTable, writes, tWrites, asks, tAsks map[string][]agent.FSRule) []string {
	open := map[bool]*openPlaces{}
	reached := func(rows []agent.FSRule, scopes bool) bool {
		if open[scopes] == nil {
			open[scopes] = openPlacesOf(t, scopes)
		}
		return slices.ContainsFunc(rows, open[scopes].reach)
	}
	var out []string
	for p, rows := range writes {
		if _, has := tWrites[p]; has {
			continue
		}
		// Where t refuses the questions about the place, only its write entries can let a write through.
		if reached(rows, !builtInHolds(tAsks[p], rows)) {
			out = append(out, "Write "+p+" (it was refused)")
		} else {
			out = append(out, "Change the mode, owner or attributes of "+p+" (it was refused)")
		}
	}
	for p, rows := range asks {
		if _, has := tAsks[p]; !has && !builtInHolds(tWrites[p], rows) && reached(rows, true) {
			out = append(out, "Write "+p+" (it was refused)")
		}
	}
	return out
}

// builtInHolds reports whether each of rows is a built-in refusal that is among held, rows of the other of a table's two
// lists, as it is. No write entry reopens one, so it refuses a question alike in either list.
func builtInHolds(held, rows []agent.FSRule) bool {
	return !slices.ContainsFunc(withoutRepeats(rows), func(r agent.FSRule) bool {
		return !r.BuiltIn || !slices.ContainsFunc(held, func(h agent.FSRule) bool { return reflect.DeepEqual(h, r) })
	})
}
