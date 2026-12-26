// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// RefusalHeld reads one refusal back from a compiled table: whether the rows refuse the read (or, with write, the
// write) of path, by structure alone. It is the check a "never allow" owes once the compiler has accepted the contract
// with the refusal in it: the contract compiles, and a nearer entry (a write entry of a profile the contract extends,
// beneath the folder the refusal is made at) can still decide the path.
//
// Held is true when a refusal row covers path (a deny_read row that is not an fs.ask_read question, or a deny_write
// row) and no grant row lies nearer to path than that refusal: a write entry at or above path, strictly beneath the
// refusal's own path, that grants the right. When Held is false, By is the entry that decides instead (its declared
// spelling, else its path), or "" when no refusal row covers path at all. It is a reading of the rows, as Compare is,
// and never an evaluation: name entries and patterns are not rows of this kind and are not read.
func RefusalHeld(rt *agent.RuleTable, path string, write bool) (held bool, by string) {
	if rt == nil || path == "" {
		return false, ""
	}
	// A write entry beneath a read refusal reopens reads of its own subtree whatever rights it lists (SEMANTICS §2: an
	// fs.write entry strictly beneath a deny_read and at or above the path decides it first); under a deny_write only
	// a write entry that grants a write does.
	want, right := agent.FSDenyRead, ^agent.AccessSet(0)
	if write {
		want, right = agent.FSDenyWrite, agent.AccessWriteFile
	}
	covers := func(r agent.FSRule) bool { return within(path, r.Path) || within(path, fsPath(r)) }
	var refusals []agent.FSRule
	for _, r := range rt.FS {
		if r.Kind == want && !r.AskRead && covers(r) {
			refusals = append(refusals, r)
		}
	}
	if len(refusals) == 0 {
		return false, ""
	}
	for _, d := range refusals {
		reopened := ""
		for _, g := range rt.FS {
			nearer := g.Kind == agent.FSWrite && g.Access&right != 0 && covers(g) &&
				(within(fsPath(g), fsPath(d)) && fsPath(g) != fsPath(d))
			if nearer {
				reopened = entryName(g)
			}
		}
		if reopened == "" {
			return true, ""
		}
		by = reopened
	}
	return false, by
}

// entryName is a row's declared spelling, else its path.
func entryName(r agent.FSRule) string {
	if r.Raw != "" {
		return r.Raw
	}
	return fsPath(r)
}
