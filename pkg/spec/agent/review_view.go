// SPDX-License-Identifier: AGPL-3.0-only

package agent

import "strings"

// reviewLeftOut is what ReviewView leaves out of a table, by the field it is left out of and in the words of what the
// filter tests. Each is a fact of the moment: a row the compile's inventory of the invoking user's session folders
// makes (it starts at BuiltinRefusals.Runtime and IPCDirs and follows a linked folder to where it leads, so such a
// row can lie outside them), which any process of the user causes and removes and every run takes again at its
// start. None of them is a rule: the rules they come from (a pipe the inventory meets is refused, an ssh agent's
// socket in a runtime folder is the contract's to decide) are fixed and say the same whatever is found, and the rows
// left out only refuse. Every other field, and the rest of these four, is in the view as it is in the table.
var reviewLeftOut = map[string]string{
	"FS":                   "the built-in deny_read rows whose rule is builtin.host_ipc, which only the inventory makes: the pipes it found, and the folders it refused whole",
	"Reads.Nested":         "the built-in entries of that rule: such a row again, where a write entry of the contract lies over it",
	"Builtins.PeerSockets": "an ssh agent's socket by its name beneath a Runtime folder, when it is one of another GNUPGHOME (gnupg/d.*) or the second entry of a named one, beside the one every table holds by name",
	"Builtins.PeerNames":   "the pin of an ssh agent's socket by its name beneath a Runtime folder: it is in the table while the socket's folder exists",
}

// ReviewView is rt as a review of a contract change is bound to it (ADR 0156): rt without what reviewLeftOut names. A
// change of the session folders between a preview and its save is then no change of what was reviewed. rt itself is
// not changed, and the table a run takes is rt. The view shares with rt all it does not leave out: it is for reading.
func (rt *RuleTable) ReviewView() *RuleTable {
	if rt == nil || rt.Builtins == nil {
		return rt
	}
	out, b := *rt, *rt.Builtins
	// agent is the place of an ssh agent's socket in a session folder, by its name there (sshSocket).
	agent := func(p string) (rel string, ok bool) {
		for _, d := range b.Runtime {
			if rel, ok := strings.CutPrefix(p, d+"/"); ok && sshSocket(rel) {
				return rel, true
			}
		}
		return "", false
	}
	out.FS = less(rt.FS, func(r FSRule) bool { return r.BuiltIn && r.Kind == FSDenyRead && r.BuiltinRule == BuiltinHostIPC })
	out.Reads.Nested = less(rt.Reads.Nested, func(n NestedRead) bool { return n.BuiltIn && n.Rule == BuiltinHostIPC })
	// A named agent's socket is in every table once, by its name (builtins); the inventory adds it again where it
	// exists, and adds each one of another GNUPGHOME it finds.
	named := map[string]bool{}
	b.PeerSockets = less(b.PeerSockets, func(p string) bool {
		rel, ok := agent(p)
		if !ok {
			return false
		}
		found := strings.HasPrefix(rel, "gnupg/d.") || named[p]
		named[p] = true
		return found
	})
	b.PeerNames = less(b.PeerNames, func(n BuiltinName) bool {
		_, ok := agent(strings.TrimPrefix(n.Path, "builtin-peer:"))
		return ok
	})
	out.Builtins = &b
	return &out
}

// less is s without the elements drop names, asked once each and in order: s itself when it names none, and nil when
// it names all, which is what a compile that found none of them leaves.
func less[T any](s []T, drop func(T) bool) []T {
	var out []T
	for _, e := range s {
		if !drop(e) {
			out = append(out, e)
		}
	}
	if len(out) == len(s) {
		return s
	}
	return out
}
