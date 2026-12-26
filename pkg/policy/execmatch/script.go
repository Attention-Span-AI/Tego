// SPDX-License-Identifier: AGPL-3.0-only

package execmatch

import "slices"

// ScriptWords are the indexes, ascending, of the tokens (argv after argv[0]) this interpreter row may take for its
// script: one per reading that has one, more than one where an option the row does not list may take the word after
// it. A reading that runs code or a module named by an option, or only checks the script's syntax, has none.
// elsewhere reports that some reading takes what it runs from such an option: with no index, an interpreter that is
// given neither reads its script from stdin, or the tokens stop short of it. A row that is no interpreter's has none.
func (r *Row) ScriptWords(tokens []string) (at []int, elsewhere bool) {
	if r == nil || r.Interp == nil {
		return nil, false
	}
	for _, rd := range NewNormalizer(r, nil).Normalize(tokens) {
		switch {
		case rd.Unlocatable:
			// No reading names the script, so any word may be it.
			for i := range tokens {
				at = append(at, i)
			}
		case r.Interp.runsCode(&rd), slices.ContainsFunc(rd.Hits, r.Interp.runsNoScript):
			elsewhere = true
		case rd.Dispatch >= 0:
			at = append(at, rd.Dispatch)
		}
	}
	slices.Sort(at)
	return slices.Compact(at), elsewhere
}

// runsNoScript reports an option that names a module in place of a script, or under which the script is not run.
func (spec *InterpSpec) runsNoScript(h Hit) bool {
	return h.Opt != nil && !h.Neg && (spec.Module != "" && h.Opt.Name == spec.Module || slices.Contains(spec.CheckOnly, h.Opt.Name))
}
