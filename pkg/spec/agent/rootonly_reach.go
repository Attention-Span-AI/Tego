// SPDX-License-Identifier: AGPL-3.0-only

package agent

// AnotherUsersFolderAt returns the folder of a RootOnlyPlaces item that another user owns (OwnerUID set) which p lies at,
// over or inside, or lies at, over or inside another mount of its file system (Twins); "" when there is none.
//
// ADR 0174 D21: Tego takes such a folder as out of the run's reach on the strength of conditions G and I alone, since the
// folder's owner may change its mode, so every path that adds write or ask reach after compile asks this again.
func (rt *RuleTable) AnotherUsersFolderAt(p string) string {
	if p == "" {
		return ""
	}
	for _, r := range rt.RootOnlyPlaces {
		if r.OwnerUID == nil {
			continue
		}
		for _, d := range append([]string{r.Dir}, r.Twins...) {
			if isAncestorOrSelf(p, d) || isAncestorOrSelf(d, p) {
				return d
			}
		}
	}
	return ""
}

// AnotherUsersFolderReach returns the first write or ask entry of the table at, over or inside such a folder, with the
// folder; both "" when none is. Compile never lets one through (conditions G and I); a table that holds one was not made by it.
func (rt *RuleTable) AnotherUsersFolderReach() (entry, dir string) {
	for _, rules := range [][]FSRule{rt.FS, rt.FSAsk} {
		for _, r := range rules {
			if r.Kind != FSWrite && r.Kind != FSAsk {
				continue
			}
			for _, sp := range r.Spellings() {
				if d := rt.AnotherUsersFolderAt(sp); d != "" {
					return sp, d
				}
			}
		}
	}
	return "", ""
}
