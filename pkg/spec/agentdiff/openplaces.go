// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"slices"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// openPlaces is where a table lets the agent write or has a person asked about a write: its write entries, the standard
// devices among them, and its fs.ask scopes. It answers for a write refusal that only another table has whether anything
// here could let through what that refusal refused. An observe table lets everything through; its tier shows that change
// (the protection tier family).
type openPlaces struct {
	// at is each such place under every name the table knows for it; above is each of them again with every folder that
	// holds it.
	at, above map[string]bool
}

// openPlacesOf is t's open places, with its fs.ask scopes when scopes is set.
func openPlacesOf(t *agent.RuleTable, scopes bool) *openPlaces {
	o := &openPlaces{at: map[string]bool{}, above: map[string]bool{}}
	for _, r := range t.FS {
		switch {
		case r.Kind == agent.FSWrite || r.Access&agent.AccessWriteSet != 0:
			o.add(r)
		case r.Resolved != "" && r.Resolved != r.Path:
			// A place written through a link is decided where the link leads (decide.Canonical), so a row like this
			// beneath a refusal can lead out of it.
			o.hold(r.Path)
		}
	}
	if scopes {
		for _, r := range t.FSAsk {
			o.add(r)
		}
	}
	return o
}

func (o *openPlaces) add(r agent.FSRule) {
	for _, p := range namesOf(r) {
		o.at[p] = true
		o.hold(p)
	}
}

// hold adds p and every folder that holds it to above.
func (o *openPlaces) hold(p string) {
	for q := range folders(p) {
		if o.above[q] {
			return // and so is every folder above it
		}
		o.above[q] = true
	}
}

// folders is holders of a clean absolute path, in clean spelling: the path, then every folder above it.
func folders(p string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for q := range holders(p) {
			if q != "" && (q == "/" || q[len(q)-1] != '/') && !yield(q) {
				return
			}
		}
	}
}

// namesOf is every name of the place r governs: as written, as resolved, and the entry's it is another name of.
func namesOf(r agent.FSRule) []string {
	names := r.Spellings()
	if r.AliasOf != "" {
		names = append(names, agent.Spellings(r.AliasOf, "")...)
	}
	return names
}

// reach reports whether a write that r refuses, or a question about one, could get through here: an open place lies at,
// above or beneath one of r's names, or one of the names r holds on the way to its place (agent.HeldName). Such a name
// can lie in another folder than the place, and leads the way elsewhere once it is replaced. An open place beneath counts
// because it decides there, one above because it covers the place and lets the folders on the way be renamed.
func (o *openPlaces) reach(r agent.FSRule) bool {
	return slices.ContainsFunc(namesOf(r), o.touch) ||
		slices.ContainsFunc(r.Names, func(n agent.HeldName) bool { return o.touch(n.Path) })
}

func (o *openPlaces) touch(p string) bool {
	if o.above[p] {
		step()
		return true
	}
	for q := range folders(p) {
		step()
		if o.at[q] {
			return true
		}
	}
	return false
}
