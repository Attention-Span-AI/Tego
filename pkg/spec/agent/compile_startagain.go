// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// startAgainOthers are the places, relative to the home directory, from which a login, a shell or a remote login starts
// programs without the run and which no built-in deny_write row holds, whether or not they exist: the desktop's autostart
// folder, the user's own bin folder while it is on the PATH, and the files under ~/.ssh that grant a login or run a
// command at one.
var startAgainOthers = []struct {
	name, what string
	onPath     bool // only while the folder is on the launcher's PATH
}{
	{".config/autostart", "programs the desktop starts at login", false},
	{".local/bin", "a folder on your PATH", true},
	{".ssh/authorized_keys", "keys that may log in", false},
	{".ssh/rc", "commands ssh runs at every login", false},
	{".ssh/config", "ssh client settings that can run a command", false},
}

// agentPlace is a place startAgainWritable looks for, by the name a link-free walk gives it (lexical) and by where the
// kernel lands (resolved), since a grant over one and not the other still reaches it through a link.
type agentPlace struct {
	lexical, resolved, what string
}

// startAgainWritable warns, once per write entry, when the entry lies over places a login, a shell or the user's service
// manager starts programs from, and no built-in row holds them: the systemd user places and environment.d
// (denyWriteHomePlaces), which have a row only while they exist, and startAgainOthers, which have none. The warning
// leaves out a place a row holds, and a place the contract names itself in fs.write, as a row is lifted by naming its
// place. An entry that is such a place, or lies inside one, covers no more than it names and gets no warning. The warning
// changes no rule.
func (k *compiler) startAgainWritable() {
	if k.c.FS == nil || len(k.c.FS.Write) == 0 || k.o.home == "" {
		return
	}
	newPlace := func(name, what string) agentPlace {
		lexical := filepath.Join(k.o.home, name)
		return agentPlace{lexical, k.resolve(lexical), what}
	}
	var places []agentPlace
	for _, n := range denyWriteHomePlaces {
		places = append(places, newPlace(n.name, n.what))
	}
	rowPlaces := len(places)
	var pathLexical, pathResolved []string
	if k.o.pathSet {
		for _, d := range pathDirs(k.o.path, k.o.cwd) {
			pathLexical, pathResolved = append(pathLexical, d), append(pathResolved, k.resolve(d))
		}
	}
	for _, n := range startAgainOthers {
		if p := newPlace(n.name, n.what); !n.onPath || slices.Contains(pathLexical, p.lexical) || slices.Contains(pathResolved, p.resolved) {
			places = append(places, p)
		}
	}
	entries := make([]agentPlace, len(k.c.FS.Write))
	for i, raw := range k.c.FS.Write {
		lexical := k.abs(raw)
		entries[i] = agentPlace{lexical: lexical, resolved: k.resolve(lexical)}
	}
	for i, raw := range k.c.FS.Write {
		var open []string
		for j, p := range places {
			switch {
			case entries[i].lexical == "" || !covers(entries[i], p) || same(entries[i], p):
				continue // the entry does not reach it, or is it, and names it on purpose
			case j < rowPlaces && k.denyWriteHolds(p):
				continue
			case slices.ContainsFunc(entries, func(e agentPlace) bool { return same(e, p) }):
				continue // another entry of the contract names it
			}
			open = append(open, p.lexical+" ("+p.what+")")
		}
		if h := k.harnessUnheld[entries[i].resolved]; len(h) > 0 && len(open) > 0 {
			// The harness and editor settings not made yet at the root of an entry that is neither a repository nor the
			// working folder, which no row holds (ADR 0177): one item, since they are one folder's, in a warning the entry
			// has anyway (one over the home directory's places), so an output folder such as ./out/ gets none of its own.
			var names []string
			for _, p := range h {
				if !slices.ContainsFunc(entries, func(e agentPlace) bool { return e.lexical == p.path }) {
					names = append(names, filepath.Base(p.path))
				}
			}
			if len(names) > 0 {
				open = append(open, joinWords(names)+" in "+entries[i].lexical+
					" (harness and editor settings not made yet, which a session started in that folder reads)")
			}
		}
		if len(open) == 0 {
			continue
		}
		k.ds.warnf(k.pos("fs.write."+strconv.Itoa(i)), CodeStartAgainWritable, "fs.write %q also covers places a login, a shell, the user's service manager "+
			"or an agent session starts programs from: %s. No built-in rule holds them, so check that this grant is meant to include them", raw, strings.Join(open, ", ")).
			fix("write the folders the agent needs inside %s (for example %s/<app>) instead, or name a place itself in fs.write to grant it on purpose; this warning then leaves it out",
				raw, strings.TrimSuffix(raw, "/"))
	}
}

// covers reports whether entry lies over place, by their walked names or by where each lands.
func covers(entry, place agentPlace) bool {
	return isAncestorOrSelf(entry.lexical, place.lexical) || (entry.resolved != "" && place.resolved != "" && isAncestorOrSelf(entry.resolved, place.resolved))
}

// same reports whether a and b are one place, by their walked names or by where each lands.
func same(a, b agentPlace) bool {
	return a.lexical == b.lexical || (a.resolved != "" && a.resolved == b.resolved)
}

// denyWriteHolds reports whether a built-in deny_write row of the compiled table is at place.
func (k *compiler) denyWriteHolds(place agentPlace) bool {
	return slices.ContainsFunc(k.rt.DenyWrite, func(r FSRule) bool { return r.Resolved == place.resolved || r.Path == place.lexical })
}
