// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"cmp"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// writeLinks finds the write entries whose place an agent could have chosen (ADR 0207). A run is granted the place an
// entry's path leads to, so an entry that goes through a link in a folder the agent may write (./node_modules/ beside
// ./), with or without a question, or in one where an agent under other rules works, would give this run whatever an
// earlier one made that link lead to. Such an entry gives nothing of its own: where the others let the agent write that
// place anyway it is left out of the rules, since an entry that names a place also opens what the rules hold there (R20,
// ADR 0043 D3), and elsewhere it is refused. grants are the entries of one fs.write, each with its place; the result
// holds the paths of those to leave out.
func (b *fsBuilder) writeLinks(grants []FSRule) (left map[string]bool) {
	left = make(map[string]bool)
	b.findAgentsLinks(grants)
	placeOf := make(map[string]string, 2*len(grants)) // by an entry's path, and by its place
	for _, g := range grants {
		placeOf[g.Resolved] = g.Resolved
	}
	for _, g := range grants {
		if _, taken := placeOf[g.Path]; !taken {
			placeOf[g.Path] = g.Resolved
		}
	}
	theirs := func(g FSRule) (name, by string) { // the first name on g's way that an agent may change, "" for none
		if link, by := b.k.agentsLink(g.Path); link != "" {
			return link, by
		}
		// A run that works in the same folder may have changed the name since its place was read: an entry beneath another
		// by its path, and not by its place, went through a link.
		for dir := filepath.Dir(g.Path); ; dir = filepath.Dir(dir) {
			if place, ok := placeOf[dir]; ok && !b.reaches(place, g.Resolved) {
				return g.Path, anAgent
			}
			if dir == "/" || dir == "." {
				return "", ""
			}
		}
	}
	names, whose := make([]string, len(grants)), make([]string, len(grants))
	for i, g := range grants {
		names[i], whose[i] = theirs(g)
	}
	for i, g := range grants {
		if names[i] == "" {
			continue
		}
		by := -1
		for j := 0; j < len(grants) && by < 0; j++ {
			if names[j] == "" && b.reaches(grants[j].Resolved, g.Resolved) {
				by = j
			}
		}
		if by < 0 {
			b.k.ds.errorf(g.Pos, CodeContradiction, "fs.write %q: %s is a link %s may change, and it leads to %s, where no other entry lets it write: "+
				"one run would choose what the next may write", rawOr(g.Raw, g.Path), names[i], whose[i], g.Resolved).
				fix("take the entry out of fs.write; if the agent should write there, name that folder itself; if you did not make the link, remove it")
			continue
		}
		left[g.Path] = true
		b.k.ds.warnf(g.Pos, CodeRedundantRule, "fs.write %q: %s is a link %s may change, so the entry is left out; %q covers %s, where it leads",
			rawOr(g.Raw, g.Path), names[i], whose[i], rawOr(grants[by].Raw, grants[by].Path), g.Resolved).
			fix("remove the entry; to let the agent write what the rules hold back there, name that place itself")
	}
	return left
}

// reaches says whether the write entry whose place is entry covers place, a second name of its folder included.
func (b *fsBuilder) reaches(entry, place string) bool {
	over, _ := b.mt.reaches(entry, place)
	return over || isAncestorOrSelf(entry, place)
}

// anAgent is whose a link is that the rules' own agent may change.
const anAgent = "an agent"

// findAgentsLinks sets compiler.agentsLink: a link is an agent's where the folder it is in is reached by a write entry
// (grants), by the scope of a question, or by what other rules let their agents change.
func (b *fsBuilder) findAgentsLinks(grants []FSRule) {
	asked, others := b.k.askScopesResolved(), func() []WorkPlace { return nil }
	if b.k.o.otherWork != nil {
		others = sync.OnceValue(b.k.o.otherWork)
	}
	held := make(map[string]string) // by link: who may change it, "" for no agent
	b.k.agentsLink = func(path string) (string, string) {
		for _, link := range b.k.walkTarget(path).links {
			by, seen := held[link]
			if !seen {
				dir := filepath.Dir(link)
				if slices.ContainsFunc(grants, func(g FSRule) bool { return b.reaches(g.Resolved, dir) }) ||
					slices.ContainsFunc(asked, func(p string) bool { return isAncestorOrSelf(p, dir) }) {
					by = anAgent
				} else if i := slices.IndexFunc(others(), func(w WorkPlace) bool { return isAncestorOrSelf(w.Dir, dir) }); i >= 0 {
					by = anAgent + " under the rules " + others()[i].Rules
				}
				held[link] = by
			}
			if by != "" {
				return link, by
			}
		}
		return "", ""
	}
}

// execLinks refuses an exec entry that a link an agent may change leads to a place the rules hide (ADR 0207). An exec
// grant carries read access at tier landlock (denyReadUnderExecDirs, execInsideDenyRead), so a run that made ./tools such
// a link would open that place to the next one.
func (k *compiler) execLinks() {
	if !k.mayLand(backend.TierLandlock) {
		return
	}
	for _, x := range k.rt.Exec {
		at := cmp.Or(x.Resolved, x.Path)
		i := slices.IndexFunc(k.rt.FS, func(r FSRule) bool {
			return r.Kind == FSDenyRead && (isAncestorOrSelf(r.Governed(), at) || x.IsDir && isAncestorOrSelf(at, r.Governed()))
		})
		if i < 0 {
			continue
		}
		if link, by := k.agentsLink(x.Path); link != "" {
			k.ds.errorf(x.Pos, CodeContradiction, "%s %q: %s is a link %s may change, and it leads to %s, which would make %s readable: "+
				"one run would choose what the next may read", x.Source, rawOr(x.Raw, x.Path), link, by, at, k.rt.FS[i].Path).
				fix("remove the link if you did not make it; if the agent should run what is there, name that folder itself in exec.allow")
		}
	}
}

// unixLinks refuses a net.allow entry for a socket that a link an agent may change leads out of what it may write
// (ADR 0207): one run would choose what the next may connect to.
func (k *compiler) unixLinks() {
	for _, r := range k.rt.Net {
		at := cmp.Or(r.UnixResolved, r.UnixPath)
		if r.Proto != ProtoUnix || r.Abstract || r.Runtime != "" || r.Verdict != VerdictAllow ||
			slices.ContainsFunc(k.rt.FS, func(w FSRule) bool { return w.Kind == FSWrite && isAncestorOrSelf(w.Governed(), at) }) {
			continue
		}
		if link, by := k.agentsLink(r.UnixPath); link != "" {
			k.ds.errorf(r.Pos, CodeContradiction, "net.allow %q: %s is a link %s may change, and it leads to %s: one run would choose what the next may connect to",
				r.Raw, link, by, at).
				fix("remove the link if you did not make it; if the agent should connect there, name that socket itself")
		}
	}
}

// denyLinks warns of a written entry that holds what a link an agent may change leads to: once the link leads elsewhere,
// a later run holds another place (ADR 0207).
func (k *compiler) denyLinks() {
	said := make(map[string]bool)
	warn := func(key string, r FSRule) {
		if r.BuiltIn || r.Raw == "" || r.AliasOf != "" || said[key+r.Raw] {
			return
		}
		if link, by := k.agentsLink(r.Path); link != "" {
			said[key+r.Raw] = true
			k.ds.warnf(r.Pos, CodeLinkedDeny, "%s %q holds %s, where the link %s leads now: %s may change that link, and a later run then holds another place",
				key, r.Raw, r.Governed(), link, by).
				fix("name the place itself: %s", r.Governed())
		}
	}
	for _, r := range k.rt.FS {
		switch {
		case r.Kind != FSDenyRead:
		case r.AskRead:
			warn("fs.ask_read", r)
		default:
			warn("fs.deny_read", r)
		}
	}
	for _, r := range k.rt.DenyWrite {
		warn("fs.deny_write", r)
	}
}

// tegoFolder refuses a write entry in the project's .tego folder whose path goes through a link: what is kept there is
// Tego's and the agent's own, and a link may be from an earlier run whose rules were wider (ADR 0207).
func (k *compiler) tegoFolder(pos Pos, raw, p, resolved string) bool {
	if k.o.cwd == "" {
		return true
	}
	rel, err := filepath.Rel(filepath.Clean(k.o.cwd), p)
	if err != nil || rel != ".tego" && !strings.HasPrefix(rel, ".tego/") {
		return true
	}
	if resolved == filepath.Join(k.resolve(k.o.cwd), rel) {
		return true
	}
	k.ds.errorf(pos, CodeContradiction, "fs.write %q leads to %s: what is in the project's .tego folder is granted only as it is there, never through a link", raw, resolved).
		fix("remove the link in %s; the run makes the folder again", filepath.Join(k.o.cwd, ".tego"))
	return false
}
