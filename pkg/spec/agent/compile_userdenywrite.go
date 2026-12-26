// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"container/heap"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// fs.deny_write (ADR 0071) is the user's own list beside the built-in deny_write set (R20, compile_denywrite.go):
// literal files or directories beneath a write entry whose every modification is refused, the same set of actions a
// built-in target refuses. Both live in RuleTable.DenyWrite, so every tier enforces them through one path (the plane's
// inode rows at tier cgroup with a plane mode and at tier bpflsm, the supervisor's copied-name refusal, R15c, at tier
// landlock and on the fanotify listener); FSRule.BuiltIn keeps them apart, so R20's top-level write entry lifts only a
// built-in target, and only an fs.deny_write entry is reopened by a write entry strictly inside it (nearest wins).

// UserDenyWriteLabel is what every user-facing sentence about an fs.deny_write entry says (ADR 0071): it holds against
// the commands an agent ordinarily runs at every tier, and only a kernel decision plane holds it against an agent that
// races the supervisor's check.
const UserDenyWriteLabel = "blocked for ordinary commands; not race-free at the no-root tier"

// userDenyWrite is one fs.deny_write entry as declared and as placed.
type userDenyWrite struct {
	baseline       bool
	raw            string
	pos            Pos
	path, resolved string
	// name is where the entry's own final name lies (its directory placed, its name kept): resolved, unless the name
	// is a symlink, whose own place the agent could replace beneath a write entry whatever it leads to.
	name string
}

// places is where the entry is placed: where it leads, and the link that leads there when its name is one.
func (u userDenyWrite) places() []string {
	if u.name == u.resolved {
		return []string{u.resolved}
	}
	return []string{u.resolved, u.name}
}

// spelled is the entry's FSRule.Path: as declared, or, when its name is a symlink, the link's own place, where the
// kernel's lookup of any spelling of the link lands and the supervisor matches an end its spelling does not (R15c).
func (u userDenyWrite) spelled() string {
	if u.name == u.resolved {
		return u.path
	}
	return u.name
}

// resolveDenyWrite places each fs.deny_write entry as fs entries are placed (k.abs, then the kernel's walk), and its
// own name. A glob entry, which the schema refuses, is left out.
func (b *fsBuilder) resolveDenyWrite(entries []string) []userDenyWrite {
	out := make([]userDenyWrite, 0, len(entries))
	for i, raw := range entries {
		if raw == "" || hasGlobMeta(raw) {
			continue
		}
		p := b.k.abs(raw)
		if e := b.k.baselineMember(baselineIndex("fs.deny_write", i)); e != nil {
			p, _ = b.k.walked(e.Expanded)
		}
		u := userDenyWrite{baseline: b.k.baselineMember("fs.deny_write."+strconv.Itoa(i)) != nil, raw: raw, pos: b.k.pos("fs.deny_write." + strconv.Itoa(i)), path: p,
			resolved: filepath.Clean(b.k.resolve(p))}
		u.name = u.resolved
		if dir := filepath.Dir(p); dir != p {
			u.name = filepath.Join(filepath.Clean(b.k.resolve(dir)), filepath.Base(p))
		}
		// A link that leads to nothing resolves to itself. It leads to where its walk would put the file, so the entry
		// holds the link at its own inode and the file by its name, as for a link that leads somewhere.
		if mode, err := b.k.look(u.name, false); err == nil && mode == syscall.S_IFLNK && u.name == u.resolved && !u.baseline {
			if w := b.k.walkTarget(p); w.placed {
				u.resolved = filepath.Clean(w.place)
			}
		}
		out = append(out, u)
	}
	return out
}

// denied is where the contract's fs.deny_write entries lead: a write entry strictly beneath one is the grant beneath
// itself, by nearest wins, and no narrower duplicate of the write entry above (E10).
func (b *fsBuilder) denied() *placeIndex {
	places := make([]string, len(b.userDW))
	for i, u := range b.userDW {
		places[i] = u.resolved
	}
	return newPlaceIndex(places, b.k.o.placeWork)
}

// compileDenyWrite compiles fs.deny_write into RuleTable.DenyWrite, after the built-in set: each entry beneath a write
// entry becomes FSRule{Kind: FSDenyWrite, BuiltIn: false, Unenforced: true}, named fs.deny_write[<entry>]. The placement
// rules:
//
//   - an entry at a write entry's own path is a contradiction, from any file: the two say opposite things of one place;
//   - an entry outside every write entry and every fs.ask scope refuses nothing that is not refused already: redundant
//     from the top-level file, silent from a profile, which cannot know its users' write entries;
//   - an entry that does not exist is held by the names on its way, its row marked Missing (ADR 0177, holdDeclared); one
//     no name can hold, which the agent may create, is path-missing from the top-level file and an unenforced finding from
//     a profile (denyWriteNotHeld); one a run makes first (WithMadeAtStart, a check's option) keeps its row with no names;
//   - an entry beneath another with no write entry between is covered by it: redundant from the top-level file, silent
//     from a profile. An entry nothing holds covers none (declaredDenyWrites).
//
// An entry only an fs.ask scope covers joins RuleTable.AskDenyWrite instead (fsAsk), so no approval opens it; one that is
// not there has a path-missing warning, from any file and at every tier.
func (b *fsBuilder) compileDenyWrite(writes *writeIndex) {
	k := b.k
	d := &declaredDenyWrites{writes: writes, asks: newPlaceIndex(k.askScopesResolved(), k.o.placeWork)}
	k.declaredDW = d
	for _, u := range b.userDW {
		top := u.pos.File == k.top && !u.baseline
		if w, ok := writes.at(u.resolved); ok {
			pos, raw := b.writeEntry(w.declared)
			k.ds.errorf(u.pos, CodeContradiction, "fs.deny_write %q%s names the place of write entry %q (line %d): one refuses "+
				"every modification there and the other grants it", u.raw, resolvedNote(u.path, u.resolved), raw, pos.Line).
				fix("remove one of the two; to refuse part of the write entry, name that part in fs.deny_write")
			continue
		}
		governed, inWrite := d.governed(u)
		if len(governed) == 0 {
			if top {
				k.ds.warnf(u.pos, CodeRedundantRule, "fs.deny_write %q%s lies outside every write entry, where every "+
					"modification is refused already", u.raw, resolvedNote(u.path, u.resolved)).
					fix("remove the entry, or name a place beneath a write entry")
			}
			continue
		}
		if _, err := os.Stat(u.path); err != nil {
			switch {
			case missing(err) && k.o.madeAtStart != nil && k.o.madeAtStart(k.o.cwd, u.path):
				d.keep(placedDenyWrite{u: u, governed: governed, inside: inWrite, toMake: true})
			case missing(err) && !u.baseline:
				d.keep(placedDenyWrite{u: u, governed: governed, inside: inWrite, absent: true})
			case missing(err):
				k.denyWriteNotHeld(u, "a machine baseline's entry is held at its inode alone")
			case top:
				k.ds.errorf(u.pos, CodePathMissing, "fs.deny_write %q: %s could not be looked at (%s), so no tier has an inode "+
					"to hold", u.raw, u.path, errnoText(err)).
					fix("name a place this user may look at, or remove the entry")
			default:
				k.ds.warnf(u.pos, CodeUnenforced, "fs.deny_write %q: %s could not be looked at (%s), so no tier holds it",
					u.raw, u.path, errnoText(err)).
					fix("let this user look at it to have it refused")
			}
			continue
		}
		d.keep(placedDenyWrite{u: u, governed: governed, inside: inWrite})
	}
	d.settle(func(p *placedDenyWrite) bool { return b.addDenyWrite(p, d) })
	k.rt.DenyWrite = besideBuiltIns(k.rt.DenyWrite, d.rows)
	for _, u := range d.pastShare {
		// Said once every entry is taken up, so that each line has the whole count.
		k.denyWriteNotHeld(u, fmt.Sprintf("the fs.deny_write entries not there yet hold at most %d names together: %d are used, "+
			"and this contract asks for %d", maxHeldDeclared, b.heldSet.spent[heldDeclared], len(d.asked)))
	}
	for _, p := range d.kept {
		if !p.settled && p.u.pos.File == k.top && !p.u.baseline {
			k.ds.warnf(p.u.pos, CodeRedundantRule, "fs.deny_write %q%s lies beneath another fs.deny_write entry with no "+
				"write entry between, which refuses every modification there already", p.u.raw, resolvedNote(p.u.path, p.u.resolved)).
				fix("remove the narrower entry")
		}
	}
}

// addDenyWrite adds the row of p, which no other entry covers, and false when no name holds it and it was reported.
func (b *fsBuilder) addDenyWrite(p *placedDenyWrite, d *declaredDenyWrites) (held bool) {
	k := b.k
	r := FSRule{Path: p.u.spelled(), Kind: FSDenyWrite, Raw: p.u.raw, Pos: p.u.pos, Resolved: p.u.resolved, Unenforced: true,
		Missing: p.toMake || p.absent}
	b.metaDeclared(&r, p.u.pos)
	if !p.inside {
		k.askDenyWrite = append(k.askDenyWrite, r) // asked by path, there or not
		if p.absent {
			// No tier's own finding names this entry, and a name typed wrong leaves the place meant open to an approval.
			k.ds.warnf(p.u.pos, CodePathMissing, "fs.deny_write %q: %s is not there yet, and no approval lets a run make it",
				p.u.raw, p.u.path).
				fix("check the spelling if you meant a place that is there")
		}
		return true
	}
	// Where it leads comes first, then a link held at its name alone (userDenyWrite.places).
	under := p.governed[slices.IndexFunc(p.governed, func(g governedPlace) bool { return g.write.resolved != "" })].write
	if p.absent {
		names, why, fits := b.holdDeclared(p.u, d)
		switch {
		case why != "":
			k.denyWriteNotHeld(p.u, why)
			return false
		case !fits:
			d.pastShare = append(d.pastShare, p.u)
			return false
		}
		r.Names = names
	}
	d.rows = append(d.rows, r)
	if len(r.Names) > 0 {
		// Its finding waits until the plane's map has fitted the names (heldNamesFit), which can still leave it out.
		k.heldTargets = append(k.heldTargets, denyTarget{rule: r, what: "fs.deny_write", under: under, pass: heldDeclared})
		return true
	}
	_, entry := b.writeEntry(under.declared)
	k.warnUserDenyWrite(r, entry)
	return true
}

// placedDenyWrite is an fs.deny_write entry that lies beneath a write entry or an fs.ask scope.
type placedDenyWrite struct {
	u userDenyWrite
	// governed are the entry's places that matter: beneath a write entry or an fs.ask scope, where the entry refuses what
	// nothing else does.
	governed []governedPlace
	inside   bool // beneath a write entry, not only an fs.ask scope
	toMake   bool // not there, and the run that compiles this makes it first (WithMadeAtStart)
	absent   bool // not there, and nothing makes it before the run
	// settled says the entry has a row or was reported; one that is not is covered by others. unheld says it was
	// reported: nothing holds it, so it covers no other entry. due says it waits to be taken up (settle).
	settled, unheld, due bool
}

// governedPlace is one place of an entry, the nearest write entry at or above it (none in an fs.ask scope alone), and
// how far up the search for an entry that covers it has come: no entry below from covers it, or ever will.
type governedPlace struct {
	at    string
	write writePath
	from  string
	// on is the place whose entry covers this one, whose leaning lists the entry; nil before the first.
	on *deniedPlace
}

// declaredDenyWrites is the contract's fs.deny_write entries, in its order, with the write entries and the fs.ask scopes
// that decide which of them cover which.
type declaredDenyWrites struct {
	writes *writeIndex
	asks   *placeIndex
	kept   []placedDenyWrite
	places map[string]*deniedPlace // of the kept entries
	// due are the entries the next settle takes up, by position.
	due positions
	// rows are the table's rows of the entries, in the order taken up.
	rows []FSRule
	// asked are the names the entries not there yet ask for beside those the table holds already, and pastShare the
	// entries whose names passed maxHeldDeclared.
	asked     map[string]bool
	pastShare []userDenyWrite
	// byRow finds the entries of a row (giveWay), made at the first question.
	byRow map[denyWriteRow][]int
}

// denyWriteRow is what an entry's row says of it.
type denyWriteRow struct {
	pos Pos
	raw string
}

// positions is a heap of entries by their position in the contract, the first on top.
type positions []int

func (h positions) Len() int           { return len(h) }
func (h positions) Less(i, j int) bool { return h[i] < h[j] }
func (h positions) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *positions) Push(x any)        { *h = append(*h, x.(int)) }
func (h *positions) Pop() any {
	last := len(*h) - 1
	i := (*h)[last]
	*h = (*h)[:last]
	return i
}

// governed is the places of u that matter (placedDenyWrite.governed), and whether a write entry covers one. The entry is
// asked at each of its places: a symlink beneath a write entry leading out of every one is held at its name, or the agent
// could replace the link.
func (d *declaredDenyWrites) governed(u userDenyWrite) (governed []governedPlace, inWrite bool) {
	for _, at := range u.places() {
		w, ok := d.writes.enclosing(at)
		inWrite = inWrite || ok
		if !ok {
			_, ok = d.asks.above(at)
		}
		if ok {
			governed = append(governed, governedPlace{at: at, write: w, from: at})
		}
	}
	return governed, inWrite
}

// keep adds the entry p after the ones kept, to be taken up.
func (d *declaredDenyWrites) keep(p placedDenyWrite) {
	if d.places == nil {
		d.places = map[string]*deniedPlace{}
	}
	i := len(d.kept)
	for _, at := range p.u.places() {
		c := d.places[at]
		if c == nil {
			c = &deniedPlace{}
			d.places[at] = c
		}
		c.entries = append(c.entries, i)
	}
	p.due = true
	d.kept, d.due = append(d.kept, p), append(d.due, i)
}

// settle takes up, with add, each entry no other covers, in the contract's order. add says whether the entry is held. One
// that is not covers nothing, so the entries it alone covered are taken up in turn: a later one in its place in the
// order, an earlier one in the next round. Each entry is taken up at most once.
func (d *declaredDenyWrites) settle(add func(p *placedDenyWrite) (held bool)) {
	for len(d.due) > 0 {
		round := d.due
		d.due = nil
		heap.Init(&round)
		for len(round) > 0 {
			i := heap.Pop(&round).(int)
			p := &d.kept[i]
			p.due = false
			if p.settled || d.covered(i) {
				continue
			}
			p.settled = true
			if add(p) {
				continue
			}
			for _, j := range d.unhold(i) {
				if j > i {
					heap.Push(&round, j)
				} else {
					d.due = append(d.due, j)
				}
			}
		}
	}
}

// unhold says that nothing holds kept[i], and returns the entries to ask about again: at each of its places the entry
// that is now the first there, or, where none is left, all that leaned on the place.
func (d *declaredDenyWrites) unhold(i int) []int {
	d.kept[i].unheld = true
	var again []int
	for _, at := range d.kept[i].u.places() {
		c := d.places[at]
		var ask []int
		if j, ok := c.other(d, i); ok {
			ask = []int{j}
		} else {
			ask, c.leaning = c.leaning, nil
		}
		for _, j := range ask {
			if p := &d.kept[j]; !p.settled && !p.due {
				p.due = true
				again = append(again, j)
			}
		}
	}
	return again
}

// covered reports whether others refuse every modification at each place of kept[i] that matters: placed by where it
// leads alone, an entry whose link lies outside the covering entry was dropped, and the link left replaceable.
func (d *declaredDenyWrites) covered(i int) bool {
	for g := range d.kept[i].governed {
		if !d.coveredAt(i, &d.kept[i].governed[g]) {
			return false
		}
	}
	return true
}

// coveredAt reports whether another entry than kept[i] refuses every modification at the place g: one with a place at
// it (the earlier of two at one place), or above it with no write entry between. The entry is then listed as leaning on
// that place, and the next question goes on from there, since an entry that covers nothing now never will.
func (d *declaredDenyWrites) coveredAt(i int, g *governedPlace) bool {
	for at := range atOrAbove(g.from) {
		if c := d.places[at]; c != nil {
			if j, ok := c.other(d, i); ok && (at != g.at || j < i) {
				if c != g.on {
					g.on, g.from = c, at
					c.leaning = append(c.leaning, i)
				}
				return true
			}
		}
		if at == g.write.resolved {
			return false // it grants beneath itself, whatever lies above it
		}
	}
	return false
}

// giveWay reports with report the entry of the row r, whose names the plane's map had no room for.
func (d *declaredDenyWrites) giveWay(r FSRule, report func(userDenyWrite)) {
	if d.byRow == nil {
		d.byRow = map[denyWriteRow][]int{}
		for i, p := range d.kept {
			at := denyWriteRow{pos: p.u.pos, raw: p.u.raw}
			d.byRow[at] = append(d.byRow[at], i)
		}
	}
	for _, i := range d.byRow[denyWriteRow{pos: r.Pos, raw: r.Raw}] {
		if p := &d.kept[i]; p.settled && !p.unheld {
			report(p.u)
			d.due = append(d.due, d.unhold(i)...)
			return
		}
	}
}

// holdDeclared is the names that hold the fs.deny_write entry u, which is not there, as a target of the built-in set is
// held (ADR 0177): each symlink its walk follows and the first name not there, in the folders a write entry covers,
// charged to the declared entries' share, a name the table holds already free of charge. why says what keeps the names
// from holding it, "" when they do, and fits is false when the share has no room for them: unlike a target of the set, an
// entry is held whole or reported, since the person named it. No names and no why is a link that leads out of every write
// entry, held at its own inode (linkRows). An entry is not held by a name that has a write entry or an fs.ask scope at or
// beneath it: a held name is asked before nearest wins, so it would refuse there what the contract grants.
func (b *fsBuilder) holdDeclared(u userDenyWrite, own *declaredDenyWrites) (names []HeldName, why string, fits bool) {
	d := b.heldSet
	found, w := d.namesOnTheWay(u.path)
	if !w.placed {
		return nil, "a link on its way loops, or leads through a folder that cannot be searched", true
	}
	links, cost := 0, 0
	for _, n := range found {
		if !n.Missing && n.Path == u.spelled() {
			continue // the entry's own link, held at its inode
		}
		if len(filepath.Base(n.Path)) > maxHeldNameLen {
			return nil, "the name " + filepath.Base(n.Path) + " is longer than the " + strconv.Itoa(maxHeldNameLen) + " bytes a held name may have", true
		}
		if n.Missing {
			if g, ok := d.writes.beneath(n.Path); ok {
				return nil, "it would be held at " + n.Path + " with all that lies beneath it, and the write entry " + g.declared + " lies there", true
			}
			if a, ok := own.asks.beneath(n.Path); ok {
				return nil, "it would be held at " + n.Path + " with all that lies beneath it, and the fs.ask scope " + own.asks.places[a] + " lies there", true
			}
		} else if links++; links > maxHeldLinks {
			return nil, "more than " + strconv.Itoa(maxHeldLinks) + " links lie on its way", true
		}
		if !d.held[n.Path] {
			cost++
		}
		names = append(names, n)
	}
	if _, writable := d.writes.enclosing(u.resolved); writable && !hasMissing(names) {
		return nil, "no name on its way can be held", true
	}
	for _, n := range names {
		if !d.held[n.Path] {
			if own.asked == nil {
				own.asked = map[string]bool{}
			}
			own.asked[n.Path] = true
		}
	}
	if d.spent[heldDeclared]+cost > maxHeldDeclared {
		return nil, "", false
	}
	d.spent[heldDeclared] += cost
	for _, n := range names {
		d.held[n.Path] = true
	}
	return names, "", true
}

// denyWriteNotHeld says that no tier holds the fs.deny_write entry u, which is not there, and why, so the agent may
// create it: path-missing from the top-level file, and from a profile an unenforced warning, which is an error under
// fs.assurance: kernel (a baseline's stays a warning, since the baseline refuses such a launch itself).
func (k *compiler) denyWriteNotHeld(u userDenyWrite, why string) {
	const msg = "fs.deny_write %q: %s does not exist, and no tier holds it (%s), so the agent may create it beneath the write entry"
	const fix = "create it (an empty file or directory) before the run"
	switch {
	case u.pos.File == k.top && !u.baseline:
		k.ds.errorf(u.pos, CodePathMissing, msg, u.raw, u.path, why).fix("%s, or remove the entry", fix)
	case !u.baseline && k.rt.FilesystemAssurance() == FSAssuranceKernel:
		k.ds.errorf(u.pos, CodeUnenforced, msg, u.raw, u.path, why).fix("%s, or drop fs.assurance: kernel to run with this warning", fix)
	default:
		k.ds.warnf(u.pos, CodeUnenforced, msg, u.raw, u.path, why).fix("%s to have it refused", fix)
	}
}

// askScopesResolved is every literal fs.ask scope, placed: an fs.deny_write entry beneath one is kept from its approvals
// (compileDenyWrite).
func (k *compiler) askScopesResolved() []string {
	if k.c.FS == nil {
		return nil
	}
	var out []string
	for _, raw := range k.c.FS.Ask {
		if raw != "" && !hasGlobMeta(raw) {
			out = append(out, filepath.Clean(k.resolve(k.abs(raw))))
		}
	}
	return out
}

// warnUserDenyWrite is an fs.deny_write entry's compile finding, positioned at the entry, as warnDenyWrite's is for a
// built-in target (ADR 0041 D1 (a), ADR 0071 (3)): none where the table is held at tier bpflsm, whose plane always
// decides; by default a warning that the entry is best effort at tier landlock (and on tier cgroup's fanotify
// listener), recorded in run_start's best_effort as fs.deny_write; under fs.assurance: kernel an error at a tier landlock
// the contract pins or the machine config holds, since every run there is refused, and a warning elsewhere.
// entry is the write entry it lies beneath, as declared.
func (k *compiler) warnUserDenyWrite(r FSRule, entry string) {
	if k.heldAt(backend.TierBPFLSM) {
		return
	}
	name := r.RuleName() + resolvedNote(r.Path, r.Resolved)
	if len(r.Names) > 0 {
		name += " (not there yet: a run may not make it"
		if note := heldNote(denyTarget{rule: r}); note != "" {
			name += "; " + note
		}
		name += ")"
	}
	// alike lets many of one reason print in short (WriteDiagnostics). An entry held by a name that is not there yet is
	// always printed, since what the run may not make is its own to say; the shared names bound how many there are.
	alike := func(reason string) string {
		if len(r.Names) > 0 {
			return ""
		}
		return reason
	}
	if k.rt.FilesystemAssurance() != FSAssuranceKernel {
		k.ds.warnf(r.Pos, CodeUnenforced, "%s: %s; best effort at tier landlock (and tier cgroup on the fanotify listener): "+
			"Landlock cannot deny beneath the write entry %q, so the seccomp supervisor refuses a modification there on its "+
			"copied pathname, which a path or symlink swapped between its check and the kernel's own lookup, or a hard link "+
			"made before the run, can still get past, and run_start lists %s in best_effort; a decision plane (tier cgroup "+
			"with lsm or fmod_ret, or bpflsm) refuses it race-free", name, UserDenyWriteLabel, entry, BestEffortUserDenyWrite).
			fixByLevels("set fs.assurance: kernel to refuse a run no decision plane enforces it in, or run at a root tier with a decision plane",
				"grant write to folders that do not hold it").
			ofLevel().alike = alike("fs.deny_write best effort")
		return
	}
	if k.rt.Tier == backend.TierLandlock && !k.buildCapped {
		k.ds.errorf(r.Pos, CodeUnenforced, "%s: fs.assurance: kernel needs a kernel decision plane to refuse modifications "+
			"beneath the write entry %q, and tier landlock has none, so every run of this contract is refused before the "+
			"child starts", name, entry).
			fixByLevels("run at a root tier with a kernel decision plane (tier: cgroup with lsm/fmod_ret, or bpflsm), or drop "+
				"fs.assurance: kernel to run with the supervisor's best-effort refusal (%s)",
				"drop fs.assurance: kernel to run with the supervisor's best-effort refusal (%s)", UserDenyWriteLabel)
		return
	}
	k.ds.warnf(r.Pos, CodeUnenforced, "%s: %s; fs.assurance: kernel refuses a run no kernel decision plane decides (tier "+
		"landlock, tier cgroup on the fanotify listener) before the child starts", name, UserDenyWriteLabel).
		fixByLevels("run where a decision plane loads (tier cgroup with lsm/fmod_ret, or bpflsm)", "drop fs.assurance: kernel").
		ofLevel().alike = alike("fs.deny_write needs a plane")
}

// The bounds of the search for linked files beneath the deny_write directory targets (searchDenyWriteLinked). What it
// reads may be what an earlier run planted there before the entry existed, so it reads a bounded amount.
const (
	// maxDenyWriteLinked is how many linked files the plane keys for the targets together: a share of its fs rows
	// (decide.PlaneRowsMax, 4096), past which the table would fall back from the plane altogether.
	maxDenyWriteLinked = 256
	// maxDenyWriteLinkEntries is how many directory entries the search reads for the targets together;
	// maxDenyWriteLinkDepth how many levels beneath a target it descends. Its wall clock is the scans' guard
	// (scanGuardTime), which refuses the compile.
	maxDenyWriteLinkEntries = 1 << 15
	maxDenyWriteLinkDepth   = 16
)

// searchDenyWriteLinked walks each deny_write directory target, an fs.deny_write directory entry or a built-in one
// (R20: .git/hooks, .claude), for the regular files beneath it with more than one hard link. A write
// through another name of such a file, which an earlier run could have made before the entry existed, walks from that
// name's directory to the write entry above it, so the plane refuses it only where the file's own inode is keyed, as a
// file entry's or a file target's is; keyDenyWriteLinked decides which files need that once every fs entry is in the
// table. Not searched: a subtree a nested write entry reopens (of an fs.deny_write entry; none reopens a built-in
// target), what a symlink leads to, and anything for a table held at tier landlock, where no plane decides and no tier
// sees the other name (the entry's best-effort warning says so). A search a bound cuts, or one that meets a directory
// it cannot list, is reported at the target (linkSearchCut).
func (b *fsBuilder) searchDenyWriteLinked(writes *writeIndex) {
	k := b.k
	if k.heldAt(backend.TierLandlock) {
		return
	}
	s := &linkSearch{left: maxDenyWriteLinkEntries, guard: k.scanGuard(scanLinks), writes: writes,
		seen: map[string]bool{}, files: map[fileKey]int{}, cutShort: k.namePredictionUnavailable, acc: k.acc, failed: k.probeFailed}
	for i := range k.rt.DenyWrite {
		// A built-in directory target is searched too: the same alias reaches a hook. No write entry reopens one, so
		// its search skips none.
		r := &k.rt.DenyWrite[i]
		if mode, err := k.look(r.Resolved, false); err != nil || mode != syscall.S_IFDIR {
			continue
		}
		s.why, s.at, s.reopens, s.pos = "", i, r.IsDeclaredDenyWrite(), r.Pos
		if !r.IsDeclaredDenyWrite() {
			if w, ok := writes.enclosing(r.Resolved); ok {
				s.pos, _ = b.writeEntry(w.declared) // a built-in target's findings are at the write entry it lies beneath
			}
		}
		s.walk(filepath.Clean(r.Resolved), 0) // clean, as the names beneath it are spelled (entryPath)
		if s.late {
			// The clock never decides which files are keyed: a search still running when its guard ends refuses the
			// compile, under every fs.assurance. (Until 2026-12-18 it warned and went on, except under kernel.)
			d := k.scanOutOfTime(s.pos, r.RuleName()+resolvedNote(r.Path, r.Resolved)+": the search beneath it for files with another hard link "+
				"(all deny_write folders share the limit)",
				"remove what slows the search beneath "+r.Resolved+" (a deep or very large tree), or name the files to protect in fs.deny_write, which the plane keys at their own inodes")
			d.everyTier = false // no search runs for a table held at tier landlock
			break
		}
		if s.why != "" {
			k.linkSearchCut(r, s.pos, s.why)
		}
	}
	k.linked = s
}

// keyDenyWriteLinked sets RuleTable.DenyWriteLinked from the files searchDenyWriteLinked met: the ones the plane keys at
// their inodes. The plane keys one fs row per inode, and a table two of whose rows are one file runs on the fanotify
// listener at tier cgroup and is refused at tier bpflsm, so it records at most one name per file, the
// first the search met, and none for a file that needs no row of its own:
//
//   - every name of it lies beneath a target the search walked: each refuses by its path, and the target refuses a
//     link out of it;
//   - another row the plane keys holds its inode and refuses its modification (a deny_write file target, a deny_read
//     file entry): that row answers every name of the file. Compaction never drops such a row (ADR 0043 D6 keeps a
//     row whose file has another link).
//
// A file another row holds while granting its modification (an fs.write file entry, say) is a contradiction: one row
// answers every name of it, and the two entries say opposite things of the file. Past maxDenyWriteLinked rows the
// search is cut (linkSearchCut). It runs after every pass that adds an fs entry (fsAskRead's).
func (k *compiler) keyDenyWriteLinked() {
	s := k.linked
	if s == nil || len(s.found) == 0 {
		return
	}
	need := make(map[fileKey]bool, len(s.found))
	for _, f := range s.found {
		if f.met < f.nlink {
			need[f.key] = true
		}
	}
	rows := k.planeFileRows(need)
	for _, f := range s.found {
		if !need[f.key] {
			continue
		}
		r := &k.rt.DenyWrite[f.at]
		if q, held := rows[f.key]; held {
			if q.grant >= 0 {
				k.ds.errorf(f.pos, CodeContradiction, "%s%s: %s beneath it is %s under another name (a hard link), which %s "+
					"lets the agent modify; the plane keys one row per file, so one answer holds for every name of it, and the "+
					"two entries say opposite things of the file", r.RuleName(), resolvedNote(r.Path, r.Resolved), f.path,
					q.path, k.rt.FS[q.grant].RuleName()).
					fix("remove the hard link (keep a copy of the file instead), or remove one of the two entries")
			}
			continue
		}
		if len(k.rt.DenyWriteLinked) == maxDenyWriteLinked {
			k.linkSearchCut(r, f.pos, "more than "+strconv.Itoa(maxDenyWriteLinked)+" such files")
			return
		}
		k.rt.DenyWriteLinked = append(k.rt.DenyWriteLinked, f.path)
	}
}

// linkSearchCut reports a linked-file search a bound cut beneath the deny_write target r, at pos: a file there it did
// not reach may be written through a name no row keys, at every tier. By default a warning; under fs.assurance: kernel
// an error, since that setting refuses a run in which no kernel decision plane holds a target, and the
// plane holds this one against a hard-link alias only where the search reached.
func (k *compiler) linkSearchCut(r *FSRule, pos Pos, why string) {
	what := r.RuleName() + resolvedNote(r.Path, r.Resolved) + ": the search beneath it for files with another hard link " +
		"stopped at " + why + ", so a file there that an earlier run linked from elsewhere may be written through that " +
		"other name at every tier"
	const fix = "remove the other hard links of the files beneath it (find %s -type f -links +1), or name such a file in " +
		"fs.deny_write, which the plane keys at its own inode"
	if k.baselineDenyWriteRow(r) {
		k.ds.errorf(pos, CodeBaselinePlacement, "%s; a baseline link inventory must be complete before launch", what).
			fix(fix+", or narrow/remove the baseline entry in its contributing layers", r.Resolved)
		return
	}
	if k.rt.FilesystemAssurance() == FSAssuranceKernel {
		k.ds.errorf(pos, CodeUnenforced, "%s; fs.assurance: kernel needs a kernel decision plane to refuse every name of "+
			"every file beneath it, so the contract does not compile", what).
			fix(fix+", or drop fs.assurance: kernel to run with this warning", r.Resolved)
		return
	}
	k.ds.warnf(pos, CodeUnenforced, "%s", what).fix(fix, r.Resolved)
}

// fileKey is a file's identity, its device and inode numbers: what the plane keys an fs row at.
type fileKey struct{ dev, ino uint64 }

// fileKeyOf is fi's identity, false when the platform reports none.
func fileKeyOf(fi os.FileInfo) (fileKey, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileKey{}, false
	}
	return fileKey{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true //nolint:unconvert // Dev and Ino are uint64 on linux/amd64 and arm64, not everywhere
}

// planeFileRow is a regular file the plane keys a row at for a deny_write target or an fs entry: its path, and the
// rt.FS index of the write entry through which its row grants a modification, -1 when the row refuses one.
type planeFileRow struct {
	path  string
	grant int
}

// planeFileRows is the rows of planeFileRow's kind whose file is one of need, by identity, stated as the plane's own
// shared-inode check states them, following a final symlink (decide.CompilePlane keys these paths): each deny_write
// target beneath a write entry, which refuses its modification, and each fs entry's canonical path, whose row answers a
// modification as planeModifyGrant says. One identity under two such rows is held granting when either grants.
func (k *compiler) planeFileRows(need map[fileKey]bool) map[fileKey]planeFileRow {
	out := map[fileKey]planeFileRow{}
	add := func(p string, grant func() int) {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			return
		}
		key, ok := fileKeyOf(fi)
		if !ok || !need[key] {
			return
		}
		g := grant()
		if have, dup := out[key]; dup && (have.grant >= 0 || g < 0) {
			return
		}
		out[key] = planeFileRow{path: p, grant: g}
	}
	refuses := func() int { return -1 }
	for i := range k.rt.DenyWrite {
		g := filepath.Clean(k.rt.DenyWrite[i].Governed())
		if slices.ContainsFunc(k.rt.FS, func(w FSRule) bool { return w.Kind == FSWrite && isAncestorOrSelf(w.Canonical(), g) }) {
			add(g, refuses)
		}
	}
	for i := range k.rt.FS {
		if r := &k.rt.FS[i]; r.Path != "" {
			q := r.Canonical()
			add(q, func() int { return k.planeModifyGrant(q) })
		}
	}
	return out
}

// planeModifyGrant is the rt.FS index of the write entry through which the plane's row at q grants a modification, as
// decide's compileRow answers it, -1 when the row refuses one: q lies at or beneath a deny_write target
// (DenyWriteTarget), or the nearest path at or above q that an entry of any kind but watch names is not a write
// entry's (SEMANTICS §2's walk; the lowest such entry there decides, and any write entry there grants here, the
// stricter reading), or no entry names any (an unmatched modification, refused).
func (k *compiler) planeModifyGrant(q string) int {
	if _, ok := k.rt.DenyWriteTarget(q, false); ok {
		return -1
	}
	for cur := q; ; cur = filepath.Dir(cur) {
		decided, write := false, -1
		for i := range k.rt.FS {
			r := &k.rt.FS[i]
			if r.Kind == FSWatch || !slices.ContainsFunc(r.Spellings(), func(s string) bool { return filepath.Clean(s) == cur }) {
				continue
			}
			decided = true
			if r.Kind == FSWrite && write < 0 {
				write = i
			}
		}
		if decided || cur == filepath.Dir(cur) {
			return write
		}
	}
}

// linkedFile is a regular file with more than one hard link that the search met beneath a deny_write directory target.
type linkedFile struct {
	key   fileKey
	path  string // the first of its names the search met
	at    int    // the rt.DenyWrite index of the target the search met that name beneath
	pos   Pos    // where that target's findings are positioned
	met   uint64 // how many of its names the search met beneath the targets it walked
	nlink uint64
}

// linkSearch is searchDenyWriteLinked's walk, what it has left of its bounds and what it found. Its files are bounded
// by the directory entries it reads.
type linkSearch struct {
	left    int
	guard   scanGuard
	writes  *writeIndex
	at      int  // the rt.DenyWrite index of the target being walked
	pos     Pos  // where that target's findings are positioned
	reopens bool // a write entry beneath the current target reopens its subtree (an fs.deny_write entry's)
	seen    map[string]bool
	files   map[fileKey]int // found's index of each file
	found   []linkedFile
	why     string // the count bound that cut the walk of the current target, "" while none has
	late    bool   // the search's guard ended (scanGuardTime): the compile is refused
	// cutShort is compiler.namePredictionUnavailable: a listing a permission failure stopped is one root finishes.
	cutShort func(path string, err error)
	// acc and failed are the compile's (access.refused, compiler.probeFailed): a listing a folder of the agent's own
	// refused refuses the compile.
	acc    *access
	failed func(err error)
}

func (s *linkSearch) walk(dir string, depth int) {
	switch {
	case s.late || s.guard.over():
		s.late = true
		return
	case depth > maxDenyWriteLinkDepth:
		s.why = strconv.Itoa(maxDenyWriteLinkDepth) + " levels beneath the entry"
		return
	case s.left <= 0:
		s.why = "its bound of " + strconv.Itoa(maxDenyWriteLinkEntries) + " directory entries read"
		return
	}
	limit := min(s.left, maxDirEntries)
	es, more, err := listDir(dir, limit)
	s.left -= len(es)
	switch {
	case more && limit < maxDirEntries:
		s.why = "its bound of " + strconv.Itoa(maxDenyWriteLinkEntries) + " directory entries read"
		return
	case err != nil || more:
		if err != nil && s.cutShort != nil {
			s.cutShort(dir, err)
		}
		var partial *partialListError
		if !errors.As(err, &partial) && permission(err) {
			// A folder of the agent's own whose mode takes its owner's read or search away refuses the compile, which
			// names it (access.refused); the search ends there.
			if d := s.acc.refused("open", dir, err, needList); d.refusal != nil {
				s.failed(d.refusal)
				return
			}
		}
		s.why = "a directory it could not list whole, " + dir
		return
	}
	// The files are looked at from dir, opened once (os.Root): each lstat of a full path walked every folder above
	// it again, and a target as deep as a core.hooksPath value can name, 1400 folders, made 32 000 files cost 2.7 s.
	var at *os.Root
	opened := false
	defer func() {
		if at != nil {
			_ = at.Close()
		}
	}()
	for _, e := range es {
		p := entryPath(dir, e.Name())
		if _, write := s.writes.at(p); s.reopens && write {
			continue // a write entry reopens it (nearest wins)
		}
		switch {
		case e.IsDir():
			s.walk(p, depth+1)
		case e.Type().IsRegular() && !s.seen[p]:
			s.seen[p] = true
			if at == nil && !opened {
				at, _ = os.OpenRoot(dir)
				opened = true // once a folder: a failed open is not asked again for each file
			}
			if !s.record(p, e, at) {
				return
			}
		}
		if s.why != "" {
			return
		}
	}
}

// entryPath is filepath.Join(dir, name) for a clean dir and a name a listing returned (never "", ".", ".." or one
// holding a slash), without Join's cleaning of the whole path again for every name.
func entryPath(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}

// record counts p, a regular file the walk met, under its file's identity when it has another hard link. at is p's
// directory opened, nil where it could not be: the entry's own lstat of p is the answer then. A look at p that a
// permission refusal stopped (a folder that lists but may not be searched) is told to unlooked, and one the machine
// failed refuses the compile (access.failureOf); record answers false for both: the walk of that folder ends there. A
// file gone since the listing is the tree's answer.
func (s *linkSearch) record(p string, e os.DirEntry, at *os.Root) bool {
	var fi os.FileInfo
	var err error
	if at != nil {
		fi, err = linkSearchLstat(at, e.Name())
	} else {
		fi, err = e.Info()
	}
	switch {
	case err != nil && permission(err):
		s.unlooked(p, err)
		return false
	case err != nil:
		if f := s.acc.failureOf("lstat", p, err, needName); f != nil {
			s.failed(f)
			return false
		}
		return true
	case nlinkOf(fi) < 2:
		return true
	}
	key, ok := fileKeyOf(fi)
	if !ok {
		return true
	}
	if i, dup := s.files[key]; dup {
		s.found[i].met++
		return true
	}
	s.files[key] = len(s.found)
	s.found = append(s.found, linkedFile{key: key, path: p, at: s.at, pos: s.pos, met: 1, nlink: nlinkOf(fi)})
	return true
}

// linkSearchLstat is the hard-link search's look at a file from its opened folder; a variable so a test can fail it.
var linkSearchLstat = (*os.Root).Lstat

// unlooked is a look at the file p that the permission refusal err stopped, told as a refused listing is: a folder of
// the agent's own on its way refuses the compile, naming it (access.refused); any other cuts the search there, since a
// file the search cannot look at may have another hard link.
func (s *linkSearch) unlooked(p string, err error) {
	if s.cutShort != nil {
		s.cutShort(p, err)
	}
	if d := s.acc.refused("lstat", p, err, needName); d.refusal != nil {
		s.failed(d.refusal)
		return
	}
	s.why = "a file it could not look at, " + p
}
