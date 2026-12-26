// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"cmp"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// A target of the built-in deny_write set (R20) is a row keyed by the inode where its walk lands. Two kinds of name on
// its way have no inode row of their own (ADR 0177): a symlink the walk follows in a folder a write entry covers (a
// dotfiles setup: ~/.config/systemd a link into ~/dots, with fs.write over ~/.config), and a place not there yet
// (~/.config/environment.d, a repository's .mcp.json). Each is held in its folder (FSRule.Names): the plane keys it by
// the folder's inode and refuses removing, renaming and making that one name and anything beneath it, and the
// supervisor and Evaluate refuse the same by name (HeldName.Reaches). A real folder on the way needs no name: removing
// it means emptying it, and renaming it is refused by the rows the plane keys up to the write entry.

// The plane keeps each held name in a map of PlaneNameRows a run, beside the built-in refusals' names and the contract's
// own listeners (heldNamesFit). Each kind of candidate has a share of it no other kind can spend (heldPass), each
// repository the walks find spends at most maxHeldRepo of the walks' share, so the first ones found cannot spend what
// the others need, what one git config's values name spends at most maxHeldConfig of its repository's, so a config
// cannot spend what git reads there whatever the config says, and one target holds at most maxHeldLinks links on its
// way: an earlier run can plant a chain of 40 links where a later one probes. A protected row keys a name of at most
// maxHeldNameLen bytes (one sun_path less its NUL). The walks' candidates are charged once the walks are over, the
// repositories nearest the working folder first (settle).
//
// The shares fill the map with what was measured beside them: the built-in refusals' names take 20 rows. A repository's
// root has nine harness and editor places; the names git reads cost three where they are not there (its git directory's
// commondir and config.worktree, and the root's HEAD, a clone's), five for a checkout of the repo tool's (its .git link
// and its git directory's hooks link too). So the walks' share holds what git reads in 34 clones or 20 such checkouts
// beneath one entry, and their harness places have a share of their own, which runs out first.
//
// The contract's own fs.deny_write entries not there yet have a share beside those (maxHeldDeclared, holdDeclared). A
// table with every share spent and such entries has more names than the map: the walks' give way first (namesGivenWay),
// and a table with no such entry has the names it had.
const (
	maxHeldFixed    = 64
	maxHeldWalk     = 104
	maxHeldHarness  = 32
	maxHeldRepo     = 8
	maxHeldConfig   = 4
	maxHeldHome     = 32
	maxHeldDeclared = 32
	maxHeldLinks    = 4
	maxHeldNameLen  = 107
	// PlaneNameRows is the plane's map of names (decide.PlaneListenRowsMax): Unix listeners, the built-in refusals' names
	// and the names the deny_write set holds.
	PlaneNameRows = 256
)

// heldPass is the kind of candidate the set takes up now, whose share of the names it spends: the fixed targets of the
// repositories and the working folder, then of the other write entries (heldFixed, probed in that order); what git
// reads in the repositories and submodules the walks beneath the entries find (heldWalk), and the harness and editor
// places at their roots (heldHarness); the home directory's places and the global core.hooksPath values (heldHome). The
// contract's own fs.deny_write entries not there yet are no candidates of the set and spend heldDeclared.
type heldPass uint8

const (
	heldFixed heldPass = iota
	heldWalk
	heldHarness
	heldHome
	heldDeclared
)

// heldShare is each pass's share of the names.
var heldShare = [...]int{heldFixed: maxHeldFixed, heldWalk: maxHeldWalk, heldHarness: maxHeldHarness, heldHome: maxHeldHome,
	heldDeclared: maxHeldDeclared}

// whatShell is what a shell startup file is to the set. A shell reads its startup files from the home directory alone, so
// at a write entry's root one that is not there is no place anything reads (denySearch.fixedPass).
const whatShell = "shell startup"

// targetSet gathers the set as the search finds its candidates (denySearch's probe): each target's row and its held names,
// the regrants, and the links whose target is not there yet and that no name holds.
type targetSet struct {
	b        *fsBuilder
	writes   *writeIndex
	made     map[string]bool // the write entries a run makes, not there at compile: a walk goes on into them
	regrants map[string]bool
	targets  []denyTarget
	nowhere  []denyNowhere
	// unfollowed are the links of the set beneath a write entry whose walk compile could not follow to its end.
	unfollowed []denyNowhere

	seen, seenNowhere map[string]bool
	// seenSpelling is the rows added at a spelling through a .git link (add's spelling).
	seenSpelling map[string]bool
	held         map[string]bool // a name on the way to several targets is held once, by the first
	pass         heldPass
	spent        [len(heldShare)]int
	// place is the repository the search takes up now (its root, or a git directory under modules/), or the folder, which
	// a target belongs to, and placeSpent what each place has spent of the walks' share (maxHeldRepo). from is the git
	// config whose include or core.hooksPath values the search probes now, "" for the rest, and fromSpent what each
	// config has spent of its place's names (maxHeldConfig), by place and config.
	place, from string
	placeSpent  map[string]int
	fromSpent   map[string]int
	// cwd is the working folder, resolved, and deferring says the candidates are gathered (pending) to be charged once the
	// walks are over (settle).
	cwd       string
	deferring bool
	pending   []claim
	// over counts, by the write entry each lies beneath, the targets not held by every name on their way, overPlaces is
	// the places they belong to, in the order met, and overConfigs the git configs whose values were left past their
	// share.
	over        map[string]int
	overPlaces  map[string][]string
	overConfigs map[string][]string
}

func newTargetSet(b *fsBuilder, writes []writePath) *targetSet {
	d := &targetSet{b: b, writes: newWriteIndex(writes, b.k.o.placeWork), made: map[string]bool{}, regrants: map[string]bool{}, seen: map[string]bool{},
		seenNowhere: map[string]bool{}, seenSpelling: map[string]bool{}, held: map[string]bool{}, placeSpent: map[string]int{},
		fromSpent: map[string]int{}, over: map[string]int{}, overPlaces: map[string][]string{}, overConfigs: map[string][]string{}}
	for _, r := range b.rules {
		if r.Kind == FSWrite && r.Missing {
			d.made[r.Resolved] = true
		}
	}
	return d
}

// add takes up one candidate of the set; made says one not there is a target too, held by its name, and spelling that
// path is spelled through a symlink git reads to choose a git directory (a .git link): a row at that spelling holds the
// link, since the plane keys each name on it at its own inode (linkRows), so it is added even where what it names is
// held under another spelling already, and wherever that lies. way is path as git spells it, before ".." is taken
// (a core.hooksPath value joined to its worktree, a gitdir joined to its file's folder), whose walk names the links to
// hold (namesOnTheWay); "" when it is path. Whether it exists, and where it leads, is the kernel's
// answer (probeLanding): the path can be the agent's choice (a core.hooksPath value, a .git file's gitdir), and the walk
// is the kernel's, never filepath.EvalSymlinks's. Everything a target costs is spent here, under the search's guard, not
// after it: placeReads is how many reads a placement of where a link leads nowhere made, and the walk of a following
// open that answered ELOOP twice (landing.reads), for the search to charge. A probe the kernel did not answer adds
// nothing and refuses the compile (compiler.probeFailed).
func (d *targetSet) add(path, way, what string, made, spelling bool) (placeReads int) {
	if way == "" {
		way = path
	}
	k := d.b.k
	l, ok, err := k.acc.probeLandingName(path)
	placeReads = l.reads // a following open that answered ELOOP twice, walked again (fdPath)
	if err != nil {
		k.probeFailed(err)
		return placeReads
	}
	res, name, followed := l.at, l.name, l.followed
	if !ok || !followed {
		// A candidate this process cannot walk to, or whose link it cannot follow, because of a folder on the way it
		// may not search, is one root's probe lands: a root-tier prediction is unknown (walkCut asks the kernel which it
		// was; a link that leads nowhere is the same for root and is not reported).
		k.walkCut(path)
	}
	if !ok {
		if made {
			d.addMissing(path, way, what)
		}
		return placeReads
	}
	if d.seen[name] && !spelling {
		return placeReads
	}
	names, w := d.namesOnTheWay(way)
	if !followed {
		// A symlink leading nowhere yet (or looping) is held as the link, which keeps its name. Where it leads is held by
		// the first name not there when the run could make it; past the names' budget, compile says so. The walk that
		// placed it read one name a read, which the agent can make up to unixPlaceNames.
		placeReads += len(w.names)
		if hasMissing(names) && w.placed {
			d.hold(path, name, w.place, what, names, true, spelling)
			return placeReads
		}
		if w.placed && !d.seenNowhere[w.place] {
			if under, ok := d.writes.enclosing(w.place); ok {
				d.seenNowhere[w.place] = true
				d.nowhere = append(d.nowhere, denyNowhere{path: path, place: w.place, what: what, under: under})
			}
		}
		if !w.placed && !d.seenNowhere[name] {
			// A walk that loops, passes 40 links or meets a folder this process may not search places nothing, so no
			// name on its way is held: compile names the link (denyWrite).
			if under, ok := d.writes.enclosing(name); ok {
				d.seenNowhere[name] = true
				d.unfollowed = append(d.unfollowed, denyNowhere{path: path, what: what, under: under})
			}
		}
	}
	d.hold(path, name, res, what, names, false, spelling)
	return placeReads
}

// addMissing takes up a candidate that is not there, whose walk as git spells it is way: a target only when the run could
// make it, a name on its way being held, and then held by those names alone, since no tier keys an inode that is not
// there.
func (d *targetSet) addMissing(path, way, what string) {
	names, w := d.namesOnTheWay(way)
	if !w.placed || len(names) == 0 {
		return
	}
	d.hold(path, w.place, w.place, what, names, true, false)
}

// hold makes the target the candidate path names: its walk lands at res (where the run would make it, when missing),
// name is the link's own place when path is a symlink, else res, and names are what namesOnTheWay found. The target lies
// beneath the write entry that covers where it lands, its link, or the folder of the first name it holds; with none,
// every modification there is refused already, and it is no target. A spelling's row (add's spelling) is spelled as
// path, and lies beneath the write entry that covers that spelling when no other does.
func (d *targetSet) hold(path, name, res, what string, names []HeldName, missing, spelling bool) {
	if d.seen[name] && !spelling {
		return
	}
	under, ok := d.writes.enclosing(res)
	if !ok {
		// Where it leads lies outside every write entry, where every write is refused already; a link to it whose own name
		// lies beneath a write entry is held there, or the agent could put a directory of its own in the link's place.
		if under, ok = d.writes.enclosing(name); !ok && spelling {
			under, ok = d.writes.enclosing(filepath.Clean(path))
		}
	}
	// The row alone holds a target that is there by the inode it lands on, or by its link's own (linkRows); one not there,
	// or beneath a write entry only by the folder of a name on its way, is held by its names alone.
	alone := ok && !missing
	if !ok && len(names) > 0 {
		under, ok = d.writes.enclosing(filepath.Dir(names[0].Path))
	}
	if !ok {
		return
	}
	c := claim{path: path, name: name, res: res, what: what, names: names, missing: missing, spelling: spelling, under: under,
		alone: alone, share: share{pass: d.pass, place: d.place, from: d.from}}
	if d.deferring {
		d.pending = append(d.pending, c)
		return
	}
	d.settleClaim(c)
}

// claim is a candidate hold found, with the write entry it lies beneath, before its names are charged to the share it
// was found for (settleClaim).
type claim struct {
	path, name, res, what string
	names                 []HeldName
	missing, spelling     bool
	under                 writePath
	alone                 bool
	share                 share
}

// share is which share of the names a candidate spends: its pass's, and in the walks' its place's (maxHeldRepo) and the
// git config's whose value named it (maxHeldConfig), "" for none.
type share struct {
	pass        heldPass
	place, from string
}

// settleClaim makes the target c names, charging its names to its share: the first candidate of a name makes its target,
// unless nothing could hold it, when a later one may.
func (d *targetSet) settleClaim(c claim) {
	k := d.b.k
	if d.seen[c.name] && !c.spelling {
		return
	}
	if !c.spelling || c.name == c.res {
		// A spelling's row stands for the plain one only where its last name is no link: a link there keeps a row of its
		// own, at its own name.
		d.seen[c.name] = true
	}
	for _, w := range d.writes.list {
		if isAncestorOrSelf(c.res, w.resolved) {
			d.regrants[w.declared] = true
		}
	}
	if _, named := d.writes.at(c.res); named && !k.askScope {
		return // the author named it in fs.write
	}
	spelled := rebase(c.path, c.under)
	if c.name != c.res && !c.missing && !c.spelling {
		// A link is held at its own name as the kernel's lookup lands there, the spelling the supervisor matches an end
		// with when the agent's own does not match (R15c), and the plane keys (linkRows). One leading nowhere yet keeps
		// the spelling it was found by, which is the link's.
		spelled = c.name
	}
	if c.spelling {
		if d.seenSpelling[spelled] {
			return
		}
		d.seenSpelling[spelled] = true
	}
	own, shared, short, capped := d.charge(c.names, spelled, c.share)
	if short {
		entry := c.under.declared
		d.over[entry]++
		d.overPlaces[entry] = appendPlace(d.overPlaces[entry], c.share.place)
		if capped {
			d.overConfigs[entry] = appendPlace(d.overConfigs[entry], c.share.from)
		}
		if len(own) == 0 && len(shared) == 0 && !c.alone {
			if !c.spelling {
				delete(d.seen, c.name) // another candidate of the name, from a share with room, may hold it
			}
			return // nothing holds it: the run may make it, as compile says (warnOver)
		}
	}
	r := FSRule{Path: spelled, Kind: FSDenyWrite, BuiltIn: true, Unenforced: true, Resolved: c.res, Missing: c.missing, Names: own}
	if fi, err := os.Lstat(c.res); err == nil {
		d.b.meta(&r, fi, c.res, Pos{})
	}
	d.targets = append(d.targets, denyTarget{rule: r, what: c.what, under: c.under, pass: c.share.pass, place: c.share.place,
		alone: c.alone, shared: shared})
}

// settle charges the candidates the walks gathered (deferring), the places of the write entry the working folder lies
// beneath first, nearest the working folder first, then each write entry's, in the contract's order, nearest its root
// first, and among places as near, the one made first (placeOrder); each place's candidates in the order the search
// found them, which takes what git reads there whatever its configs say before what they name. A place's name decides
// nothing, so repositories an agent makes beside the person's come after them; one it makes nearer the working folder,
// or a folder made before the person's that it turns into a repository, still comes first, and the warning names what
// that left out (warnOver).
func (d *targetSet) settle() {
	d.deferring = false
	pending := d.pending
	d.pending = nil
	keys := map[string]placeOrder{}
	key := func(place string) placeOrder {
		o, ok := keys[place]
		if !ok {
			o = d.orderOf(place)
			keys[place] = o
		}
		return o
	}
	slices.SortStableFunc(pending, func(a, b claim) int { return key(a.share.place).compare(key(b.share.place)) })
	for _, c := range pending {
		d.settleClaim(c)
	}
}

// placeOrder is where settle takes up a place's candidates: away says it lies beneath another write entry than the one
// the working folder lies beneath, distance is its distance from the working folder in folders up and down (beneath
// that entry), entry the index of the write entry it lies beneath, depth its folders beneath that entry's root, made
// when the place was made (madeAt). The place's path only makes the order total, for two spellings of one folder.
type placeOrder struct {
	away                   bool
	distance, entry, depth int
	made                   madeAt
	place                  string
}

func (a placeOrder) compare(b placeOrder) int {
	if a.away != b.away {
		if a.away {
			return 1
		}
		return -1
	}
	return cmp.Or(cmp.Compare(a.distance, b.distance), cmp.Compare(a.entry, b.entry), cmp.Compare(a.depth, b.depth),
		a.made.compare(b.made), strings.Compare(a.place, b.place))
}

// madeAt is when a folder was made, as far as its file system tells: its birth time, which no write to the folder
// changes and which no folder made later can have earlier, then its inode number, which breaks a tie of two folders
// born in one tick of the clock that stamps them. Where the file system keeps no birth time the inode number alone
// orders them, which a run can influence. known ranks the places with a birth time first, then those whose file system
// keeps none, then those not looked at.
type madeAt struct {
	known int
	sec   int64
	nsec  uint32
	ino   uint64
}

const (
	madeBorn = iota
	madeNoBirth
	madeUnknown
)

func (a madeAt) compare(b madeAt) int {
	return cmp.Or(cmp.Compare(a.known, b.known), cmp.Compare(a.sec, b.sec), cmp.Compare(a.nsec, b.nsec), cmp.Compare(a.ino, b.ino))
}

// statBirth is statx, a variable so a test can give folders birth times the clock's tick would not.
var statBirth = unix.Statx

// madeAtOf is the folder p's madeAt. The look does not follow a link at p, so a link the agent put there is ordered as
// the link it made; p is a place the search walked already.
func madeAtOf(p string) madeAt {
	var st unix.Statx_t
	if statBirth(unix.AT_FDCWD, p, unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_DONT_SYNC, unix.STATX_BTIME|unix.STATX_INO, &st) != nil {
		return madeAt{known: madeUnknown}
	}
	if st.Mask&unix.STATX_BTIME == 0 {
		return madeAt{known: madeNoBirth, ino: st.Ino}
	}
	return madeAt{known: madeBorn, sec: st.Btime.Sec, nsec: st.Btime.Nsec, ino: st.Ino}
}

// orderOf is the place p's placeOrder.
func (d *targetSet) orderOf(p string) placeOrder {
	o := placeOrder{away: true, entry: len(d.writes.list), place: p}
	w, ok := d.writes.enclosing(p)
	if !ok {
		return o
	}
	o.entry, o.depth = slices.Index(d.writes.list, w), len(placeNames(p))-len(placeNames(w.resolved))
	if cw, ok := d.writes.enclosing(d.cwd); d.cwd != "" && ok && cw == w {
		o.away, o.distance = false, folderDistance(p, d.cwd)
	}
	o.made = madeAtOf(p)
	return o
}

// folderDistance is how many folders up and then down the way from the absolute path a to b takes.
func folderDistance(a, b string) int {
	an, bn := placeNames(a), placeNames(b)
	common := 0
	for common < len(an) && common < len(bn) && an[common] == bn[common] {
		common++
	}
	return len(an) - common + len(bn) - common
}

// appendPlace is places with place added, once, in the order met; "" adds nothing.
func appendPlace(places []string, place string) []string {
	if place == "" || slices.Contains(places, place) {
		return places
	}
	return append(places, place)
}

// charge is the names of names the target holds itself (own), out of the share by took it up for, in the walks' share
// out of its place's maxHeldRepo, and for a target a git config's value names out of that config's maxHeldConfig in its
// place: not a link that is the target's own name, which the inode row the plane keys at it holds (linkRows), nor one an
// earlier target holds already (shared), nor one beneath another of its names held with what lies beneath it. A name too
// long for the plane's key is held as the nearest folder above it that fits (fitName). The names not there come first,
// then the links in the walk's order, at most maxHeldLinks of them; short says a name did not fit, capped that the
// config's part was what it did not fit.
func (d *targetSet) charge(names []HeldName, spelled string, by share) (own []HeldName, shared []string, short, capped bool) {
	var want []HeldName
	for _, n := range names {
		if n.Path == spelled && !n.Missing {
			continue
		}
		f, ok := d.fitName(n)
		switch {
		case !ok:
			short = true
		case d.held[f.Path]:
			shared = append(shared, f.Path)
		case !slices.ContainsFunc(want, func(w HeldName) bool { return w.Path == f.Path }):
			want = append(want, f)
		}
	}
	all := slices.Clone(want)
	want = slices.DeleteFunc(want, func(n HeldName) bool {
		return slices.ContainsFunc(all, func(m HeldName) bool { return m.Missing && m.Path != n.Path && Covers(m.Path, n.Path) })
	})
	slices.SortStableFunc(want, func(a, b HeldName) int {
		switch {
		case a.Missing == b.Missing:
			return 0
		case a.Missing:
			return -1
		}
		return 1
	})
	links := 0
	perPlace := by.pass == heldWalk && by.place != ""
	config := by.place + "\x00" + by.from
	for _, n := range want {
		if !n.Missing {
			if links == maxHeldLinks {
				short = true
				continue
			}
			links++
		}
		if by.from != "" && d.fromSpent[config] == maxHeldConfig {
			short, capped = true, true
			continue
		}
		if d.spent[by.pass] == heldShare[by.pass] || (perPlace && d.placeSpent[by.place] == maxHeldRepo) {
			short = true
			continue
		}
		d.spent[by.pass]++
		if perPlace {
			if d.placeSpent == nil {
				d.placeSpent = map[string]int{}
			}
			d.placeSpent[by.place]++
		}
		if by.from != "" {
			if d.fromSpent == nil {
				d.fromSpent = map[string]int{}
			}
			d.fromSpent[config]++
		}
		d.held[n.Path] = true
		own = append(own, n)
	}
	return own, shared, short, capped
}

// fitName is n as a protected row can key it: n when its last name fits maxHeldNameLen, else the nearest folder above
// it whose name fits and whose own folder a write entry covers, held with all that lies beneath it, which holds more
// than n does. false when there is none: the write entry's own root and what lies above it are no name the run can
// replace.
func (d *targetSet) fitName(n HeldName) (HeldName, bool) {
	if len(filepath.Base(n.Path)) <= maxHeldNameLen {
		return n, true
	}
	for cur := filepath.Dir(n.Path); cur != "/" && cur != "."; cur = filepath.Dir(cur) {
		if _, writable := d.writes.enclosing(filepath.Dir(cur)); !writable {
			break
		}
		if len(filepath.Base(cur)) <= maxHeldNameLen {
			return HeldName{Path: cur, Missing: true}, true
		}
	}
	return HeldName{}, false
}

// namesOnTheWay is the names of path's walk (walkTarget) the run could replace or make: each symlink the walk follows and
// the first name not there, in a folder a write entry covers. A name after a missing one lies beneath it. A missing name
// that is a write entry the run makes is the run's own folder, and the walk goes on into it. A file in the way ends the
// walk and is held as a missing name is, since the run could replace it with a folder; a folder this process may not
// search ends it with nothing more, since nothing beneath it can be reached. A look the kernel did not answer ends it
// too, and refuses the compile (compiler.probeFailed).
func (d *targetSet) namesOnTheWay(path string) ([]HeldName, targetWalk) {
	k := d.b.k
	// Most candidates are a name not there in a folder that is, reached through no link: one walk of the folder answers
	// those, and the search probes thousands of them. A folder spelled with ".." can land where its clean spelling does
	// through a link before the "..", which only the whole walk names.
	if dir, base, ok := splitAsWalked(path); ok && !hasDotDot(dir) {
		l, ok, err := k.acc.probeLanding(dir)
		if err != nil {
			k.probeFailed(err)
			return nil, targetWalk{place: path}
		}
		if r := l.at; ok && l.followed && r == filepath.Clean(dir) {
			p := filepath.Join(r, base)
			_, err := statMode(p, false)
			if err := k.acc.failure("lstat", p, err); err != nil {
				k.probeFailed(err)
				return nil, targetWalk{place: path}
			}
			if errors.Is(err, unix.ENOENT) && !d.made[p] {
				w := targetWalk{place: p, placed: true}
				if _, writable := d.writes.enclosing(r); writable {
					return []HeldName{{Path: p, Missing: true}}, w
				}
				return nil, w
			}
		}
	}
	w := k.walkTarget(path)
	if !w.placed {
		return nil, w
	}
	var names []HeldName
	prev := ""
	for _, n := range w.names {
		_, writable := d.writes.enclosing(filepath.Dir(n))
		mode, err := statMode(n, false)
		if err := k.acc.failure("lstat", n, err); err != nil {
			k.probeFailed(err)
			return names, w
		}
		switch {
		case err == nil && mode == unix.S_IFLNK:
			if writable {
				names = append(names, HeldName{Path: n})
			}
		case err == nil:
		case errors.Is(err, unix.ENOENT) && d.made[n]:
		case errors.Is(err, unix.ENOENT):
			if writable {
				names = append(names, HeldName{Path: n, Missing: true})
			}
			return names, w
		case errors.Is(err, unix.ENOTDIR) && prev != "":
			// A file, or another non-directory, where the way needs a folder: the run could remove it and make the folder,
			// so it is held with what would lie beneath it, as a name not there is.
			if _, writable := d.writes.enclosing(filepath.Dir(prev)); writable {
				names = append(names, HeldName{Path: prev, Missing: true})
			}
			return names, w
		default:
			return names, w
		}
		prev = n
	}
	return names, w
}

// hasDotDot reports whether a name of the path p is "..".
func hasDotDot(p string) bool {
	return strings.Contains(p, "..") && slices.Contains(placeNames(p), "..")
}

// hasMissing reports whether one of names was not there.
func hasMissing(names []HeldName) bool {
	for _, n := range names {
		if n.Missing {
			return true
		}
	}
	return false
}

// heldNote is what a warning says of the names t holds, "" for none: a link on its way, or where a place not there yet is
// held.
func heldNote(t denyTarget) string {
	var links, made []string
	for _, n := range t.rule.Names {
		if n.Missing {
			made = append(made, n.Path)
		} else {
			links = append(links, n.Path)
		}
	}
	var out []string
	if len(links) > 0 {
		out = append(out, "the link "+strings.Join(links, ", ")+" on the way is held as well, so the run may not remove or replace it")
	}
	if len(made) > 0 && (len(made) > 1 || made[0] != t.rule.Resolved) {
		out = append(out, "held at "+strings.Join(made, ", ")+" with all that lies beneath it, which the run may not remove, replace or make")
	}
	return strings.Join(out, "; ")
}

// warnMissing says, once per write entry, which targets beneath it are not there yet (FSRule.Missing) where
// fs.assurance: kernel asks the kernel to refuse their making: an error at a tier landlock the contract pins or the
// machine holds, which has no decision plane, so every run is refused, as for every target (ADR 0041 D1 (a)); a warning
// where the machine decides. By default it says nothing: a repository's root has such places almost always (a harness
// folder not made), none is the person's file, the supervisor holds them best effort where no plane decides, and
// run_start's best_effort says so. A table held at tier bpflsm holds them in the kernel.
func (d *targetSet) warnMissing(order []string, byEntry map[string][]denyTarget) {
	k := d.b.k
	if k.askScope || k.heldAt(backend.TierBPFLSM) || k.rt.FilesystemAssurance() != FSAssuranceKernel {
		return
	}
	for _, entry := range order {
		var places []string
		for _, t := range byEntry[entry] {
			if !t.rule.Missing {
				continue
			}
			p := t.rule.Path + " (" + t.what
			if note := heldNote(t); note != "" {
				p += "; " + note
			}
			places = append(places, p+")")
		}
		if len(places) == 0 {
			continue
		}
		pos, raw := d.b.writeEntry(entry)
		list := strings.Join(places, ", ")
		const lift = "name a place in fs.write to let the agent make it, which drops it from the set"
		switch {
		case k.rt.Tier == backend.TierLandlock && !k.buildCapped:
			k.ds.errorf(pos, CodeUnenforced, "fs.write %q reaches places not there yet that run code outside the run once made: "+
				"%s; fs.assurance: kernel needs a kernel decision plane to refuse making them, and tier landlock has none, so "+
				"every run of this contract is refused before the child starts", raw, list).
				fixByLevels("run at a root tier with a kernel decision plane (tier: cgroup with lsm/fmod_ret, or bpflsm), or %s, "+
					"or drop fs.assurance: kernel to run with the supervisor's best-effort refusal",
					"%s, or drop fs.assurance: kernel to run with the supervisor's best-effort refusal", lift)
		default:
			k.ds.warnf(pos, CodeUnenforced, "fs.write %q reaches places not there yet that run code outside the run once made: "+
				"%s; fs.assurance: kernel refuses a run no kernel decision plane decides (tier landlock, tier cgroup on the "+
				"fanotify listener) before the child starts", raw, list).
				fixByLevels("run where a decision plane loads (tier cgroup with lsm/fmod_ret, or bpflsm), or %s",
					"%s, or drop fs.assurance: kernel", lift).ofLevel()
		}
	}
}

// overHeld says at the write entry raw (pos) that n places beneath it, in the repositories and folders places, are not
// held by every name on their way: the run may make them, or replace a link on their way. configs are the git configs
// whose values named some of them past what one config may spend. Under fs.assurance: kernel it is an error, since no
// tier holds them.
func (k *compiler) overHeld(pos Pos, raw string, n int, places, configs []string) {
	msg := "fs.write %q: %d places beneath this entry that run code outside the run once made are not held by every name " +
		"on their way%s, so the run may make them, or replace a link on their way: the " +
		"built-in deny_write set holds names of at most " + strconv.Itoa(maxHeldNameLen) + " bytes, " + strconv.Itoa(maxHeldLinks) +
		" links on one place's way, and " + strconv.Itoa(maxHeldFixed) + " names for the repositories' and the working " +
		"folder's places, " + strconv.Itoa(maxHeldWalk) + " for what git reads in the repositories the search finds deeper (" +
		strconv.Itoa(maxHeldRepo) + " for one), " + strconv.Itoa(maxHeldHarness) + " for their harness and editor places and " +
		strconv.Itoa(maxHeldHome) + " for the home directory's, in a map of " + strconv.Itoa(PlaneNameRows) + " the contract's " +
		"Unix listeners share; of a repository's names, what one git config's include and core.hooksPath values name takes " +
		"at most " + strconv.Itoa(maxHeldConfig)
	fix := "write the folders the agent edits rather than one above them, so fewer repositories lie beneath the entry, and " +
		"replace a chain of links on a place's way with the folder it leads to"
	where := ""
	if len(places) > 0 {
		where = ", in the repositories and folders " + placesNamed(places)
	}
	if len(configs) > 0 {
		where += ", some of them named by the git configs " + placesNamed(configs)
		fix += "; check the git configs named above for include and core.hooksPath values the agent added"
	}
	if k.rt.FilesystemAssurance() == FSAssuranceKernel {
		k.ds.errorf(pos, CodeUnenforced, msg, raw, n, where).fix("%s", fix)
		return
	}
	k.ds.warnf(pos, CodeUnenforced, msg, raw, n, where).fix("%s", fix)
}

// maxPlacesNamed is how many places, or git configs, the warning for places not held names; the rest are counted.
const maxPlacesNamed = 20

// placesNamed is the first maxPlacesNamed of places, quoted, with a count of the rest: `"a", "b" and "c"`, or
// `"a", "b", ... "t" and 3 more`.
func placesNamed(places []string) string {
	if len(places) <= maxPlacesNamed {
		return namedList(places)
	}
	quoted := make([]string, maxPlacesNamed)
	for i, p := range places[:maxPlacesNamed] {
		quoted[i] = strconv.Quote(p)
	}
	return strings.Join(quoted, ", ") + " and " + strconv.Itoa(len(places)-maxPlacesNamed) + " more"
}

// PlaneNamesBeside is how many of the plane's name rows (PlaneNameRows) are not the deny_write set's held names: one for
// each Unix listener, each built-in refusal's name (two for one whose target is another name), each peer's, and the run's
// own runtime name, which the runtime fills after compile. decide.CompilePlane keys the same rows.
func (rt *RuleTable) PlaneNamesBeside() int {
	n := 0
	for _, r := range rt.Listen {
		if r.Proto == ProtoUnix {
			n++
		}
	}
	if b := rt.Builtins; b != nil {
		n += len(b.PeerNames) + 1
		for _, x := range b.Names {
			n++
			if x.Target != filepath.Join(x.Parent, x.Name) {
				n++
			}
		}
	}
	return n
}

// heldNamesFit fits the names the built-in deny_write set holds into the plane's map with its other rows
// (PlaneNamesBeside): past PlaneNameRows the plane does not load, and tier cgroup runs on the listener while tier bpflsm
// refuses the run. The names the walks found give way first, their harness places' before what git reads, then the
// fixed targets', then the home directory's, then the contract's own fs.deny_write entries', the latest taken first; a
// target that leans on a name given way is not held by every name on its way, and one whose names all gave way and whose
// row cannot hold it alone leaves the set. Compile says so at each write entry (overHeld), and at the entry itself for
// one of the contract's own (denyWriteNotHeld). A table at tier landlock has no plane, and nothing gives way. Then each
// target that is there and holds names gets its warning (warnDenyWrite), which names the links it still holds, and so
// does each of the contract's own that is held (warnUserDenyWrite).
func (k *compiler) heldNamesFit() {
	gone := k.namesGivenWay()
	if len(gone) > 0 {
		k.giveWay(gone)
	}
	rows := writeRows{work: k.o.placeWork}
	writeEntry := func(p string) (Pos, string) {
		if i, ok := rows.find(k.rt.FS, p); ok {
			return k.rt.FS[i].Pos, k.rt.FS[i].Raw
		}
		return k.cpos, p
	}
	for _, t := range k.heldTargets {
		if t.pass == heldDeclared {
			if !slices.ContainsFunc(t.rule.Names, func(n HeldName) bool { return gone[n.Path] }) {
				_, entry := writeEntry(t.under.declared)
				k.warnUserDenyWrite(t.rule, entry)
			}
			continue
		}
		if t.rule.Missing || len(t.rule.Names) == 0 {
			continue
		}
		t.rule.Names = slices.DeleteFunc(slices.Clone(t.rule.Names), func(n HeldName) bool { return gone[n.Path] })
		pos, raw := writeEntry(t.under.declared)
		k.warnDenyWrite(pos, raw, t)
	}
}

// namesGivenWay is the held names past the plane's map, nil when they fit or no plane decides the table. A name one of
// the contract's own entries holds too (declared) gives way only with that entry.
func (k *compiler) namesGivenWay() map[string]bool {
	if len(k.heldTargets) == 0 || k.rt.Tier == backend.TierLandlock {
		return nil
	}
	held, declared := map[string]bool{}, map[string]bool{}
	for _, t := range k.heldTargets {
		for _, n := range t.rule.Names {
			held[n.Path] = true
			if t.pass == heldDeclared {
				declared[n.Path] = true
			}
		}
	}
	over := len(held) + k.rt.PlaneNamesBeside() - PlaneNameRows
	if over <= 0 {
		return nil
	}
	rank := func(p heldPass) int {
		return map[heldPass]int{heldHarness: 0, heldWalk: 1, heldFixed: 2, heldHome: 3, heldDeclared: 4}[p]
	}
	order := make([]int, len(k.heldTargets))
	for i := range order {
		order[i] = len(order) - 1 - i
	}
	slices.SortStableFunc(order, func(a, b int) int { return rank(k.heldTargets[a].pass) - rank(k.heldTargets[b].pass) })
	gone := map[string]bool{}
	for _, i := range order {
		if over <= 0 {
			break
		}
		t := &k.heldTargets[i]
		for _, n := range t.rule.Names {
			if gone[n.Path] || t.pass != heldDeclared && declared[n.Path] {
				continue
			}
			gone[n.Path] = true
			over--
		}
	}
	return gone
}

// giveWay takes the names gone out of the table: a target that leans on one is counted at its write entry, and one
// that nothing holds now leaves the set. One of the contract's own entries is held by every name or by none, so it
// leaves with the first that is gone, and compile says so at the entry.
func (k *compiler) giveWay(gone map[string]bool) {
	count := map[string]int{}
	places := map[string][]string{}
	full := func(u userDenyWrite) {
		k.denyWriteNotHeld(u, "the plane's map of "+strconv.Itoa(PlaneNameRows)+" names, which the contract's Unix listeners share, is full")
	}
	kept := k.rt.DenyWrite[:0]
	for _, r := range k.rt.DenyWrite {
		if r.IsDeclaredDenyWrite() && slices.ContainsFunc(r.Names, func(n HeldName) bool { return gone[n.Path] }) {
			k.declaredDW.giveWay(r, full)
			continue
		}
		i := -1
		if r.BuiltIn && r.BuiltinRule == "" {
			i = slices.IndexFunc(k.heldTargets, func(t denyTarget) bool { return t.rule.Path == r.Path && t.rule.Resolved == r.Resolved })
		}
		if i >= 0 {
			t := k.heldTargets[i]
			uses := slices.Concat(names(t.rule.Names), t.shared)
			if slices.ContainsFunc(uses, func(p string) bool { return gone[p] }) {
				count[t.under.declared]++
				places[t.under.declared] = appendPlace(places[t.under.declared], t.place)
				r.Names = slices.DeleteFunc(slices.Clone(r.Names), func(n HeldName) bool { return gone[n.Path] })
				if len(r.Names) == 0 {
					r.Names = nil
				}
				if !t.alone && !slices.ContainsFunc(uses, func(p string) bool { return !gone[p] }) {
					continue // nothing holds it now
				}
			}
		}
		kept = append(kept, r)
	}
	k.rt.DenyWrite = kept
	if k.declaredDW != nil {
		// An entry only those covered has no row either.
		k.declaredDW.settle(func(p *placedDenyWrite) bool { full(p.u); return false })
	}
	for i := range k.rt.FS {
		if r := &k.rt.FS[i]; r.Kind == FSWrite && count[r.Path] > 0 {
			k.overHeld(r.Pos, r.Raw, count[r.Path], places[r.Path], nil)
			delete(count, r.Path)
		}
	}
}

// denyWriteThrough records, for each deny_write row spelled other than where it lands, declared, built in or the
// machine baseline's, the symlinks the walk of its spelling follows (FSRule.Through): the plane keys each spelling
// once, so a spelling beneath one of them keys no row of its own, while the link and the folders above it keep theirs.
// Nothing a rule refuses changes. Only a spelling a write entry covers is keyed at all, so only such a row records them.
func (k *compiler) denyWriteThrough() {
	for i := range k.rt.DenyWrite {
		r := &k.rt.DenyWrite[i]
		if r.AliasOf != "" || !filepath.IsAbs(r.Path) || filepath.Clean(r.Path) == filepath.Clean(r.Governed()) {
			continue
		}
		spelled := filepath.Clean(r.Path)
		if !slices.ContainsFunc(k.rt.FS, func(w FSRule) bool { return w.Kind == FSWrite && Covers(w.Canonical(), spelled) }) {
			continue
		}
		if w := k.walkTarget(spelled); len(w.links) > 0 {
			r.Through = slices.Clone(w.links)
		}
	}
}

// names is the paths of ns.
func names(ns []HeldName) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = n.Path
	}
	return out
}

// warnOver says, at each write entry, how many targets beneath it are not held by every name on their way (overHeld).
func (d *targetSet) warnOver() {
	k := d.b.k
	if k.askScope {
		return
	}
	for _, w := range d.writes.list {
		n := d.over[w.declared]
		if n == 0 {
			continue
		}
		pos, raw := d.b.writeEntry(w.declared)
		k.overHeld(pos, raw, n, d.overPlaces[w.declared], d.overConfigs[w.declared])
	}
}
