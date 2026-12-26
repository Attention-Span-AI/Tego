// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"golang.org/x/sys/unix"
)

type unitObservation struct {
	Name, Path string
	Trigger    string
	Enablement *bool
	Exec       unitExec
	UID        *uint32
	System     bool
}
type unitSnapshot struct {
	Items   []unitObservation
	Sources []processSource
}
type unitRoot struct {
	path   string
	fd     *sys.FD
	before unix.Stat_t
	names  []string
	listed map[string]bool
}
type unitLocation struct {
	root int
	name string
}

func unitDirectory(ctx context.Context, root *sys.FD, name string, uid uint32, entriesLeft *int, perDirectory int) ([]string, error) {
	pin, e := projectPath(root, name)
	if e != nil {
		return nil, e
	}
	defer func() { _ = pin.Close() }()
	var st unix.Stat_t
	if e = pin.Fstat(&st); e != nil {
		return nil, e
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil, unix.ELOOP
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, errType
	}
	if e = checkPinnedMode(ctx, pin, st, uid); e != nil {
		return nil, e
	}
	f, e := openDirectoryFile(pin, "scan-unit-directory", unix.O_NOFOLLOW)
	if e != nil {
		return nil, e
	}
	defer func() { _ = f.Close() }()
	names, e := unitDirectoryNamesLimit(ctx, openCatalogDirectory{f}, entriesLeft, perDirectory)
	if e != nil {
		return nil, e
	}
	current, e := projectPath(root, name)
	if e != nil {
		return nil, errChanged
	}
	defer func() { _ = current.Close() }()
	var after unix.Stat_t
	if e = current.Fstat(&after); e != nil {
		return nil, e
	}
	if !sameInode(st, after) {
		return nil, errChanged
	}
	return names, nil
}

// dropinDirectories goes from specific to general; first same-name file wins.
// Different filenames are subsequently merged in lexical order across roots.
func dropinDirectories(unit string) []string {
	ext := filepath.Ext(unit)
	stem := strings.TrimSuffix(unit, ext)
	out := []string{unit + ".d"}
	if i := strings.IndexByte(stem, '@'); i >= 0 {
		out = append(out, stem[:i+1]+ext+".d")
		stem = stem[:i]
	}
	for {
		i := strings.LastIndexByte(stem, '-')
		if i < 0 {
			break
		}
		out = append(out, stem[:i+1]+ext+".d")
		stem = stem[:i]
	}
	return append(out, strings.TrimPrefix(ext, ".")+".d")
}

// loadedUnitDocument is a unit file read once in this scan, with where to recheck its identity.
type loadedUnitDocument struct {
	doc  unitDocument
	err  error
	root *sys.FD
	name string
}

// listedUnitDirectory is a directory listing read once in this scan, with the identity it was read under.
type listedUnitDirectory struct {
	names  []string
	err    error
	root   *sys.FD
	name   string
	before unix.Stat_t
}

// unitScanner holds the state of one collectUnits call: the roots in load-path order, what each root lists, the
// documents and directories read so far, and the byte and count budgets of the result.
type unitScanner struct {
	ctx    context.Context
	uid    uint32
	budget *contentBudget
	work   *unitWorkBudget

	out                          unitSnapshot
	sourceBytes, itemBytes       int
	sourcesLimited, itemsLimited bool
	seenSources                  map[string]bool
	countedFailures              map[string]bool

	roots       []unitRoot
	all         map[string]unitLocation // unit name to the main file systemd would load
	badRoot     bool                    // a root could not be read: every merge is incomplete
	enabled     map[string]bool         // names with a symlink in a .wants directory
	documents   map[string]loadedUnitDocument
	directories map[string]listedUnitDirectory
	canonical   map[string]string   // name to the unit file name it resolves to
	aliases     map[string][]string // unit file name to the other names that resolve to it
	aliasPins   map[string]unitAliasPin
	timers      []unitObservation
}

func collectUnits(ctx context.Context, paths []string, uid uint32, budget *contentBudget) unitSnapshot {
	u := newUnitScanner(ctx, uid, budget)
	u.loadRoots(paths)
	defer u.closeRoots()
	u.bindEnabledInstances()
	resolved := u.resolveAliases()
	for _, name := range slices.Sorted(maps.Keys(resolved)) {
		if u.sourcesLimited || u.itemsLimited {
			break
		}
		u.mergeUnit(name, resolved[name])
	}
	u.attachTimers()
	u.markEnabled()
	u.recheckAliases()
	u.recheckDocuments()
	u.recheckDirectories()
	u.recheckRoots()
	return u.out
}

func newUnitScanner(ctx context.Context, uid uint32, budget *contentBudget) *unitScanner {
	work := budget.units
	if work == nil {
		work = &unitWorkBudget{entries: unitTotalEntries, perDirectory: unitDirectoryEntries, maxDirectories: unitDirectoryCount}
	}
	return &unitScanner{
		ctx: ctx, uid: uid, budget: budget, work: work,
		seenSources: map[string]bool{}, countedFailures: map[string]bool{},
		all: map[string]unitLocation{}, enabled: map[string]bool{},
		documents: map[string]loadedUnitDocument{}, directories: map[string]listedUnitDirectory{},
		canonical: map[string]string{}, aliases: map[string][]string{}, aliasPins: map[string]unitAliasPin{},
	}
}

func (u *unitScanner) closeRoots() {
	for _, r := range u.roots {
		_ = r.fd.Close()
	}
}

// addExactSource keeps v as it is, once. A path counts as not read once, however many reasons it has.
func (u *unitScanner) addExactSource(v processSource) {
	if u.sourcesLimited {
		return
	}
	key := v.Path + "\x00" + v.State + "\x00" + v.Reason
	if u.seenSources[key] {
		return
	}
	u.seenSources[key] = true
	if v.NotRead > 0 {
		if u.countedFailures[v.Path] {
			v.NotRead = 0
		} else {
			u.countedFailures[v.Path] = true
		}
	}
	b, _ := json.Marshal(v)
	if len(u.out.Sources) >= 1800 || u.sourceBytes+len(b) > 400<<10 {
		u.out.Sources = append(u.out.Sources, projectSource("", errLimit))
		u.sourcesLimited = true
		return
	}
	u.sourceBytes += len(b)
	u.out.Sources = append(u.out.Sources, v)
}

// addSource is addExactSource after the shared cache folds a machine-wide root into one row.
func (u *unitScanner) addSource(v processSource) {
	if u.budget.unitCache != nil {
		v = u.budget.unitCache.source(v)
	}
	u.addExactSource(v)
}

// addItem keeps v unless the item or source budget is spent. With a shared cache each item also needs its source row.
func (u *unitScanner) addItem(v unitObservation) bool {
	if u.itemsLimited || u.sourcesLimited {
		return false
	}
	b, _ := json.Marshal(v)
	if len(u.out.Items) >= 512 || u.itemBytes+len(b) > 450<<10 {
		u.addSource(projectSource("", errLimit))
		u.itemsLimited = true
		return false
	}
	u.itemBytes += len(b)
	if u.budget.unitCache != nil {
		u.addExactSource(projectSource(v.Path, nil))
		if u.sourcesLimited {
			return false
		}
	}
	u.out.Items = append(u.out.Items, v)
	return true
}

// noteMoved reports whether the shared cache listed path before. If it did, the cache is marked changed: whatever
// went wrong with path now is a change, not a first failure.
func (u *unitScanner) noteMoved(path string) bool {
	cache := u.budget.unitCache
	if cache == nil {
		return false
	}
	if _, ok := cache.directories[path]; !ok {
		return false
	}
	cache.changed = true
	return true
}

// readDirectory lists name inside the pinned root fd, once per scan. A missing directory is not remembered.
func (u *unitScanner) readDirectory(fd *sys.FD, path, name string) ([]string, error) {
	key := filepath.Join(path, name)
	if v, ok := u.directories[key]; ok {
		return v.names, v.err
	}
	v := listedUnitDirectory{root: fd, name: name}
	var e error
	v.before, e = unitIdentity(fd, name)
	if e == nil && v.before.Uid != unitReadOwner(path, u.uid, u.budget) && v.before.Uid != 0 {
		e = errOwner
	}
	if e == nil {
		v.names, e = u.listDirectory(fd, path, name, key, v.before)
	}
	if cache := u.budget.unitCache; e != nil && cache != nil {
		if previous, ok := cache.directories[key]; ok && !errors.Is(e, previous.err) {
			cache.changed = true
			e = errChanged
		}
	}
	if errors.Is(e, unix.ENOENT) {
		return nil, e
	}
	v.err = e
	u.directories[key] = v
	return v.names, e
}

// listDirectory reads the entries, or reuses the shared cache's listing of a machine root when its inode is unchanged.
func (u *unitScanner) listDirectory(fd *sys.FD, path, name, key string, before unix.Stat_t) ([]string, error) {
	cache := u.budget.unitCache
	shared := cache != nil && cache.roots[path]
	if shared {
		if previous, ok := cache.directories[key]; ok {
			if !sameInode(previous.before, before) {
				cache.changed = true
				return nil, errChanged
			}
			return previous.names, previous.err
		}
	}
	if u.work.directories >= u.work.maxDirectories || u.work.entries <= 0 {
		return nil, errLimit
	}
	u.work.directories++
	names, e := unitDirectory(u.ctx, fd, name, unitReadOwner(path, u.uid, u.budget), &u.work.entries, u.work.perDirectory)
	if shared {
		cache.directories[key] = checkedUnitDirectory{names: names, err: e, before: before}
	}
	return names, e
}

// loadRoots opens each unit root in load-path order, lists it and indexes its unit files and .wants links.
func (u *unitScanner) loadRoots(paths []string) {
	for _, path := range paths {
		if u.sourcesLimited {
			break
		}
		root, ok := u.openRoot(path)
		if !ok {
			continue
		}
		u.roots = append(u.roots, root)
		u.addSource(processSource{Path: path, State: "read", Reason: "none"})
		u.readWants(root)
		u.indexUnits(root)
	}
}

// openRoot pins path as a unit root and lists it. A root that cannot be trusted is reported and skipped.
func (u *unitScanner) openRoot(path string) (unitRoot, bool) {
	fd, _, e := metadataPath(u.ctx, path, false)
	if e != nil {
		if u.noteMoved(path) {
			e = errChanged
		}
		u.addSource(projectSource(path, e))
		if !errors.Is(e, unix.ENOENT) {
			u.badRoot = true
		}
		return unitRoot{}, false
	}
	root := unitRoot{path: path, fd: fd}
	owner := unitReadOwner(path, u.uid, u.budget)
	e = fd.Fstat(&root.before)
	if e == nil && root.before.Uid != owner && root.before.Uid != 0 {
		e = errOwner
	}
	if e == nil {
		e = checkPinnedMode(u.ctx, fd, root.before, owner)
	}
	validated := e == nil
	if validated {
		root.names, e = u.readDirectory(fd, path, ".")
	}
	if e != nil {
		// readDirectory owns listing identity and error checks. A cached, stable
		// limit refusal is not a root validation change.
		if !validated && u.noteMoved(path) {
			e = errChanged
		}
		_ = fd.Close()
		u.addSource(projectSource(path, e))
		u.badRoot = true
		return unitRoot{}, false
	}
	root.listed = make(map[string]bool, len(root.names))
	for _, name := range root.names {
		root.listed[name] = true
	}
	return root, true
}

// readWants notes every unit that has a symlink in one of the root's .wants directories: that is how systemd enables.
func (u *unitScanner) readWants(root unitRoot) {
	for _, dir := range root.names {
		if u.sourcesLimited {
			break
		}
		if !strings.HasSuffix(dir, ".wants") {
			continue
		}
		entries, e := u.readDirectory(root.fd, root.path, dir)
		if e != nil {
			u.addSource(projectSource(filepath.Join(root.path, dir), e))
			continue
		}
		for _, name := range entries {
			if !plainUnit(name) {
				continue
			}
			pin, e := projectPath(root.fd, filepath.Join(dir, name))
			if e != nil {
				u.addSource(projectSource(filepath.Join(root.path, dir, name), e))
				continue
			}
			var st unix.Stat_t
			e = pin.Fstat(&st)
			_ = pin.Close()
			if e == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				u.enabled[name] = true
			}
		}
	}
}

// indexUnits records where each .service and .timer of the root loads from; the first root that has a name wins.
func (u *unitScanner) indexUnits(root unitRoot) {
	for _, name := range root.names {
		if !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".timer") {
			continue
		}
		if !configuredUnitName(name) {
			u.addSource(projectSource(filepath.Join(root.path, name), errUnsupported))
			continue
		}
		if _, ok := u.all[name]; !ok {
			u.all[name] = unitLocation{len(u.roots) - 1, name}
		}
	}
}

// bindEnabledInstances gives an enabled instance that has no main file of its own its template's location. The
// template is found by name within the selected roots, never by link target.
func (u *unitScanner) bindEnabledInstances() {
	for name := range u.enabled {
		if _, ok := u.all[name]; ok {
			continue
		}
		if template, ok := templateOf(name); ok {
			if loc, ok := u.all[template]; ok {
				u.all[name] = loc
			}
		}
	}
}

// resolveAliases follows each unit name through its alias links and returns, for each file name that remains, where
// it loads from. Alias destinations inside the selected load path identify a name, not a file to follow: load-path
// precedence is applied again to that name (systemd.unit).
func (u *unitScanner) resolveAliases() map[string]unitLocation {
	resolved := map[string]unitLocation{}
	for _, name := range slices.Sorted(maps.Keys(u.all)) {
		loc, target, pins, e := resolveUnitAlias(u.ctx, u.roots, u.all, name, u.uid, u.budget)
		for _, path := range slices.Sorted(maps.Keys(pins)) {
			u.aliasPins[path] = pins[path]
			u.addSource(projectSource(path, e))
		}
		if e != nil {
			loc := u.all[name]
			u.addSource(projectSource(filepath.Join(u.roots[loc.root].path, loc.name), e))
			continue
		}
		resolved[target] = loc
		u.canonical[name] = target
		if name != target {
			u.aliases[target] = append(u.aliases[target], name)
		}
	}
	return resolved
}

// mergeUnit builds the unit called name as systemd would: its main file, then the drop-ins in name order, each
// ExecStart= adding to the list or, when empty, clearing it. A unit with any unreadable part is dropped whole.
func (u *unitScanner) mergeUnit(name string, loc unitLocation) {
	chain, bad := u.unitChain(name, loc)
	merged := u.readChain(name, chain)
	bad = bad || merged.bad
	if len(merged.execs) > 1 && merged.serviceType != "oneshot" {
		u.addSource(projectSource(filepath.Join(u.roots[loc.root].path, loc.name), errUnsupported))
		bad = true
	}
	if bad {
		return
	}
	if strings.HasSuffix(name, ".timer") {
		u.timers = append(u.timers, unitObservation{Name: name, Path: merged.timerPath, Trigger: merged.trigger})
	}
	if !strings.HasSuffix(name, ".service") {
		return
	}
	for _, x := range merged.execs {
		if x.Program != "" && !u.addItem(unitObservation{Name: name, Path: x.Path, Exec: x}) {
			break
		}
	}
}

// unitChain lists the files that make up name: its main file, then drop-ins sorted by file name. The second result is
// true when some drop-in directory could not be read, or a root failed earlier.
func (u *unitScanner) unitChain(name string, loc unitLocation) ([]unitLocation, bool) {
	dropins := map[string]unitLocation{}
	bad := u.badRoot
	// systemd searches each root's exact, template and dash-prefix directories
	// before the next root; type.d follows all names and all roots.
	unitNames := append([]string{name}, u.aliases[name]...)
	sort.Strings(unitNames[1:])
	for _, unitName := range unitNames {
		dirs := dropinDirectories(unitName)
		for i := range u.roots {
			for _, dir := range dirs[:len(dirs)-1] {
				bad = u.addDropins(dropins, i, dir) || bad
			}
		}
	}
	typeDir := strings.TrimPrefix(filepath.Ext(name), ".") + ".d"
	for i := range u.roots {
		bad = u.addDropins(dropins, i, typeDir) || bad
	}
	chain := []unitLocation{loc}
	for _, file := range slices.Sorted(maps.Keys(dropins)) {
		chain = append(chain, dropins[file])
	}
	return chain, bad
}

// addDropins adds the .conf files of dir in root i that no earlier root or directory supplied. It reports whether
// the directory was listed with an error.
func (u *unitScanner) addDropins(dropins map[string]unitLocation, i int, dir string) bool {
	root := u.roots[i]
	if !root.listed[dir] {
		return false
	}
	entries, e := u.readDirectory(root.fd, root.path, dir)
	if e != nil {
		u.addSource(projectSource(filepath.Join(root.path, dir), e))
		return true
	}
	for _, file := range entries {
		if !strings.HasSuffix(file, ".conf") {
			continue
		}
		if _, ok := dropins[file]; !ok {
			dropins[file] = unitLocation{i, filepath.Join(dir, file)}
		}
	}
	return false
}

// mergedUnit is what the files of one unit add up to.
type mergedUnit struct {
	execs       []unitExec
	serviceType string
	trigger     string // a timer's service
	timerPath   string
	bad         bool
}

// readChain reads the files of a unit in order and applies them. Reading stops when a budget is spent or the unit
// has more than 128 commands.
func (u *unitScanner) readChain(name string, chain []unitLocation) mergedUnit {
	merged := mergedUnit{execs: []unitExec{}, serviceType: "simple", trigger: strings.TrimSuffix(name, ".timer") + ".service"}
	for _, src := range chain {
		if u.sourcesLimited || u.itemsLimited {
			merged.bad = true
			break
		}
		root := u.roots[src.root]
		path := filepath.Join(root.path, src.name)
		loaded := u.document(root, src.name, path)
		doc := loaded.doc
		if doc.ServiceType != nil {
			merged.serviceType = *doc.ServiceType
		}
		if loaded.err != nil {
			merged.bad = true
			continue
		}
		if strings.HasSuffix(name, ".timer") {
			merged.timerPath = path
			if doc.Trigger != "" {
				merged.trigger = doc.Trigger
			}
		}
		if doc.Reset {
			merged.execs = []unitExec{}
		}
		for _, x := range doc.Exec {
			x.Path = path
			merged.execs = append(merged.execs, x)
		}
		if len(merged.execs) > 128 {
			u.addSource(projectSource(path, errLimit))
			merged.bad = true
			break
		}
	}
	return merged
}

// document reads a unit file once per scan; later users of the same path get the first result.
func (u *unitScanner) document(root unitRoot, name, path string) loadedUnitDocument {
	if loaded, ok := u.documents[path]; ok {
		return loaded
	}
	loaded := loadedUnitDocument{root: root.fd, name: name}
	loaded.doc, loaded.err = readUnitDocument(u.ctx, root.fd, root.path, name, u.uid, u.budget)
	u.documents[path] = loaded
	u.addSource(projectSource(path, loaded.err))
	return loaded
}

// attachTimers lists each timer whose service was kept, as a unit that runs that service's program.
func (u *unitScanner) attachTimers() {
	for _, timer := range u.timers {
		for _, service := range u.out.Items {
			if service.Name == u.canonical[timer.Trigger] {
				timer.Exec.Program = service.Exec.Program
				u.addItem(timer)
				break
			}
		}
	}
}

// markEnabled sets Enablement on each kept unit that has a .wants link under its own name or one of its aliases.
func (u *unitScanner) markEnabled() {
	for i := range u.out.Items {
		isEnabled := u.enabled[u.out.Items[i].Name]
		for _, alias := range u.aliases[u.out.Items[i].Name] {
			isEnabled = isEnabled || u.enabled[alias]
		}
		if isEnabled {
			v := true
			u.out.Items[i].Enablement = &v
		}
	}
}

// discard records that path changed and drops every item: a change may have hidden precedence information, so stale
// merge decisions are not accepted.
func (u *unitScanner) discard(path string) {
	u.addSource(projectSource(path, errChanged))
	u.out.Items = nil
}

// recheckAliases confirms that each alias link followed is still the same inode, with the same parent directory.
func (u *unitScanner) recheckAliases() {
	for path, alias := range u.aliasPins {
		after, e := unitIdentity(u.roots[alias.location.root].fd, alias.location.name)
		if e == nil && alias.parentRoot >= 0 {
			e = unitAliasParent(u.roots[alias.parentRoot].fd, alias.parentName)
		}
		if e != nil || !sameInode(alias.before, after) {
			if cache := u.budget.unitCache; cache != nil && cache.roots[u.roots[alias.location.root].path] {
				cache.changed = true
			}
			u.discard(path)
		}
	}
}

// recheckDocuments looks again at the cached documents after the account's merge, so an in-place edit cannot keep
// an old parsed command under a stable root.
func (u *unitScanner) recheckDocuments() {
	cache := u.budget.unitCache
	if cache == nil {
		return
	}
	for path, doc := range u.documents {
		previous, ok := cache.documents[path]
		if !ok {
			continue
		}
		after, err := unitIdentity(doc.root, doc.name)
		if err != nil || !sameInode(previous.before, after) {
			cache.changed = true
			u.discard(path)
		}
	}
}

// recheckDirectories confirms that each directory listing used is still of the same inode.
func (u *unitScanner) recheckDirectories() {
	for path, dir := range u.directories {
		if dir.err != nil {
			continue
		}
		after, e := unitIdentity(dir.root, dir.name)
		if e != nil || !sameInode(dir.before, after) {
			u.noteMoved(path)
			u.discard(path)
		}
	}
}

// recheckRoots confirms that each root is still the same inode, both as pinned and as found by its path.
func (u *unitScanner) recheckRoots() {
	for _, root := range u.roots {
		var after unix.Stat_t
		e := root.fd.Fstat(&after)
		if e == nil && !sameInode(root.before, after) {
			e = errChanged
		}
		current, _, x := metadataPath(u.ctx, root.path, false)
		if x != nil {
			e = errChanged
		} else {
			if x = current.Fstat(&after); x != nil || !sameInode(root.before, after) {
				e = errChanged
			}
			_ = current.Close()
		}
		if e != nil {
			if cache := u.budget.unitCache; cache != nil && cache.roots[root.path] {
				cache.changed = true
			}
			u.addSource(projectSource(root.path, e))
			u.out.Items = nil
		}
	}
}

func configuredUnitName(name string) bool {
	return plainUnit(name) && (alphaNum(name[0]) || name[0] == '_')
}

type unitAliasPin struct {
	location   unitLocation
	before     unix.Stat_t
	parentRoot int
	parentName string
}

func aliasNamesCompatible(source, target string) bool {
	if !configuredUnitName(target) || filepath.Ext(source) != filepath.Ext(target) {
		return false
	}
	src, st := unitInstance(source)
	dst, dt := unitInstance(target)
	if st != dt {
		return false
	}
	return !st || src == dst || (src != "" && dst == "")
}

// resolveUnitAlias follows name through alias links (a unit file that is a symlink to another unit name) until it
// reaches a regular file. It returns where that file loads from, its name, and the links it passed through, each with
// the identity it was read under, so the caller can check them again after the merge.
func resolveUnitAlias(ctx context.Context, roots []unitRoot, all map[string]unitLocation, name string, uid uint32, budget *contentBudget) (unitLocation, string, map[string]unitAliasPin, error) {
	r := &aliasResolver{ctx: ctx, roots: roots, all: all, uid: uid, budget: budget, pins: map[string]unitAliasPin{}}
	loc, name, e := r.resolve(name)
	return loc, name, r.pins, e
}

type aliasResolver struct {
	ctx    context.Context
	roots  []unitRoot
	all    map[string]unitLocation
	uid    uint32
	budget *contentBudget
	pins   map[string]unitAliasPin
}

func (r *aliasResolver) resolve(name string) (unitLocation, string, error) {
	seen := map[string]bool{}
	for hops := 0; ; hops++ {
		if e := r.ctx.Err(); e != nil {
			return unitLocation{}, "", e
		}
		if seen[name] {
			return unitLocation{}, "", errUnsupported
		}
		seen[name] = true
		loc, ok := locateUnit(r.all, name)
		if !ok {
			return unitLocation{}, "", errUnsupported
		}
		target, regular, e := r.linkTarget(hops, loc)
		if e != nil {
			return unitLocation{}, "", e
		}
		if regular {
			return loc, name, nil
		}
		if name, e = r.destination(name, loc, target); e != nil {
			return unitLocation{}, "", e
		}
	}
}

// templateOf returns the template an instance name stands for (codex@a.service has codex@.service), if it is one.
func templateOf(name string) (string, bool) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	at := strings.IndexByte(stem, '@')
	if at > 0 && at < len(stem)-1 {
		return stem[:at+1] + ext, true
	}
	return "", false
}

// locateUnit finds the main file for name, or for its template when it is an instance with no file of its own.
func locateUnit(all map[string]unitLocation, name string) (unitLocation, bool) {
	if loc, ok := all[name]; ok {
		return loc, true
	}
	if template, ok := templateOf(name); ok {
		loc, found := all[template]
		return loc, found
	}
	return unitLocation{}, false
}

// linkTarget pins the file at loc and reports that it is a regular file, or reads where the link points. The link is
// recorded for the caller's later identity check. A chain longer than unitAliasLinks is unsupported.
func (r *aliasResolver) linkTarget(hops int, loc unitLocation) (string, bool, error) {
	root := r.roots[loc.root]
	pin, e := projectPath(root.fd, loc.name)
	if e != nil {
		return "", false, e
	}
	defer func() { _ = pin.Close() }()
	var before unix.Stat_t
	if e = pin.Fstat(&before); e != nil {
		return "", false, e
	}
	if before.Mode&unix.S_IFMT != unix.S_IFLNK {
		return "", true, nil
	}
	path := filepath.Join(root.path, loc.name)
	r.pins[path] = unitAliasPin{location: loc, before: before, parentRoot: -1}
	if hops >= unitAliasLinks {
		return "", false, errUnsupported
	}
	// A failed owner check must still invalidate earlier account merges
	// that used this cached alias under its prior trusted identity.
	if cache := r.budget.unitCache; cache != nil {
		if previous, ok := cache.aliases[path]; ok && !sameInode(previous.before, before) {
			cache.changed = true
			return "", false, errChanged
		}
	}
	if before.Uid != unitReadOwner(root.path, r.uid, r.budget) && before.Uid != 0 {
		return "", false, errOwner
	}
	target, e := readUnitAlias(pin, before, root.path, path, r.budget)
	return target, false, e
}

// destination turns a link's target text into the unit name it refers to. The target must lie inside a selected
// root and be compatible with name; its parent folders are checked so a directory symlink cannot let it escape.
func (r *aliasResolver) destination(name string, loc unitLocation, target string) (string, error) {
	root := r.roots[loc.root]
	path := filepath.Join(root.path, loc.name)
	if target == "" || !plainPath("/"+strings.TrimPrefix(target, "/")) {
		return "", errUnsupported
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(root.path, target)
	}
	target = filepath.Clean(target)
	inside := -1
	for i, candidate := range r.roots {
		if strings.HasPrefix(target, candidate.path+string(filepath.Separator)) && (inside < 0 || len(candidate.path) > len(r.roots[inside].path)) {
			inside = i
		}
	}
	if inside < 0 {
		return "", unix.ELOOP
	}
	parent, e := filepath.Rel(r.roots[inside].path, filepath.Dir(target))
	if e != nil {
		return "", errUnsupported
	}
	v := r.pins[path]
	v.parentRoot = inside
	v.parentName = parent
	r.pins[path] = v
	if e = unitAliasParent(r.roots[inside].fd, parent); e != nil {
		return "", e
	}
	next := filepath.Base(target)
	if !aliasNamesCompatible(name, next) {
		return "", errUnsupported
	}
	return propagateInstance(name, next), nil
}

// propagateInstance gives an alias to a template the instance name of the unit that points at it, as systemd does,
// without reading or expanding arbitrary file values.
func propagateInstance(name, next string) string {
	ext := filepath.Ext(next)
	if !strings.HasSuffix(strings.TrimSuffix(next, ext), "@") {
		return next
	}
	if instance, ok := unitInstance(name); ok && instance != "" {
		return strings.TrimSuffix(next, ext) + instance + ext
	}
	return next
}

// unitInstance returns the part after '@' in a unit name (codex@a.service has instance a), and whether the name has
// an '@' at all.
func unitInstance(name string) (string, bool) {
	stem := strings.TrimSuffix(name, filepath.Ext(name))
	i := strings.IndexByte(stem, '@')
	if i < 0 {
		return "", false
	}
	return stem[i+1:], true
}

// Alias destination paths are not data sources. Inspect existing parents only
// to refuse a path that would escape through a directory symlink. Missing
// parents are allowed because systemd aliases can have dangling targets.
func unitAliasParent(root *sys.FD, name string) error {
	pin, e := projectPath(root, name)
	if errors.Is(e, unix.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	defer func() { _ = pin.Close() }()
	var st unix.Stat_t
	if e = pin.Fstat(&st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return unix.ELOOP
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errType
	}
	return nil
}
