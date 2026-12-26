// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"bytes"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// Filter selects log lines. Empty fields match everything; set fields all apply (AND), and a list field matches a
// line that matches any of its entries (OR). The fields after OnlyRefus are the query language's (querylang.go).
type Filter struct {
	Run   string
	Agent string
	// Kind is one kind as Logs groups them: "run" is run_start and run_end, "ask" is ask and answer. Kind "refused"
	// lists a refused action's mirror too (pair.go), and so does the query's kind:refused (Kinds), as the form's
	// Kind does: asking for refused lines by kind asks for the mirrors themselves.
	Kind      string
	Verdicts  []string // "refused" also matches refused lines; "allow", "ask", "observed", "none"
	Text      string   // a literal substring of the line's haystack, case-insensitive: never parsed
	HideSys   bool
	HideNoise bool   // leave out SystemNoise: allowed reads of /proc, /sys, /dev and system libraries
	Before    string // a Row cursor: rows strictly older than it
	PageSize  int
	OnlyRefus bool

	Kinds  []string // any of, grouped as Kind
	Runs   []string
	Agents []string
	PID    int      // the envelope's process; 0 is any
	Rules  []string // a rule key exactly, or the keys a prefix ending in * starts
	// PathPrefix is a path the line names or a folder it is under, whole names only (pathUnder): /a/b matches /a/b and
	// /a/b/c, not /a/bc, and a prefix that ends in / only what is under it. The names: an fs line's path or second
	// path, a refused line's target, an exec line's program path or the program its argv starts with, the program a
	// run's command starts with, an ask's or answer's target. A leading ~ is each run's home (RunHome).
	PathPrefix string
	Hosts      []string // Event.Host, case-insensitive
	// Steps are model steps (Event.ModelStep), any of: step:3 asks for the lines the record ties to step 3, and step:none
	// (-1) for those tied to none, exactly the set tego events --step 3 and --step -1 print.
	Steps []int
	// Programs is the program the line's process was running (program.go): a name, case-insensitive (curl, bash, codex), or a
	// path (a value with a /, or starting with ~) that is the program's pathname or a folder it is under (progWanted).
	Programs []string
	// Targets are the By target groups' names (TargetKey): a line matches when what it names, in one spelling, is one.
	Targets []string
	Source  string // the envelope's source (supervisor, kernel, ...)
	Since   time.Time
	Until   time.Time // Since inclusive, Until exclusive
	// After is a Row cursor: lines strictly newer than it in the Logs order (time, then run, then seq), so lines at the
	// cursor's very time in other runs are neither lost nor listed twice.
	After string
	// Appended keeps only the rows with a line appended since the Tail (tail.go): an append cursor, which, unlike
	// After, loses no line whose time sorts before the newest row the page has.
	Appended *Tail
	Words    []string // each a literal substring of the haystack, like Text
	Not      Exclude
	// Facets asks Query for Page.Facets.
	Facets bool
	// Ledger asks Each for the ledger itself when f selects one whole run and nothing else (WholeRun): every line of
	// the run in file order, a refused action's mirror included, so the lines are byte for byte its events file.
	Ledger bool
	// none is set by And when the two filters cannot both match: nothing matches.
	none bool
}

// NoStep is the step number of a line tied to no model step, in a Filter's Steps and in the CLI's events --step.
const NoStep = -1

// Exclude is what a Filter leaves out: lines that match any entry (the query's -key:value and -word).
type Exclude struct {
	Kinds, Verdicts, Rules, Paths, Hosts, Runs, Agents, Words, Programs, Targets []string
}

// Row is a log row: one line, or identical refusals (same run, kind, rule, reason and target) folded into one.
type Row struct {
	Event
	// Label is the rule in words, with the exact list a default decision fell outside of (set by the web layer).
	Label string
	// StepKey and StepHead are the model-step group the row belongs to and, on the row that opens a group, its
	// header words (GroupSteps, set by the web layer on a timeline page; "" everywhere else).
	StepKey, StepHead string
	// Program is the program the line's process was running (program.go), "" when the record does not say.
	Program string
	Count   int
	First   time.Time // the oldest folded line's time
	Seqs    []uint64
}

// Cursor is the row's position in the newest-first order.
func (r Row) Cursor() string {
	return strconv.FormatInt(r.TS.UnixNano(), 10) + "." + r.Run + "." + strconv.FormatUint(r.Seq, 10)
}

// Page is a page of rows and what the page counted.
type Page struct {
	Rows      []Row
	Next      string // the cursor of the next page, "" at the end
	Matched   int    // lines that matched, folded or not
	Groups    int    // rows after folding
	SysHidden int    // system lookup lines the filter hid
	// NoiseHidden is those of SysHidden only HideNoise hid: Logs' downloads, which carry no noise filter, hold them.
	NoiseHidden int
	Runs        int // distinct runs among the matched lines
	Counts      map[string]int
	// Facets counts the matched lines by kind, verdict, rule, host and run (facets.go), when Filter.Facets asked.
	Facets *Facets
}

func less(a, b *Event) bool { // newest first
	if !a.TS.Equal(b.TS) {
		return a.TS.After(b.TS)
	}
	if a.Run != b.Run {
		return a.Run > b.Run
	}
	return a.Seq > b.Seq
}

// NewerThan reports whether the row comes before cursor in the newest-first order (a live tail's new rows): a
// folded group comes when its newest line does. An unreadable cursor has nothing newer.
func (r Row) NewerThan(cursor string) bool {
	c, ok := parseCursor(cursor)
	return ok && less(&r.Event, &c)
}

func parseCursor(c string) (Event, bool) {
	parts := strings.SplitN(c, ".", 3)
	if len(parts) != 3 {
		return Event{}, false
	}
	ns, err1 := strconv.ParseInt(parts[0], 10, 64)
	seq, err2 := strconv.ParseUint(parts[2], 10, 64)
	if err1 != nil || err2 != nil {
		return Event{}, false
	}
	return Event{TS: time.Unix(0, ns).UTC(), Run: parts[1], Seq: seq}, true
}

// verdictOf is the verdict a line counts under in Logs. An ask line carries no verdict of its own (the supervisor
// writes the held action's outcome on the answer and the lines after it), but it is the line that says Tego asked a
// person, so it counts as asked: Logs and Approvals then agree on how many asks there were.
func verdictOf(e *Event) string {
	if e.Refused() {
		return "refused"
	}
	if e.Kind == "ask" && e.Verdict == "" {
		return "ask"
	}
	if e.Verdict == "" {
		return "none"
	}
	return e.Verdict
}

// procData reports whether p reads what a process holds rather than its status: /proc/<pid>/environ and its memory
// (a task's too), or a file through /proc/<pid>/root and cwd, where any path of the machine can be named.
func procData(p string) bool {
	rest, ok := strings.CutPrefix(p, "/proc/")
	if !ok {
		return false
	}
	if base := path.Base(rest); base == "environ" || base == "mem" {
		return true
	}
	return strings.Contains(rest+"/", "/root/") || strings.Contains(rest+"/", "/cwd/")
}

// LogsVerdict is the verdict a line counts under in Logs, its counts and its Verdict facet (verdictOf).
func LogsVerdict(e *Event) string { return verdictOf(e) }

// logsKind is a line's kind as Logs groups them (Filter.Kind): run_start and run_end are "run", ask and answer "ask".
func logsKind(k string) string {
	switch k {
	case "run_start", "run_end":
		return "run"
	case "answer":
		return "ask"
	}
	return k
}

// plain reports whether f selects nothing but runs: Query then takes each run's memoized fold (allFolded).
func (f *Filter) plain() bool {
	return f.Agent == "" && f.Kind == "" && len(f.Verdicts) == 0 && f.Text == "" && !f.HideSys && !f.HideNoise && !f.OnlyRefus &&
		!f.lineFilters()
}

// lineFilters reports whether f sets a query-language field that looks at each line (not Runs, Not.Runs, Facets).
func (f *Filter) lineFilters() bool {
	n := &f.Not
	return len(f.Kinds) > 0 || len(f.Agents) > 0 || f.PID != 0 || len(f.Rules) > 0 || f.PathPrefix != "" ||
		len(f.Hosts) > 0 || len(f.Steps) > 0 || len(f.Programs) > 0 || len(n.Programs) > 0 || len(n.Paths) > 0 || len(f.Targets) > 0 || len(n.Targets) > 0 || f.Source != "" || !f.Since.IsZero() || !f.Until.IsZero() || f.After != "" ||
		len(f.Words) > 0 || len(n.Kinds) > 0 || len(n.Verdicts) > 0 || len(n.Rules) > 0 || len(n.Hosts) > 0 ||
		len(n.Agents) > 0 || len(n.Words) > 0 || f.none
}

// wantsRun reports whether f can match a line of run r at all (the run fields, and the time range against the run's
// oldest and newest line).
func (f *Filter) wantsRun(r *Run) bool {
	if f.none || (f.Run != "" && r.ID != f.Run) || (len(f.Runs) > 0 && !slices.Contains(f.Runs, r.ID)) ||
		slices.Contains(f.Not.Runs, r.ID) {
		return false
	}
	if f.Since.IsZero() && f.Until.IsZero() {
		return true
	}
	evs := r.AllEvents()
	if len(evs) == 0 {
		return false
	}
	newest, oldest := &evs[len(evs)-1], &evs[0]
	if order := r.newestFirst(); order != nil {
		newest, oldest = &evs[order[0]], &evs[order[len(order)-1]]
	}
	if !f.Since.IsZero() && newest.TS.Before(f.Since) {
		return false
	}
	return f.Until.IsZero() || oldest.TS.Before(f.Until)
}

// ruleMatches reports whether rule is one of rules: exactly, or under an entry ending in * as a prefix.
func ruleMatches(rules []string, rule string) bool {
	for _, w := range rules {
		if p, ok := strings.CutSuffix(w, "*"); ok {
			if strings.HasPrefix(rule, p) {
				return true
			}
		} else if rule == w {
			return true
		}
	}
	return false
}

// pathHas reports whether a path line e names is prefix or under it (Filter.PathPrefix, ~ already expanded). An exec
// line's argv and a run's command are command lines, where a space ends the program's path.
func pathHas(e *Event, prefix string) bool {
	switch e.Kind {
	case "fs":
		p, p2, two := strings.Cut(e.Target, " → ")
		return pathUnder(p, prefix, false) || (two && pathUnder(p2, prefix, false))
	case "refused":
		return pathUnder(e.Target, prefix, false)
	case "run_start":
		return pathUnder(e.Target, prefix, true)
	case "exec":
		return pathUnder(e.path, prefix, false) || pathUnder(e.Target, prefix, true)
	case "ask", "answer":
		// Each name as recorded: the target, and a held rename's or link's second name, as an fs line's two names.
		return pathUnder(e.askName, prefix, false) || (e.askName2 != "" && pathUnder(e.askName2, prefix, false))
	}
	return false
}

// pathUnder reports whether name is prefix or a name under it: prefix then a / (/a/b/c is under /a/b, /a/bc is not),
// or anything after a prefix that ends in / itself. On a command line (cmd) a space after prefix ends the program's
// path too, so /usr/bin/curl holds "/usr/bin/curl -s x". A plain string prefix let path:/a/b list /a/bc and path:~
// list a neighbour's home, /home/ux beside /home/u.
func pathUnder(name, prefix string, cmd bool) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	switch {
	case !ok:
		return false
	case rest == "" || strings.HasSuffix(prefix, "/"):
		return true
	}
	return rest[0] == '/' || (cmd && rest[0] == ' ')
}

// matcher is a Filter made ready for one Query or Each: its cursor read, its words lower-cased.
type matcher struct {
	f               *Filter
	after           Event
	hasAfter        bool
	text            []byte
	perLine         bool // text holds a newline, which no haystack buffer line can: search line by line
	words, notWords [][]byte
	hosts, notHosts []string
	hay             []byte
}

func newMatcher(f *Filter) *matcher {
	m := &matcher{f: f, text: []byte(strings.ToLower(f.Text))}
	m.perLine = bytes.IndexByte(m.text, '\n') >= 0
	if f.After != "" {
		m.after, m.hasAfter = parseCursor(f.After)
		if !m.hasAfter {
			f.none = true // an unreadable cursor matches nothing rather than everything
		}
	}
	low := func(ws []string) [][]byte {
		var out [][]byte
		for _, w := range ws {
			if w = strings.ToLower(w); w != "" {
				out = append(out, []byte(w))
			}
		}
		return out
	}
	m.words, m.notWords = low(f.Words), low(f.Not.Words)
	for _, h := range f.Hosts {
		m.hosts = append(m.hosts, strings.ToLower(h))
	}
	for _, h := range f.Not.Hosts {
		m.notHosts = append(m.notHosts, strings.ToLower(h))
	}
	return m
}

// warmMinEvents is how many lines the runs a search has yet to build haystacks for must hold in all before the
// builds are spread over cores: below it, a goroutine costs more than it saves.
const warmMinEvents = 16 << 10

// warmText builds the haystacks of the runs this search will look in, a few at a time on separate cores, before the
// walk that matches run after run reads them one by one: a first search of a large ledger built them in series (a
// version's haystacks are built once and kept). A run whose lines are not in memory is left alone, as reading it
// back belongs to the walk (the store reads evicted windows one at a time, never en masse).
func (m *matcher) warmText(runs []*Run) {
	if (len(m.text) == 0 || m.perLine) && len(m.words) == 0 && len(m.notWords) == 0 {
		return
	}
	type job struct {
		r   *Run
		evs []Event
	}
	var todo []job
	events := 0
	for _, r := range runs {
		if r.memo == nil || r.memo.hayBuilt.Load() || !m.f.wantsRun(r) {
			continue
		}
		if evs := r.heldEvents(); len(evs) > 0 {
			todo = append(todo, job{r, evs})
			events += len(evs)
		}
	}
	if len(todo) < 2 || events < warmMinEvents {
		return
	}
	ledger.ForEach(len(todo), func(i int) { todo[i].r.memo.buildHay(todo[i].evs) })
}

// runMatch is a matcher made ready for one run: the text searches' hits and the path prefix with ~ expanded.
type runMatch struct {
	*matcher
	hits            []bool
	wordHits        [][]bool
	notHits         [][]bool
	path            string
	notPaths        []string // the -path: values, ~ expanded
	home            string   // the run's home, for a prog: path under ~
	mirrors         bool
	progOf          []int32 // the run's program per line, when the filter names programs
	progWant        []int8  // per program name: 1 wanted, -1 left out, 0 neither
	needWordsInLine bool    // a word holds a newline: searched line by line
}

// forRun readies m for run r; false when no line of r can match.
func (m *matcher) forRun(r *Run) (*runMatch, bool) {
	f := m.f
	if !f.wantsRun(r) {
		return nil, false
	}
	rm := &runMatch{matcher: m, path: f.PathPrefix, mirrors: f.Kind == "refused" || f.OnlyRefus ||
		slices.Contains(f.Kinds, "refused")}
	if rest, ok := strings.CutPrefix(rm.path, "~"); ok {
		home := RunHome(r)
		if home == "" {
			return nil, false // a run with no home known has no path under ~
		}
		rm.path = home + rest
	}
	for _, p := range f.Not.Paths {
		if rest, ok := strings.CutPrefix(p, "~"); ok {
			home := RunHome(r)
			if home == "" {
				continue // nothing of this run is under ~, so there is nothing to leave out
			}
			p = home + rest
		}
		rm.notPaths = append(rm.notPaths, p)
	}
	if len(m.text) > 0 && !m.perLine {
		rm.hits = r.textMatches(m.text)
	}
	if len(f.Programs) > 0 || len(f.Not.Programs) > 0 {
		names, paths, of := r.progsFull()
		rm.progOf, rm.progWant = of, make([]int8, len(names))
		home := RunHome(r)
		rm.home = home
		for k, n := range names {
			n = strings.ToLower(n)
			switch {
			case progWanted(f.Not.Programs, n, paths[k], home):
				rm.progWant[k] = -1
			case progWanted(f.Programs, n, paths[k], home):
				rm.progWant[k] = 1
			}
		}
	}
	for _, w := range m.words {
		if bytes.IndexByte(w, '\n') >= 0 {
			rm.needWordsInLine = true
			continue
		}
		rm.wordHits = append(rm.wordHits, r.textMatches(w))
	}
	for _, w := range m.notWords {
		if bytes.IndexByte(w, '\n') >= 0 {
			rm.needWordsInLine = true
			continue
		}
		rm.notHits = append(rm.notHits, r.textMatches(w))
	}
	return rm, true
}

// match reports whether line i (e) of the run matches every field and search of the filter, leaving out a mirror
// unless the filter lists them; sys reports a line that matched but is a system lookup the filter hides.
func (rm *runMatch) match(i int32, e *Event) (ok, sys bool) {
	f := rm.f
	if e.Mirror && !rm.mirrors {
		return false, false
	}
	if !f.matchFields(e) || !rm.matchQuery(e) || !rm.matchProgram(i, e) {
		return false, false
	}
	if len(rm.text) > 0 {
		if rm.hits != nil {
			if !rm.hits[i] {
				return false, false
			}
		} else if !bytes.Contains(rm.haystackOf(e), rm.text) {
			return false, false
		}
	}
	for _, h := range rm.wordHits {
		if !h[i] {
			return false, false
		}
	}
	for _, h := range rm.notHits {
		if h[i] {
			return false, false
		}
	}
	if rm.needWordsInLine {
		hay := rm.haystackOf(e)
		for _, w := range rm.words {
			if bytes.IndexByte(w, '\n') >= 0 && !bytes.Contains(hay, w) {
				return false, false
			}
		}
		for _, w := range rm.notWords {
			if bytes.IndexByte(w, '\n') >= 0 && bytes.Contains(hay, w) {
				return false, false
			}
		}
	}
	if f.HideSys && e.SystemLookup || f.HideNoise && SystemNoise(e) {
		return false, true
	}
	return true, false
}

// progWanted reports whether the prog: values name the program called name (lower case) that ran as pathname full: a
// value with no / is the program's name; one with a / is a path read as path: reads one, the program's own path or a
// folder it is under, whole names only, with ~ the run's home ("" when the run has none: no program is under ~ then).
func progWanted(values []string, name, full, home string) bool {
	for _, v := range values {
		if !strings.Contains(v, "/") && !strings.HasPrefix(v, "~") {
			if v == name {
				return true
			}
			continue
		}
		if rest, ok := strings.CutPrefix(v, "~"); ok {
			if home == "" {
				continue
			}
			v = home + rest
		}
		if pathUnder(full, v, false) {
			return true
		}
	}
	return false
}

// matchProgram is the prog: key on line i: a line whose program is not known matches no prog: and is never left out.
func (rm *runMatch) matchProgram(i int32, e *Event) bool {
	if rm.progOf == nil {
		return true
	}
	want := int8(0)
	if p := rm.progOf[i]; p >= 0 {
		want = rm.progWant[p]
	}
	// A refused start ran in its caller; it is also a line of the program it tried to start.
	if name, full := triedProgram(e); name != "" && want != -1 {
		switch name = strings.ToLower(name); {
		case progWanted(rm.f.Not.Programs, name, full, rm.home):
			want = -1
		case progWanted(rm.f.Programs, name, full, rm.home):
			want = 1
		}
	}
	return want == 1 || (want == 0 && len(rm.f.Programs) == 0)
}

func (rm *runMatch) haystackOf(e *Event) []byte {
	rm.hay = haystack(rm.hay[:0], e)
	return rm.hay
}

// matchQuery is the query language's fields on one line.
func (rm *runMatch) matchQuery(e *Event) bool {
	f := rm.f
	if rm.hasAfter && !less(e, &rm.after) {
		return false
	}
	if !f.Since.IsZero() && e.TS.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && !e.TS.Before(f.Until) {
		return false
	}
	if f.PID != 0 && e.pid != f.PID {
		return false
	}
	if f.Source != "" && e.Source != f.Source {
		return false
	}
	if len(f.Kinds) > 0 || len(f.Not.Kinds) > 0 {
		k := logsKind(e.Kind)
		if (len(f.Kinds) > 0 && !slices.Contains(f.Kinds, k)) || slices.Contains(f.Not.Kinds, k) {
			return false
		}
	}
	if (len(f.Agents) > 0 && !slices.Contains(f.Agents, e.Agent)) || slices.Contains(f.Not.Agents, e.Agent) {
		return false
	}
	if (len(f.Rules) > 0 && !ruleMatches(f.Rules, logsRule(e))) || (len(f.Not.Rules) > 0 && ruleMatches(f.Not.Rules, logsRule(e))) {
		return false
	}
	if len(f.Steps) > 0 {
		step, tied := e.ModelStep()
		if !tied {
			step = NoStep
		}
		if !slices.Contains(f.Steps, step) {
			return false
		}
	}
	if (len(rm.hosts) > 0 && !hostIn(rm.hosts, e.Host)) || (e.Host != "" && hostIn(rm.notHosts, e.Host)) {
		return false
	}
	if len(f.Not.Verdicts) > 0 && slices.Contains(f.Not.Verdicts, verdictOf(e)) {
		return false
	}
	if rm.path != "" && !pathHas(e, rm.path) {
		return false
	}
	if slices.ContainsFunc(rm.notPaths, func(p string) bool { return pathHas(e, p) }) {
		return false
	}
	if len(f.Targets) > 0 || len(f.Not.Targets) > 0 {
		k := TargetKey(e)
		if (len(f.Targets) > 0 && !slices.Contains(f.Targets, k)) || slices.Contains(f.Not.Targets, k) {
			return false
		}
	}
	return true
}

// matchFields is the filter's original fields (run, agent, kind, verdict, refused lines only) on one line.
func (f *Filter) matchFields(e *Event) bool {
	if f.Run != "" && e.Run != f.Run {
		return false
	}
	if f.Agent != "" && e.Agent != f.Agent {
		return false
	}
	if f.Kind != "" && logsKind(e.Kind) != f.Kind {
		return false
	}
	if f.OnlyRefus && e.Kind != "refused" {
		return false
	}
	if len(f.Verdicts) > 0 && !slices.Contains(f.Verdicts, verdictOf(e)) {
		return false
	}
	return true
}

// Query filters, folds and pages the snapshot's lines, newest first. Each run's lines are walked once, newest first,
// and folded where they are (a fold never spans runs: its key holds the run), keeping only where each row is; the
// page is then merged across runs from the cursor, so only its own rows are ever built. A refused action's mirror is
// the same refusal as the action (pair.go): Logs shows and counts the action line, except when the person asked for
// refused lines by kind, which are the mirrors themselves. With f.Facets, the matched lines are also counted by kind,
// verdict, rule, host and run in the same walk (facets.go).
func (s *Snapshot) Query(f Filter) Page {
	if f.PageSize <= 0 {
		f.PageSize = 100
	}
	w := &queryWalk{f: &f, pg: Page{Counts: map[string]int{}}, m: newMatcher(&f), plain: f.plain()}
	if !w.plain {
		w.m.warmText(s.Runs)
	}
	if f.Facets {
		w.fc = newFacetCounter(&f)
	}
	var parts []*queryPart
	for _, r := range s.Runs {
		evs := r.AllEvents()
		if len(evs) == 0 {
			continue
		}
		fr, ok := w.fold(r, evs)
		if !ok || len(fr.reps) == 0 {
			continue
		}
		w.pg.Runs++ // a fold never spans runs, so a run with a row is a run with a matched line
		w.pg.Groups += len(fr.reps)
		if f.Appended != nil {
			if fr.reps = f.Appended.keep(r, fr); len(fr.reps) == 0 {
				continue
			}
		}
		parts = append(parts, w.part(r, fr))
	}
	if w.fc != nil {
		w.pg.Facets = w.fc.facets()
	}
	w.mergeRows(parts)
	return w.pg
}

// queryWalk is the state of one Query: the filter, its matcher, the facet counter (nil without facets), and the page
// being built. plain says the filter holds nothing but the run, so each run's folded lines are the kept ones.
type queryWalk struct {
	f     *Filter
	pg    Page
	m     *matcher
	fc    *facetCounter
	plain bool
}

// queryPart is one run's folded lines in a Query, offered row by row from pos.
type queryPart struct {
	folded
	pos   int
	run   *Run
	names []string // the run's programs, looked up when a row of it is made
	of    []int32
}

// fold folds the lines of r that match, counting them in the page and the facets. ok is false when the run is not in
// the search at all.
func (w *queryWalk) fold(r *Run, evs []Event) (fr folded, ok bool) {
	if w.plain {
		if !w.f.wantsRun(r) {
			return folded{}, false
		}
		fr, counts := r.allFolded()
		for k, v := range counts {
			w.pg.Counts[k] += v
			w.pg.Matched += v
		}
		if w.fc != nil {
			w.fc.add(r, w.fc.plainTally(r))
		}
		return fr, true
	}
	rm, ok := w.m.forRun(r)
	if !ok {
		return folded{}, false
	}
	t, cached := w.fc.cached(r)
	var progOf []int32
	var progNames []string
	if t != nil && !cached {
		progNames, progOf = r.progs()
	}
	fr = foldRun(evs, r.newestFirst(), func(i int32, e *Event) bool {
		ok, sys := rm.match(i, e)
		if sys {
			w.pg.SysHidden++
			if !(w.f.HideSys && e.SystemLookup) {
				w.pg.NoiseHidden++
			}
		}
		if !ok {
			if e.Mirror && t != nil && !cached {
				t.countMirror(rm, i, e)
			}
			return false
		}
		w.pg.Counts[verdictOf(e)]++
		w.pg.Matched++
		if t != nil && !cached {
			t.count(e, programAt(progNames, progOf, i))
		}
		return true
	})
	if w.fc != nil {
		w.fc.keep(r, t, cached)
		w.fc.add(r, t)
	}
	return fr, true
}

// part is run r's folded lines as a part of the merge, starting after the page's cursor when the filter has one.
func (w *queryWalk) part(r *Run, fr folded) *queryPart {
	p := &queryPart{folded: fr, run: r}
	if c, ok := parseCursor(w.f.Before); ok {
		p.pos = sort.Search(len(fr.reps), func(k int) bool {
			e := &fr.evs[fr.reps[k]]
			return !less(e, &c) && !sameKey(e, &c)
		})
	}
	return p
}

// mergeRows fills the page with the newest rows across the runs, one PageSize of them, and sets the cursor of the next
// page when more follow.
func (w *queryWalk) mergeRows(parts []*queryPart) {
	next := func() *queryPart {
		var best *queryPart
		for _, p := range parts {
			if p.pos < len(p.reps) && (best == nil || less(&p.evs[p.reps[p.pos]], &best.evs[best.reps[best.pos]])) {
				best = p
			}
		}
		return best
	}
	pg := &w.pg
	for len(pg.Rows) < w.f.PageSize {
		p := next()
		if p == nil {
			break
		}
		row := p.row(p.pos)
		if p.of == nil {
			p.names, p.of = p.run.progs()
		}
		row.Program = programAt(p.names, p.of, p.reps[p.pos])
		pg.Rows = append(pg.Rows, row)
		p.pos++
	}
	if len(pg.Rows) == w.f.PageSize && next() != nil {
		pg.Next = pg.Rows[len(pg.Rows)-1].Cursor()
	}
}

// haystack appends what the text search looks in (op, target, rule, reason, agent, run, kind, ask id and what an ask
// or answer is about, joined by spaces; an exec line's target is its argv, read from its blob when the writer moved it
// to one) to buf, lower-cased: in place when it is ASCII, through strings.ToLower when it is not, so it matches what
// strings.ToLower of the joined fields would.
func haystack(buf []byte, e *Event) []byte {
	start := len(buf)
	ascii := true
	for i, s := range [...]string{e.Op, e.Target, e.Rule, e.Reason, e.Agent, e.Run, e.Kind, e.AskID, e.askTarget} {
		if i > 0 {
			buf = append(buf, ' ')
		}
		for j := 0; j < len(s); j++ {
			c := s[j]
			if c >= utf8.RuneSelf {
				ascii = false
			} else if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf = append(buf, c)
		}
	}
	if ascii {
		return buf
	}
	low := strings.ToLower(strings.Join([]string{e.Op, e.Target, e.Rule, e.Reason, e.Agent, e.Run, e.Kind, e.AskID, e.askTarget}, " "))
	return append(buf[:start], low...)
}

func sameKey(a, b *Event) bool { return a.TS.Equal(b.TS) && a.Run == b.Run && a.Seq == b.Seq }

// Refusals is the snapshot's refused lines (kind refused), newest first, folded, without route probes (RouteProbe):
// the Overview's recent list. Run.Refusals counts each once (a mirror with its action, pair.go), and Logs and the
// run's Refusals tab list a mirrored one by its action line. Each run's part is folded once per version of the run;
// this merges them.
func (s *Snapshot) Refusals(limit int) []Row {
	var rows []Row
	for _, r := range s.Runs {
		rows = append(rows, r.frontRefusals()...)
	}
	sort.Slice(rows, func(i, j int) bool { return less(&rows[i].Event, &rows[j].Event) })
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

// RunRefusals is one run's refusals as Run.Refusals counts them (Event.Refusal: a refused action, or a refused line
// that mirrors no action), newest first, folded. The rows are the caller's to label.
func RunRefusals(r *Run) []Row {
	return slices.Clone(r.runRefusals())
}

// Pending is every ask waiting on a person, oldest first: the open asks of live runs. A lost run (no run_end, not
// live) keeps its open asks in Run.Pending, but nothing holds them, so they are not waiting (Lost lists them).
func (s *Snapshot) Pending() []Ask {
	var out []Ask
	for _, r := range s.Runs {
		if r.Live {
			out = append(out, r.Pending...)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS.Before(out[j].TS) })
	return out
}

// Lost is the open asks of runs that were lost (no run_end and not live), newest first: asks nobody answered and
// nothing holds any more.
func (s *Snapshot) Lost() []Ask {
	var out []Ask
	for _, r := range s.Runs {
		if r.State() == "lost" {
			out = append(out, r.Pending...)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS.After(out[j].TS) })
	return out
}

// Agents is the agent names in the snapshot, sorted.
func (s *Snapshot) Agents() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range s.Runs {
		if r.Agent != "" && !seen[r.Agent] {
			seen[r.Agent] = true
			out = append(out, r.Agent)
		}
	}
	sort.Strings(out)
	return out
}

// noisePrefixes are the system folders a program reads on its own all the time: its process status, devices,
// libraries and locale files.
var noisePrefixes = []string{"/proc/", "/sys/", "/dev/", "/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/",
	"/usr/share/locale/", "/usr/share/zoneinfo/", "/etc/ld.so.",
	"/etc/zoneinfo/", "/etc/static/"} // the last two are NixOS's: its time zones, and the links that make up /etc

// storeNoiseDirs are the folders of a Nix package that hold only what a program loads on its own, under
// /nix/store/<hash>-<name>/. A bare /nix/store/ prefix would hide the programs and scripts an agent read.
var storeNoiseDirs = []string{"lib/", "lib64/", "share/locale/", "share/zoneinfo/"}

// nixStoreNoise reports whether target is a library, locale or time-zone file inside a Nix package. The path must be
// clean, so "lib/../bin/curl" is not one.
func nixStoreNoise(target string) bool {
	rest, ok := strings.CutPrefix(target, "/nix/store/")
	if !ok || path.Clean(target) != target {
		return false
	}
	pkg, within, ok := strings.Cut(rest, "/")
	if !ok || !nixStoreName(pkg) {
		return false
	}
	for _, d := range storeNoiseDirs {
		if strings.HasPrefix(within, d) {
			return true
		}
	}
	return false
}

// nixStoreName reports whether name is a store entry's: 32 characters of Nix's base-32 alphabet, a dash, a name.
func nixStoreName(name string) bool {
	const alphabet = "0123456789abcdfghijklmnpqrsvwxyz"
	if len(name) < 34 || name[32] != '-' {
		return false
	}
	for _, c := range name[:32] {
		if !strings.ContainsRune(alphabet, c) {
			return false
		}
	}
	return true
}

// SystemNoise reports whether e is an allowed plain read under one of noisePrefixes: the Logs page hides these unless
// asked to show them (Filter.HideNoise). A refused line is never noise (a refused action is kind fs too, with its
// verdict), nor a write, nor a secret by its path, nor what another process holds (procData).
func SystemNoise(e *Event) bool {
	if e.Kind != "fs" || e.Op != "read" || (e.Verdict != "allow" && e.Verdict != "observed") {
		return false
	}
	if e.secretPart(0, e.Target) || procData(e.Target) {
		return false
	}
	for _, p := range noisePrefixes {
		if strings.HasPrefix(e.Target, p) {
			return true
		}
	}
	return nixStoreNoise(e.Target)
}

// hostIn reports whether a line's host is one a filter names. A filter names an address with its zone to mean that
// link's host (fe80::1%2 is not fe80::1%3), or without one to mean the address on every link: the host facet keeps the
// zone (HostOf), and a person who asks for 2001:db8::1 wants the lines to [2001:db8::1%1] as well.
func hostIn(list []string, host string) bool {
	if len(list) == 0 { // the common case: nothing is named, and parsing every line's host to see it would cost an allocation a line
		return false
	}
	if slices.Contains(list, host) {
		return true
	}
	if bare := BlockHostOf(host); bare != host {
		return slices.Contains(list, bare)
	}
	return false
}
