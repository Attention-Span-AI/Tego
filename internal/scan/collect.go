// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/attention-span-ai/tego/internal/grouptrust"
	"github.com/attention-span-ai/tego/internal/scan/catalog"
	"github.com/attention-span-ai/tego/internal/scan/result"
)

type callerAccountReaderKey struct{}

// namedProgramKey carries Options.NamedProgram, bound to the caller's home, to the process reads.
type namedProgramKey struct{}

// Options supplies explicit source locations; collection never discovers HOME
// or a default source when a fixture path is absent.
type Options struct {
	// ReadCallerPasswd is a per-call fixture collector. Nil uses root-owned system placement;
	// no environment variable or command-line flag overrides that production policy.
	ReadCallerPasswd                                  func(string) ([]byte, error)
	ProcRoot, Passwd, Boot, Directory, Path, Version  string
	Caller                                            Caller
	Rows                                              []catalog.Row
	Check, AllMine, Advanced, AllowUnreadablePrograms bool
	// NamedProgram says whether pid, a process of the recipient whose program file cannot be read, is one a proof the
	// caller holds names as a Tego process that is not an agent (the dashboard: it is non-dumpable because it holds
	// secrets, and holds a lock the proof reads, internal/runlock). It gets the caller's home and is asked only about
	// such processes, in basic scope. A process it names is not counted among the unreadable programs; any other
	// unreadable program stays counted. Nil names none.
	NamedProgram func(home string, pid int) bool
	// OnProcRead is an optional audit of attempted proc content reads. It receives
	// paths only, before allow-list checks; no input bytes or argv reach it.
	OnProcRead func(string)
	// BeforeRecipient must permanently drop every thread to uid/gid. Advanced
	// closes its fixed-source descriptors before calling it; nil fails closed.
	BeforeRecipient func(uid, gid uint32) error
	// ResolveDirectory obtains the working folder only after BeforeRecipient.
	// Fixtures may instead supply Directory directly.
	ResolveDirectory func() (string, error)
	// SystemUnitRoots supplies the two fixed machine user-unit directories.
	SystemUnitRoots []string
	// Advanced roots are explicit; missing fixture fields never fall back to host files.
	AdvancedSystemUnitRoots []string
	Cron                    CronRoots
}

// Outcome includes the local-passwd destination separately from untrusted JSON.
type Outcome struct {
	Snapshot result.Snapshot
	Home     string
	GID      uint32
}

// Collect is the bounded basic or initial-root advanced scan. It performs no writes and starts no process.
func Collect(ctx context.Context, o Options) Outcome {
	processes := readProcesses
	if o.Advanced {
		processes = func(ctx context.Context, fs procAccess, root string, uid uint32, rows []catalog.Row) processSnapshot {
			return readProcessesMode(ctx, fs, root, uid, rows, true)
		}
	}
	return collect(ctx, o, processes)
}

func collect(ctx context.Context, o Options, processes func(context.Context, procAccess, string, uint32, []catalog.Row) processSnapshot) Outcome {
	return collectWithIdentity(ctx, o, processes, func(ctx context.Context, fs procAccess, root, passwd, boot string, c Caller, advanced bool) (callerIdentity, string) {
		if !advanced {
			return identifyCaller(ctx, fs, root, passwd, boot, c)
		}
		return identifyCallerMode(ctx, fs, root, passwd, boot, c, true)
	})
}

// collection is everything one scan observed, before it is turned into a snapshot.
type collection struct {
	processes     processSnapshot
	units         unitSnapshot
	systemUnits   unitSnapshot
	cron          cronSnapshot
	metadata      metadataSnapshot
	project       projectSnapshot
	mcp           mcpSnapshot
	directory     string
	directoryErr  error
	privilegeDrop bool // advanced scan could not drop to the recipient
}

func collectWithIdentity(ctx context.Context, o Options, processes func(context.Context, procAccess, string, uint32, []catalog.Row) processSnapshot, identify func(context.Context, procAccess, string, string, string, Caller, bool) (callerIdentity, string)) Outcome {
	if o.ReadCallerPasswd != nil {
		ctx = context.WithValue(ctx, callerAccountReaderKey{}, o.ReadCallerPasswd)
	}
	duration := 2 * time.Second
	if o.Advanced {
		duration = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	s := newSnapshot(o)
	if o.Advanced && (!o.Caller.InitialRoot || o.Caller.UID != 0 || o.Caller.EUID != 0) {
		return refuse(&s, o, "privilege")
	}
	fs, err := openProc(o.ProcRoot)
	if err != nil {
		return refuse(&s, o, "io")
	}
	defer fs.close()
	fs.observe = o.OnProcRead
	// The 8 MiB process allocation includes caller checks. Record and metadata
	// allocations keep basic below 198 MiB of input and advanced below 224 MiB
	// (ADR 0145). These are input bounds, not a process RSS promise.
	budget := &budgetProc{procAccess: fs, remaining: processInputBudget}
	identity, reason := identify(ctx, budget, o.ProcRoot, o.Passwd, o.Boot, o.Caller, o.Advanced)
	if reason != "" {
		return refuseWithRepairs(&s, o, identity, reason)
	}
	if ctx.Value(collectionPolicyKey{}) == nil {
		ctx = context.WithValue(ctx, collectionPolicyKey{}, &discoveryPolicy{load: func() grouptrust.Policy { return grouptrust.System(int(o.Caller.UID)) }})
	}
	s.Boot = result.Path(identity.Boot)
	if identity.OuterNamespace || identity.NamespaceUnknown {
		s.Exclusions = append(s.Exclusions, "outer-pid-namespace")
	}
	if o.NamedProgram != nil && !o.Advanced {
		ctx = context.WithValue(ctx, namedProgramKey{}, func(pid int) bool { return o.NamedProgram(identity.Home, pid) })
	}
	run := &scanRun{o: o, identity: identity, fs: fs, budget: budget, processes: processes}
	c, content := run.observe(ctx)
	if plainPath(c.directory) {
		s.Project = result.Path(c.directory)
	}
	a := &assembly{s: &s, o: o, identity: identity, c: c, sourceIDs: map[string]string{}, limited: map[string]bool{}}
	a.addAllSources()
	a.addProcessItems()
	a.addCatalogRules()
	a.addProgramAndSettingItems()
	a.addProjectItems()
	a.addMCPItems()
	a.addUnitItems()
	a.addCronItems()
	a.recordLimits(ctx, content, budget)
	if o.Check {
		s.Check = a.checkResult()
	}
	if !c.processes.Usable {
		s.Status = "failed"
	}
	if c.privilegeDrop {
		s.AddFailure("result", "privilege")
	}
	s.Finished = time.Now().UTC()
	return Outcome{Snapshot: s, Home: identity.Home, GID: identity.GID}
}

// scanRun is one scan after the caller was identified: the options, who the caller is, and the proc access the
// first collectors read through.
type scanRun struct {
	o         Options
	identity  callerIdentity
	fs        *procFS
	budget    *budgetProc // fs, charged against the process input budget
	processes func(context.Context, procAccess, string, uint32, []catalog.Row) processSnapshot
}

// observe runs the collectors. The advanced scan reads the machine's and every account's units and the cron
// tables as root first; then it drops to the recipient, and the metadata, project, MCP and (basic) unit collectors
// run as the recipient. It returns what was collected and the byte and file budget the collectors spent.
func (r *scanRun) observe(ctx context.Context) (*collection, *contentBudget) {
	o, identity := r.o, r.identity
	content := &contentBudget{remaining: 6 << 20}
	if o.Advanced {
		content = &contentBudget{remaining: 32 << 20, fileLimit: 8192, units: &unitWorkBudget{entries: 16384, perDirectory: 8192, maxDirectories: 4096}}
	}
	c := &collection{directory: o.Directory}
	c.processes = r.processes(ctx, r.budget, o.ProcRoot, identity.Recipient, o.Rows)
	if o.Advanced {
		c.units, c.systemUnits = collectAdvancedUnits(ctx, identity.Accounts, o.SystemUnitRoots, o.AdvancedSystemUnitRoots, content)
		c.cron = collectCron(ctx, o.Cron, identity.Accounts, content)
	}
	// No root-opened descriptor crosses into the recipient phase. Fixed account
	// unit paths are the only home paths that advanced collection may read here.
	r.fs.close()
	if o.Advanced {
		c.privilegeDrop = o.BeforeRecipient == nil || o.BeforeRecipient(identity.Recipient, identity.GID) != nil
	}
	if !c.privilegeDrop {
		r.collectAsRecipient(ctx, content, c)
	}
	return c, content
}

// newSnapshot returns the empty snapshot for o: its mode, the caller, the project folder and the rules in force.
func newSnapshot(o Options) result.Snapshot {
	s := result.New(time.Now(), o.Caller.UID, o.Version)
	if o.Advanced {
		s = result.NewAdvanced(time.Now(), o.Caller.UID, o.Caller.Recipient, o.Version)
	}
	s.OtherListed = o.AllMine
	if o.Check {
		s.Check = "unknown"
	}
	if plainPath(o.Directory) {
		s.Project = result.Path(o.Directory)
	}
	for _, r := range o.Rows {
		origin := "catalog"
		if r.ID[:min(5, len(r.ID))] == "user-" {
			origin = "user"
		}
		name, _ := catalog.ObservedName(r.ID)
		s.Rules = append(s.Rules, result.Rule{ID: r.ID, Name: name, Origin: origin})
	}
	return s
}

// refuse ends a scan that could not start. Before identity resolution there is no recipient destination.
func refuse(s *result.Snapshot, o Options, reason string) Outcome {
	s.As.Recipient = o.Caller.UID
	s.AddFailure("meta", reason)
	s.Exclusions = append(s.Exclusions, "scan-not-performed")
	s.Finished = time.Now().UTC()
	return Outcome{Snapshot: *s}
}

// refuseWithRepairs is refuse for an identity failure. Each distinct account-file repair hint is kept once, in the
// order the sources were read, on its own refusal row beside the file it is about.
func refuseWithRepairs(s *result.Snapshot, o Options, identity callerIdentity, reason string) Outcome {
	out := refuse(s, o, reason)
	seen := map[string]bool{}
	for _, source := range identity.Sources {
		if source.AccountRepair == "" || seen[source.AccountRepair] {
			continue
		}
		if len(seen) > 0 {
			out.Snapshot.AddFailure("meta", reason)
		}
		seen[source.AccountRepair] = true
		row := &out.Snapshot.Sources[len(out.Snapshot.Sources)-1]
		row.Locator = result.Path(source.Path)
		row.AccountRepair = source.AccountRepair
	}
	return out
}

// collectAsRecipient runs the collectors that read the recipient's own files: metadata, project, MCP settings and,
// in basic scope, user units. It resolves the working folder first because that must follow the privilege drop.
func (r *scanRun) collectAsRecipient(ctx context.Context, content *contentBudget, c *collection) {
	o, identity := r.o, r.identity
	if o.ResolveDirectory != nil {
		c.directory, c.directoryErr = o.ResolveDirectory()
		if c.directoryErr != nil {
			c.directory = ""
		}
	}
	c.metadata = collectMetadata(ctx, identity.Home, c.directory, o.Path, identity.Recipient, o.Rows)
	c.project = collectProject(ctx, c.directory, identity.Recipient)
	c.mcp = collectMCP(ctx, identity.Home, c.directory, identity.Recipient, content)
	if !o.Advanced {
		c.units = collectUnits(ctx, userUnitRoots(identity.Home, o.SystemUnitRoots), o.Caller.UID, content)
	}
}

// userUnitRoots lists the basic scan's unit directories in systemd's precedence order: the user's own config, the
// machine's first root, the user's data directory, the machine's second root.
func userUnitRoots(home string, system []string) []string {
	roots := []string{filepath.Join(home, ".config/systemd/user")}
	if len(system) > 0 {
		roots = append(roots, system[0])
	}
	roots = append(roots, filepath.Join(home, ".local/share/systemd/user"))
	if len(system) > 1 {
		roots = append(roots, system[1])
	}
	return roots
}

// assembly turns a collection into the snapshot's sources, items, counts and limits. One encoded result budget covers
// all collectors, with space reserved for unknown-remainder rows and save diagnostics. Evidence never outlives sources.
type assembly struct {
	s         *result.Snapshot
	o         Options
	identity  callerIdentity
	c         *collection
	sourceIDs map[string]string // "kind:path" of each source that was read to its id
	limited   map[string]bool   // source kinds that hit the source limit
	retained  int               // encoded bytes of sources kept
	itemBytes int               // encoded bytes of items kept
	otherRule bool              // the other-interpreter rule is listed
}

// addSource keeps p as a source of the given kind and returns its id, or "" when the source budget is spent.
func (a *assembly) addSource(kind string, p processSource) string {
	s := a.s
	if a.limited[kind] {
		return ""
	}
	v := result.Source{ID: fmt.Sprintf("source-%d", len(s.Sources)+1), Kind: kind, Locator: result.Path(p.Path), State: p.State, Reason: p.Reason, WritableGroup: p.WritableGroup, GroupEvidence: p.GroupEvidence, AccountRepair: p.AccountRepair, Read: p.Read, NotRead: p.NotRead}
	if v.Locator != nil && !plainPath(*v.Locator) {
		v.Locator = nil
		v.WritableGroup = nil
		v.GroupEvidence = ""
		v.AccountRepair = ""
		v.State = "not-read"
		v.Reason = "unsupported"
		v.NotRead = 1
		v.Read = 0
	}
	b, _ := json.Marshal(v)
	if len(s.Sources) >= 2020 || a.retained+len(b) > 430<<10 {
		a.limited[kind] = true
		s.Sources = append(s.Sources, result.Source{ID: v.ID, Kind: kind, State: "not-read", Reason: "limit", NotRead: 1})
		s.Limits = appendUnique(s.Limits, "source-limit")
		s.Status = "partial"
		return ""
	}
	a.retained += len(b)
	s.Sources = append(s.Sources, v)
	if v.State == "not-read" || v.State == "partial" || v.State == "unreadable-program" {
		s.Status = "partial"
	}
	return v.ID
}

// addReadSource is addSource that also remembers the id of a source that was read, for the items that cite it.
func (a *assembly) addReadSource(kind string, p processSource) string {
	id := a.addSource(kind, p)
	if p.State == "read" {
		a.sourceIDs[kind+":"+p.Path] = id
	}
	return id
}

// addItem keeps i and numbers it, or marks the scan partial when the item budget is spent.
func (a *assembly) addItem(i result.Item) bool {
	s := a.s
	b, _ := json.Marshal(i)
	if len(s.Items) >= 512 || a.itemBytes+len(b) > 450<<10 {
		s.Limits = appendUnique(s.Limits, "item-limit")
		s.Status = "partial"
		return false
	}
	a.itemBytes += len(b)
	i.ID = fmt.Sprintf("item-%d", len(s.Items)+1)
	s.Items = append(s.Items, i)
	return true
}

// addAllSources lists every collector's sources in a fixed order, so source ids are stable.
func (a *assembly) addAllSources() {
	c, s := a.c, a.s
	s.Status = "ok"
	s.Counts.Exited = c.processes.Exited
	s.Counts.KernelThreads = c.processes.KernelThreads
	if c.directoryErr != nil {
		a.addSource("meta", procSource("", c.directoryErr, false))
	}
	if c.directory != "" && !plainPath(c.directory) {
		a.addSource("meta", processSource{State: "not-read", Reason: "unsupported", NotRead: 1})
	}
	for _, p := range a.identity.Sources {
		a.addSource("meta", p)
	}
	unreadableIndex := 0
	for _, p := range c.processes.Sources {
		id := a.addReadSource("A", p)
		if p.State != "unreadable-program" {
			continue
		}
		if id != "" && unreadableIndex < len(c.processes.UnreadablePIDs) {
			s.UnreadableProgramPIDs = append(s.UnreadableProgramPIDs, c.processes.UnreadablePIDs[unreadableIndex])
		}
		unreadableIndex++
	}
	s.Counts.UnreadablePrograms = len(s.UnreadableProgramPIDs)
	for _, p := range c.metadata.Sources {
		a.addReadSource(p.Kind, p.processSource)
	}
	for _, p := range c.project.Sources {
		a.addReadSource("F", p)
	}
	for _, group := range []struct {
		kind    string
		sources []processSource
	}{{"D", c.mcp.Sources}, {"E", c.units.Sources}, {"system", c.systemUnits.Sources}, {"cron", c.cron.Sources}} {
		for _, p := range group.sources {
			a.addReadSource(group.kind, p)
		}
	}
}

// addProcessItems lists the running agents and, when AllMine is set, the other interpreter processes of the recipient.
// A process whose source was not kept makes the process check unknown.
func (a *assembly) addProcessItems() {
	s, processes := a.s, &a.c.processes
	for _, p := range processes.Processes {
		id := a.sourceIDs["A:"+p.SourcePath]
		if id == "" {
			processes.Unknown = true
			continue
		}
		kind, name, rid, fact := "process", p.Name, p.RuleID, string(p.Fact)
		if p.Other {
			s.Counts.Other++
			if !a.o.AllMine {
				continue
			}
			kind, name, rid, fact = "other_program", "other-interpreter", "other-interpreter", "interpreter"
			if !a.otherRule {
				s.Rules = append(s.Rules, result.Rule{ID: rid, Name: name, Origin: "catalog"})
				a.otherRule = true
			}
		}
		if s.Boot == nil {
			processes.Unknown = true
		}
		if !a.addItem(processItem(p, kind, name, rid, fact, id, s.Boot == nil)) {
			processes.Unknown = true
			continue
		}
		if !p.Other {
			s.Counts.Running++
			switch p.Membership {
			case "in-run":
				s.Counts.InRun++
			case "outside-run":
				s.Counts.Outside++
			default:
				s.Counts.Unknown++
			}
		}
	}
}

// processItem builds the item for one process.
func processItem(p processObservation, kind, name, rid, fact, sourceID string, bootUnknown bool) result.Item {
	detail := result.Process{PID: p.PID, PPID: p.PPID, UID: p.UID, Start: strconv.FormatUint(p.Start, 10), Exe: result.Path(p.Exe), Cwd: result.Path(p.Cwd), Membership: p.Membership, RunID: result.Path(p.RunID)}
	if !p.Other && p.ContainerID != "" {
		detail.Container = rawContainer(p.ContainerRuntime, p.ContainerID)
	}
	caveats := []string{"name-collision"}
	if p.Other {
		caveats = []string{}
	}
	if p.Membership == "unknown" {
		caveats = append(caveats, "membership-unknown")
	}
	if bootUnknown {
		caveats = append(caveats, "identity-unknown")
	}
	if len(rid) >= 5 && rid[:5] == "user-" {
		caveats = append(caveats, "user-rule")
	}
	evidence := []result.Evidence{{RuleID: rid, SourceID: sourceID, Fact: fact}}
	if detail.Container != nil {
		caveats = append(caveats, "container-hint")
	}
	if p.Membership == "in-run" || detail.Container != nil {
		evidence = append(evidence, result.Evidence{RuleID: rid, SourceID: sourceID, Fact: "cgroup"})
	}
	return result.Item{Kind: kind, Name: name, Evidence: evidence, Detail: result.Detail(detail), Caveats: caveats}
}

// addCatalogRules lists the rules of the collectors that are not driven by the caller's rows: dependencies, project
// markers, MCP clients, units and (advanced) cron.
func (a *assembly) addCatalogRules() {
	s := a.s
	for _, d := range catalog.Dependencies() {
		s.Rules = append(s.Rules, result.Rule{ID: d.ID, Name: d.Name, Origin: "catalog"})
	}
	for _, m := range projectMarkers {
		s.Rules = append(s.Rules, result.Rule{ID: m.id, Name: m.name, Origin: "catalog"})
	}
	for _, client := range []string{"claude", "codex", "gemini", "pi"} {
		s.Rules = append(s.Rules, result.Rule{ID: "mcp-" + client, Name: client, Origin: "catalog"})
	}
	for _, r := range catalog.Rows() {
		if len(r.Programs) > 0 {
			name, _ := catalog.ObservedName(r.ID)
			s.Rules = append(s.Rules, result.Rule{ID: "unit-" + name, Name: name, Origin: "catalog"})
		}
	}
	if a.o.Advanced {
		for _, name := range []string{"claude", "codex", "opencode", "gemini", "pi"} {
			s.Rules = append(s.Rules, result.Rule{ID: "cron-" + name, Name: name, Origin: "catalog"})
		}
	}
}

// addProgramAndSettingItems lists installed agent programs (source B) and agent settings files (source C).
func (a *assembly) addProgramAndSettingItems() {
	for _, group := range []struct {
		kind, source, fact string
		files              []fileObservation
	}{{"program", "B", "path", a.c.metadata.Programs}, {"settings", "C", "settings-path", a.c.metadata.Settings}} {
		for _, f := range group.files {
			id := a.sourceIDs[group.source+":"+f.Path]
			if id == "" {
				continue
			}
			caveats := []string{"name-collision"}
			if group.kind == "settings" {
				caveats = []string{"settings-only"}
			}
			mt := f.Mtime
			if a.addItem(result.Item{Kind: group.kind, Name: f.Name, Evidence: []result.Evidence{{RuleID: f.RuleID, SourceID: id, Fact: group.fact}}, Detail: result.Detail(result.File{Path: result.Path(f.Path), Target: result.Path(f.Target), Mtime: &mt, Type: f.FileType}), Caveats: caveats}) {
				if group.kind == "program" {
					a.s.Counts.Installed++
				} else {
					a.s.Counts.Settings++
				}
			}
		}
	}
}

// addProjectItems lists the project's declared dependencies and marker files, and the limits the project scan hit.
func (a *assembly) addProjectItems() {
	for _, p := range a.c.project.Items {
		id := a.sourceIDs["F:"+p.Path]
		if id == "" {
			continue
		}
		fact := "dependency"
		if p.Dependency == nil {
			fact = "path"
		}
		if a.addItem(result.Item{Kind: "project", Name: p.Name, Evidence: []result.Evidence{{RuleID: p.ID, SourceID: id, Fact: fact}}, Detail: result.Detail(result.Project{Path: result.Path(p.Path), Dependency: p.Dependency}), Caveats: []string{"declaration-only"}}) {
			a.s.Counts.Project++
		}
	}
	for _, code := range a.c.project.Limits {
		a.s.Limits = appendUnique(a.s.Limits, code)
	}
}

func (a *assembly) addMCPItems() {
	for _, p := range a.c.mcp.Items {
		id := a.sourceIDs["D:"+p.Path]
		if id == "" {
			continue
		}
		if a.addItem(result.Item{Kind: "mcp_server", Name: p.Client, Evidence: []result.Evidence{{RuleID: p.RuleID, SourceID: id, Fact: "mcp-key"}}, Detail: result.Detail(mcpDetail(p)), Caveats: []string{"configured-only"}}) {
			a.s.Counts.MCP++
		}
	}
}

// addUnitItems lists service and timer units: the user's (source E) and the machine's (source system).
func (a *assembly) addUnitItems() {
	for _, p := range append(a.c.units.Items, a.c.systemUnits.Items...) {
		sourceKind := "E"
		if p.System {
			sourceKind = "system"
		}
		id := a.sourceIDs[sourceKind+":"+p.Path]
		if id == "" {
			continue
		}
		name, _ := catalog.ObservedName(p.Exec.Program)
		uid := a.o.Caller.UID
		detail := result.Unit{Path: result.Path(p.Path), UID: &uid, Program: result.Path(p.Exec.Program), Name: p.Name, Arguments: p.Exec.Arguments, Specifiers: p.Exec.Specifiers, Triggers: result.Path(p.Trigger), Enablement: p.Enablement}
		if a.o.Advanced {
			detail.UID = p.UID
		}
		kind, fact := "user_unit", "exec-start"
		if p.System {
			kind = "system_unit"
		}
		if p.Trigger != "" {
			kind, fact = "timer", "timer-unit"
		}
		if a.addItem(result.Item{Kind: kind, Name: name, Evidence: []result.Evidence{{RuleID: "unit-" + name, SourceID: id, Fact: fact}}, Detail: result.Detail(detail), Caveats: []string{"configured-only", "name-collision"}}) {
			if p.System {
				a.s.Counts.SystemUnits++
			} else {
				a.s.Counts.Units++
			}
		}
	}
}

func (a *assembly) addCronItems() {
	for _, p := range a.c.cron.Items {
		id := a.sourceIDs["cron:"+p.Path]
		if id == "" {
			continue
		}
		name, _ := catalog.ObservedName(p.Program)
		if a.addItem(result.Item{Kind: "cron", Name: name, Evidence: []result.Evidence{{RuleID: "cron-" + name, SourceID: id, Fact: "cron-command"}}, Detail: result.Detail(result.Cron{Path: result.Path(p.Path), UID: p.UID, Program: result.Path(p.Program)}), Caveats: []string{"configured-only", "name-collision"}}) {
			a.s.Counts.Cron++
		}
	}
}

// recordLimits adds the limit codes that the budgets, the collectors and the deadline imply.
func (a *assembly) recordLimits(ctx context.Context, content *contentBudget, procBudget *budgetProc) {
	s, c := a.s, a.c
	if content.remaining <= 0 {
		s.Limits = appendUnique(s.Limits, "byte-limit")
	}
	if content.files >= content.maxFiles() {
		s.Limits = appendUnique(s.Limits, "file-limit")
	}
	for _, p := range s.Sources {
		if (p.Kind == "D" || p.Kind == "E" || p.Kind == "system" || p.Kind == "cron") && p.Reason == "limit" {
			s.Limits = appendUnique(s.Limits, "parse-limit")
		}
	}
	for _, code := range c.metadata.Limits {
		s.Limits = appendUnique(s.Limits, code)
	}
	if c.processes.ByteLimited || procBudget.limited {
		s.Limits = appendUnique(s.Limits, "byte-limit")
	}
	if c.processes.Limited {
		s.Limits = appendUnique(s.Limits, "source-limit")
	}
	if ctx.Err() != nil {
		// Process collection accounts for its own interrupted reads. Later deadlines in the other collectors
		// cannot turn a finished process check into unknown.
		s.Status = "partial"
		s.Limits = appendUnique(s.Limits, "deadline")
	}
}

// checkResult is the answer to "is an agent running": what the process scan saw, or why it cannot say.
func (a *assembly) checkResult() string {
	s, p := a.s, &a.c.processes
	switch {
	case !p.Usable:
		return "unknown"
	case s.Counts.Outside > 0:
		return "outside-observed"
	case p.Unknown || a.limited["A"] || a.identity.OuterNamespace || a.identity.NamespaceUnknown || s.Boot == nil || s.Counts.Unknown > 0:
		return "unknown"
	case len(p.UnreadablePIDs) > 0 && !a.o.AllowUnreadablePrograms:
		return "unreadable-observed"
	case len(p.UnreadablePIDs) > 0:
		return "none-observed-allow-unreadable"
	default:
		return "none-observed"
	}
}

func appendUnique(a []string, s string) []string {
	for _, v := range a {
		if v == s {
			return a
		}
	}
	return append(a, s)
}

func rawContainer(runtime, id string) *json.RawMessage {
	b := result.Detail(result.Container{Runtime: runtime, ID: id})
	return &b
}
