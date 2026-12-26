// SPDX-License-Identifier: AGPL-3.0-only

package result

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// ErrInvalid is fixed text: raw decoder errors may contain private input.
var ErrInvalid = errors.New("invalid or unsupported saved scan")

var groupPattern = regexp.MustCompile(`^([a-zA-Z0-9_.$-]{1,256}|gid [0-9]{1,10})$`)

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$`)
var containerPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var bootPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Decode rejects the entire object on structural or semantic uncertainty.
// Future kinds and catalogs require a reader update; they are never salvaged.
func Decode(b []byte) (Snapshot, error) {
	var s Snapshot
	if len(b) > MaxBytes || !utf8.Valid(b) {
		return Snapshot{}, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := walkJSON(d, 0); err != nil {
		return Snapshot{}, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return Snapshot{}, ErrInvalid
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return Snapshot{}, ErrInvalid
	}
	for n, i := range s.Items {
		detail, err := typedDetail(i)
		if err != nil {
			return Snapshot{}, ErrInvalid
		}
		s.Items[n].Detail = detail
	}
	// Re-encoding typed fields and comparing canonical JSON rejects missing,
	// unknown, null scalar and wrong-type fields without reflection or coercion.
	typed, err := json.Marshal(s)
	if err != nil {
		return Snapshot{}, ErrInvalid
	}
	left, err := canonical(b)
	if err != nil {
		return Snapshot{}, ErrInvalid
	}
	right, err := canonical(typed)
	if err != nil || !bytes.Equal(left, right) || !s.valid() {
		return Snapshot{}, ErrInvalid
	}
	return s, nil
}

// typedDetail decodes an item's detail into the structure its kind names and encodes it again. An unknown kind is
// invalid.
func typedDetail(i Item) (json.RawMessage, error) {
	switch i.Kind {
	case "process", "other_program":
		var p Process
		if err := json.Unmarshal(i.Detail, &p); err != nil {
			return nil, err
		}
		if p.Container != nil {
			var v Container
			if err := json.Unmarshal(*p.Container, &v); err != nil {
				return nil, err
			}
			encoded := Detail(v)
			p.Container = &encoded
		}
		return Detail(p), nil
	case "cron":
		return recode[Cron](i.Detail)
	case "mcp_server":
		return recode[Config](i.Detail)
	case "user_unit", "system_unit", "timer":
		return recode[Unit](i.Detail)
	case "project":
		return recode[Project](i.Detail)
	case "program", "settings":
		return recode[File](i.Detail)
	}
	return nil, ErrInvalid
}

func recode[T any](detail json.RawMessage) (json.RawMessage, error) {
	var v T
	if err := json.Unmarshal(detail, &v); err != nil {
		return nil, err
	}
	return Detail(v), nil
}

func canonical(b []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func walkJSON(d *json.Decoder, depth int) error {
	if depth > 32 {
		return ErrInvalid
	}
	t, err := d.Token()
	if err != nil {
		return ErrInvalid
	}
	switch v := t.(type) {
	case string:
		if len(v) > 4096 || !printable(v) {
			return ErrInvalid
		}
	case json.Delim:
		switch v {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return ErrInvalid
				}
				key, ok := k.(string)
				if !ok || seen[key] || len(key) > 64 {
					return ErrInvalid
				}
				seen[key] = true
				if err := walkJSON(d, depth+1); err != nil {
					return err
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return ErrInvalid
			}
		case '[':
			for d.More() {
				if err := walkJSON(d, depth+1); err != nil {
					return err
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	}
	return nil
}

func printable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}
func validPath(p *string) bool {
	return p == nil || len(*p) > 0 && len(*p) <= 4096 && filepath.IsAbs(*p) && printable(*p)
}
func one(s string, choices string) bool { return strings.Contains("|"+choices+"|", "|"+s+"|") }
func count(n int) bool                  { return n >= 0 && n <= 1000000 }
func uniqueCodes(xs []string, codes string, max int) bool {
	if xs == nil || len(xs) > max {
		return false
	}
	seen := map[string]bool{}
	for _, s := range xs {
		if seen[s] || !one(s, codes) {
			return false
		}
		seen[s] = true
	}
	return true
}

const exclusions = "other-users|system-units|containers-unattributed|mcp-deferred|units-deferred|unreadable-processes|unknown-owners|between-scans|libraries|remote-agents|environment|memory|source-code|network|unknown-formats|other-user-settings|nonlocal-homes|unresolved-units|unresolved-cron|scan-not-performed|unknown-names|outer-pid-namespace|project-deferred|project-parents|project-children|project-alternates|project-includes|container-patterns"
const limits = "pid-limit|thread-limit|argv-limit|path-limit|glob-limit|file-limit|byte-limit|parse-limit|item-limit|source-limit|result-limit|deadline"
const caveats = "name-collision|settings-only|declaration-only|configured-only|identity-unknown|membership-unknown|container-hint|user-rule|metadata-omitted|historical"

// The catalog revisions that hold each kind of row. An advanced scan has a revision of its own beside each basic one: c4
// beside c3, and c6 beside c5, which added Pi's rows.
const (
	projectCatalogs    = "c2|" + configuredCatalogs
	configuredCatalogs = "c3|c4|" + piCatalogs
	advancedCatalogs   = "c4|c6"
	piCatalogs         = "c5|c6"
)

func knownRule(r Rule) bool {
	if r.Origin == "user" {
		n, e := strconv.Atoi(strings.TrimPrefix(r.ID, "user-"))
		return e == nil && n >= 1 && n <= 64 && r.ID == fmt.Sprintf("user-%d", n) && r.Name == r.ID
	}
	if r.Origin != "catalog" {
		return false
	}
	switch r.ID {
	case "claude-native", "claude-node", "dep-claude", "mcp-claude", "unit-claude", "cron-claude":
		return r.Name == "claude"
	case "codex-native", "codex-node", "dep-codex", "mcp-codex", "unit-codex", "cron-codex":
		return r.Name == "codex"
	case "gemini-native", "gemini-node-bin", "gemini-node-dist", "dep-gemini", "mcp-gemini", "unit-gemini", "cron-gemini":
		return r.Name == "gemini"
	case "opencode-native", "opencode-node", "dep-opencode", "unit-opencode", "cron-opencode":
		return r.Name == "opencode"
	case "pi-native", "pi-node", "dep-pi", "mcp-pi", "unit-pi", "cron-pi":
		return r.Name == "pi"
	case "dep-langgraph", "dep-langgraph-js", "marker-langgraph":
		return r.Name == "langgraph"
	case "dep-crewai", "marker-crew":
		return r.Name == "crewai"
	case "marker-agents":
		return r.Name == "agents"
	case "other-interpreter":
		return r.Name == "other-interpreter"
	}
	return false
}

// has reports whether a validated code list holds code.
func has(list []string, code string) bool { return one(code, strings.Join(list, "|")) }

// valid says the snapshot is consistent: every field is in range, every item cites a rule and a source that exist and
// fit its kind, and the counts and the check result follow from the rows.
func (s Snapshot) valid() bool {
	v := &validator{s: s, rules: map[string]Rule{}, sources: map[string]Source{}, unreadablePIDs: map[int]bool{}}
	return v.header() && v.ruleTable() && v.unreadablePrograms() && v.sourceRows() && v.refusal() && v.itemRows() && v.checkResult()
}

// validator holds what the later checks of one snapshot need from the earlier ones.
type validator struct {
	s                 Snapshot
	rules             map[string]Rule
	sources           map[string]Source
	unreadablePIDs    map[int]bool
	unreadableSources int
	unknown           bool   // a process or meta source was not fully read, so a process may have unknown membership
	actual            Counts // counts recomputed from the items
	otherRows         int
}

func (v *validator) header() bool {
	s := v.s
	if s.UnreadableProgramsWarning != UnreadableProgramsWarning {
		return false
	}
	if s.Schema != "tego.scan/1" || !one(s.Catalog, "c1|"+projectCatalogs) || !versionPattern.MatchString(s.Tego) || s.Started.IsZero() || s.Finished.IsZero() || s.Started.After(s.Finished) || s.Started.Location().String() != "UTC" || s.Finished.Location().String() != "UTC" {
		return false
	}
	if s.Boot != nil && !bootPattern.MatchString(*s.Boot) {
		return false
	}
	if !one(s.Mode, "basic|advanced") || !one(s.Status, "ok|partial|failed") || !one(s.Check, "not-requested|none-observed|outside-observed|unknown|unreadable-observed|none-observed-allow-unreadable") || !validPath(s.Project) || s.As.UID == 4294967295 || s.As.Recipient == 4294967295 {
		return false
	}
	if s.Mode == "basic" && (s.As.UID != s.As.Recipient || s.As.Root != (s.As.UID == 0)) {
		return false
	}
	// A refusal can retain the actual unprivileged caller, but no observations.
	if s.Mode == "advanced" && s.Status != "failed" && (!one(s.Catalog, advancedCatalogs) || s.As.UID != 0 || !s.As.Root) {
		return false
	}
	if !uniqueCodes(s.Exclusions, exclusions, 64) || !uniqueCodes(s.Limits, limits, 32) {
		return false
	}
	for _, always := range []string{"unknown-names", "between-scans", "libraries", "remote-agents"} {
		if !has(s.Exclusions, always) {
			return false
		}
	}
	return s.Rules != nil && len(s.Rules) <= 320 && s.Items != nil && len(s.Items) <= 512 && len(s.Sources) != 0 && len(s.Sources) <= 2048
}

// ruleTable checks each rule is known, listed once, and belongs to a collector the catalog and mode include.
func (v *validator) ruleTable() bool {
	s := v.s
	for _, r := range s.Rules {
		if _, ok := v.rules[r.ID]; ok || !knownRule(r) {
			return false
		}
		if !one(s.Catalog, configuredCatalogs) && (strings.HasPrefix(r.ID, "mcp-") || strings.HasPrefix(r.ID, "unit-")) {
			return false
		}
		if s.Catalog == "c1" && (strings.HasPrefix(r.ID, "dep-") || strings.HasPrefix(r.ID, "marker-")) {
			return false
		}
		if r.Name == "pi" && !one(s.Catalog, piCatalogs) {
			return false
		}
		if strings.HasPrefix(r.ID, "cron-") && (!one(s.Catalog, advancedCatalogs) || s.Mode != "advanced") {
			return false
		}
		v.rules[r.ID] = r
	}
	return true
}

func (v *validator) unreadablePrograms() bool {
	s := v.s
	if s.UnreadableProgramPIDs == nil || len(s.UnreadableProgramPIDs) > 2000 || s.Counts.UnreadablePrograms != len(s.UnreadableProgramPIDs) || !count(s.Counts.Exited) || !count(s.Counts.KernelThreads) {
		return false
	}
	if s.Mode == "advanced" && len(s.UnreadableProgramPIDs) != 0 {
		return false
	}
	for _, pid := range s.UnreadableProgramPIDs {
		if pid < 1 || pid > 2147483647 || v.unreadablePIDs[pid] {
			return false
		}
		v.unreadablePIDs[pid] = true
	}
	return true
}

func (v *validator) sourceRows() bool {
	for _, p := range v.s.Sources {
		if !v.sourceRow(p) {
			return false
		}
	}
	return true
}

func (v *validator) sourceRow(p Source) bool {
	s := v.s
	if _, ok := v.sources[p.ID]; ok || !namePattern.MatchString(p.ID) || !validPath(p.Locator) || !one(p.Kind, "A|B|C|D|E|F|G|advanced|meta|result|system|cron") || !one(p.State, "read|partial|missing|not-read|deferred|excluded|unreadable-program") || !one(p.Reason, "none|permission|gone|changed|owner|mode|symlink|type|size|syntax|unsupported|unresolved|limit|deadline|scope|not-built|mount|privilege|governed|io|usage|bug|not-live") || !count(p.Read) || !count(p.NotRead) {
		return false
	}
	if p.WritableGroup != nil && (p.Reason != "mode" || p.State != "not-read" && p.State != "partial" || !groupPattern.MatchString(*p.WritableGroup)) {
		return false
	}
	if p.GroupEvidence != "" && (p.WritableGroup == nil || !one(p.Kind, "D|E|F|system|cron") || !one(p.GroupEvidence, "accounts-unreadable|accounts-limit|accounts-malformed|directory-service|owner-not-local|group-missing|shared-primary|other-member|access-acl")) {
		return false
	}
	callerRepair := s.Status == "failed" && p.Kind == "meta" && p.Reason == "owner" && p.State == "not-read" && p.Read == 0 && p.NotRead == 1 && p.WritableGroup == nil && p.GroupEvidence == "" && has(s.Exclusions, "scan-not-performed")
	discoveryRepair := p.GroupEvidence == "accounts-unreadable" && p.WritableGroup != nil
	if p.AccountRepair != "" && ((!callerRepair && !discoveryRepair) || len(p.AccountRepair) > 2048 || !printable(p.AccountRepair)) {
		return false
	}
	if (p.Kind == "system" || p.Kind == "cron") && (s.Mode != "advanced" || !one(s.Catalog, advancedCatalogs)) {
		return false
	}
	if p.Reason == "unresolved" && (!one(p.Kind, "E|system|cron") || p.State != "not-read" && p.State != "partial") {
		return false
	}
	if p.State == "unreadable-program" {
		if p.Kind != "A" || p.Reason != "permission" || p.Read != 0 || p.NotRead != 1 || p.Locator != nil || s.Status == "ok" {
			return false
		}
		v.unreadableSources++
	}
	if p.State == "not-read" || p.State == "partial" {
		if s.Status == "ok" {
			return false
		}
		if p.Kind == "A" || p.Kind == "meta" {
			v.unknown = true
		}
	}
	v.sources[p.ID] = p
	return true
}

// refusal checks a snapshot whose collector was not root in an advanced scan: it holds a failure and nothing read.
func (v *validator) refusal() bool {
	s := v.s
	if s.Mode == "advanced" && (s.As.UID != 0 || !s.As.Root) {
		if s.Status != "failed" || len(s.Items) != 0 {
			return false
		}
		for _, src := range s.Sources {
			if src.Read != 0 {
				return false
			}
		}
	}
	return v.unreadableSources == len(s.UnreadableProgramPIDs)
}

func (v *validator) itemRows() bool {
	s := v.s
	v.actual = Counts{Exited: s.Counts.Exited, KernelThreads: s.Counts.KernelThreads, UnreadablePrograms: s.Counts.UnreadablePrograms}
	seen := map[string]bool{}
	for _, i := range s.Items {
		if seen[i.ID] || !namePattern.MatchString(i.ID) || !uniqueCodes(i.Caveats, caveats, 16) || len(i.Evidence) < 1 || len(i.Evidence) > 8 {
			return false
		}
		seen[i.ID] = true
		var facts evidenceFacts
		for _, e := range i.Evidence {
			if !v.evidence(i, e, &facts) {
				return false
			}
		}
		if !v.itemShape(i, facts) {
			return false
		}
	}
	if !count(s.Counts.Other) || s.OtherListed && (v.otherRows != s.Counts.Other && len(s.Limits) == 0) || !s.OtherListed && v.otherRows != 0 {
		return false
	}
	v.actual.Other = s.Counts.Other
	return v.actual == s.Counts
}

// evidenceFacts is what an item's evidence rows add up to.
type evidenceFacts struct {
	cgroup  bool // some row states cgroup membership
	matched bool // some row names the program or interpreter by its own facts
}

// evidence checks one evidence row of item i: its rule and source exist, belong to the item's kind and say the fact
// that kind can be seen by.
func (v *validator) evidence(i Item, e Evidence, facts *evidenceFacts) bool {
	r, ok := v.rules[e.RuleID]
	if !ok || r.Name != i.Name {
		return false
	}
	p, ok := v.sources[e.SourceID]
	if !ok || p.State != "read" && p.State != "partial" {
		return false
	}
	if strings.HasPrefix(r.ID, "mcp-") && i.Kind != "mcp_server" || strings.HasPrefix(r.ID, "unit-") && i.Kind != "user_unit" && i.Kind != "system_unit" && i.Kind != "timer" || strings.HasPrefix(r.ID, "cron-") && i.Kind != "cron" {
		return false
	}
	if i.Kind != "project" && (strings.HasPrefix(r.ID, "dep-") || strings.HasPrefix(r.ID, "marker-")) {
		return false
	}
	if !v.evidenceFitsKind(i, e, r, p, facts) {
		return false
	}
	facts.cgroup = facts.cgroup || e.Fact == "cgroup"
	return true
}

func (v *validator) evidenceFitsKind(i Item, e Evidence, r Rule, p Source, facts *evidenceFacts) bool {
	switch i.Kind {
	case "cron":
		c := i.Cron()
		return p.Kind == "cron" && p.State == "read" && p.Read == 1 && e.Fact == "cron-command" && r.ID == "cron-"+i.Name && c.Path != nil && p.Locator != nil && *c.Path == *p.Locator
	case "mcp_server", "user_unit", "system_unit", "timer":
		return configuredEvidence(i, e, r, p)
	case "project":
		return projectEvidence(e, r, p, i.Project())
	case "process":
		return processEvidence(e, r, p, facts)
	case "other_program":
		if e.Fact == "interpreter" {
			facts.matched = true
		}
		return p.Kind == "A" && e.RuleID == "other-interpreter" && one(e.Fact, "interpreter|cgroup")
	case "program":
		return p.Kind == "B" && e.Fact == "path"
	case "settings":
		return p.Kind == "C" && e.Fact == "settings-path"
	}
	return true
}

// configuredEvidence checks the evidence of an MCP server or a unit: the source kind, fact and rule that kind needs,
// and that the item's path is the source's.
func configuredEvidence(i Item, e Evidence, r Rule, p Source) bool {
	kind, fact, prefix := "D", "mcp-key", "mcp-"
	var path *string
	if i.Kind == "user_unit" || i.Kind == "system_unit" || i.Kind == "timer" {
		kind, fact, prefix = "E", "exec-start", "unit-"
		if i.Kind == "timer" {
			fact = "timer-unit"
		}
		if i.Kind == "system_unit" || i.Kind == "timer" && i.Unit().UID == nil {
			kind = "system"
		}
		path = i.Unit().Path
	} else {
		path = i.Config().Path
	}
	return p.Kind == kind && p.State == "read" && p.Read == 1 && e.Fact == fact && r.ID == prefix+i.Name && path != nil && p.Locator != nil && *path == *p.Locator
}

func projectEvidence(e Evidence, r Rule, p Source, pjt Project) bool {
	if p.Kind != "F" || p.State != "read" || p.Read != 1 || pjt.Path == nil || p.Locator == nil || *pjt.Path != *p.Locator {
		return false
	}
	if pjt.Dependency == nil {
		return e.Fact == "path" && markerPath(r.ID, *pjt.Path)
	}
	return e.Fact == "dependency" && e.RuleID == *pjt.Dependency && dependencyPath(*pjt.Dependency, *pjt.Path)
}

// processEvidence checks a process row's evidence. A catalog agent is matched by its program name (native) or by an
// argv pattern (wrappers); a cgroup row only adds membership.
func processEvidence(e Evidence, r Rule, p Source, facts *evidenceFacts) bool {
	if p.Kind != "A" || !one(e.Fact, "exe-name|argv0-name|comm-name|argv-pattern|file-id|path|cgroup") {
		return false
	}
	if r.ID == "other-interpreter" {
		return false
	}
	if e.Fact == "cgroup" {
		return true
	}
	if r.Origin == "catalog" {
		if strings.HasSuffix(r.ID, "-native") {
			if !one(e.Fact, "exe-name|argv0-name|comm-name") {
				return false
			}
		} else if e.Fact != "argv-pattern" {
			return false
		}
	}
	facts.matched = true
	return true
}

// itemShape checks the item's detail fields and adds the item to the recomputed counts.
func (v *validator) itemShape(i Item, facts evidenceFacts) bool {
	switch i.Kind {
	case "mcp_server":
		return v.mcpShape(i)
	case "user_unit", "system_unit", "timer":
		return v.unitShape(i)
	case "cron":
		return v.cronShape(i)
	case "process", "other_program":
		return facts.matched && v.processShape(i, facts)
	case "project":
		if !one(v.s.Catalog, projectCatalogs) || len(i.Evidence) != 1 || !has(i.Caveats, "declaration-only") || i.Project().Path == nil || !validPath(i.Project().Path) {
			return false
		}
		v.actual.Project++
	case "program", "settings":
		return v.fileShape(i)
	}
	return true
}

func (v *validator) mcpShape(i Item) bool {
	s := v.s
	c := i.Config()
	if !one(s.Catalog, configuredCatalogs) || len(i.Evidence) != 1 || !has(i.Caveats, "configured-only") || c.Client != i.Name || !one(c.Scope, "user|project|local") || c.Scope == "local" && c.Client != "claude" || !validPath(c.Path) || c.Path == nil || c.Host != nil || !one(c.Transport, "stdio|http|sse|unknown") || !metadataName(c.Server) || c.Arguments < 0 || c.Arguments > 128 {
		return false
	}
	if c.Program != nil && (!catalogProgram(*c.Program, s.Catalog) || c.Transport != "stdio") {
		return false
	}
	v.actual.MCP++
	return true
}

func (v *validator) unitShape(i Item) bool {
	s := v.s
	u := i.Unit()
	if !one(s.Catalog, configuredCatalogs) || len(i.Evidence) != 1 || !has(i.Caveats, "configured-only") || u.Path == nil || !validPath(u.Path) || u.Program == nil || !unitProgram(*u.Program, i.Name) || !unitName(u.Name) || u.Arguments < 0 || u.Arguments > 256 {
		return false
	}
	system := i.Kind == "system_unit" || i.Kind == "timer" && u.UID == nil
	if system {
		if s.Mode != "advanced" || !one(s.Catalog, advancedCatalogs) || u.UID != nil {
			return false
		}
	} else if u.UID == nil || *u.UID == 4294967295 || s.Mode == "basic" && *u.UID != s.As.UID {
		return false
	}
	if i.Kind == "timer" {
		if !strings.HasSuffix(u.Name, ".timer") || u.Triggers == nil || !unitName(*u.Triggers) || !strings.HasSuffix(*u.Triggers, ".service") {
			return false
		}
	} else if !strings.HasSuffix(u.Name, ".service") || u.Triggers != nil {
		return false
	}
	if system {
		v.actual.SystemUnits++
	} else {
		v.actual.Units++
	}
	return true
}

func (v *validator) cronShape(i Item) bool {
	s := v.s
	c := i.Cron()
	if s.Mode != "advanced" || !one(s.Catalog, advancedCatalogs) || len(i.Evidence) != 1 || !has(i.Caveats, "configured-only") || c.Path == nil || !validPath(c.Path) || c.UID == nil || *c.UID == 4294967295 || c.Program == nil || !unitProgram(*c.Program, i.Name) {
		return false
	}
	v.actual.Cron++
	return true
}

func (v *validator) fileShape(i Item) bool {
	f := i.File()
	if f.Path == nil || !validPath(f.Path) || !validPath(f.Target) || f.Mtime == nil || !one(f.Type, "executable|directory|file") {
		return false
	}
	if i.Kind == "program" {
		if f.Type != "executable" {
			return false
		}
		v.actual.Installed++
	} else {
		v.actual.Settings++
	}
	return true
}

// processShape checks a process or other-program row: the ids, the container hint, the run membership.
func (v *validator) processShape(i Item, facts evidenceFacts) bool {
	s := v.s
	p := i.Process()
	if v.unreadablePIDs[p.PID] || p.PID < 1 || p.PID > 2147483647 || p.PPID < 0 || p.PPID > 2147483647 || p.UID == 4294967295 || !validPath(p.Exe) || !validPath(p.Cwd) || p.Unit != nil {
		return false
	}
	if s.Mode == "advanced" && p.UID != s.As.Recipient && p.Cwd != nil {
		return false
	}
	if p.Container != nil {
		var c Container
		if s.Mode != "advanced" || !one(s.Catalog, advancedCatalogs) || i.Kind != "process" || !facts.cgroup || p.Membership == "unknown" || !has(i.Caveats, "container-hint") || json.Unmarshal(*p.Container, &c) != nil || !one(c.Runtime, "docker|podman|containerd") || !containerPattern.MatchString(c.ID) {
			return false
		}
	} else if has(i.Caveats, "container-hint") {
		return false
	}
	if s.Mode == "basic" && p.UID != s.As.UID || s.Mode == "advanced" && i.Kind == "other_program" && p.UID != s.As.Recipient {
		return false
	}
	if _, err := strconv.ParseUint(p.Start, 10, 64); err != nil || len(p.Start) > 20 || p.Start == "" || strings.Trim(p.Start, "0123456789") != "" {
		return false
	}
	switch p.Membership {
	case "in-run":
		if p.RunID == nil || !identity.RunID(*p.RunID).Valid() || !facts.cgroup {
			return false
		}
		if i.Kind == "process" {
			v.actual.InRun++
		}
	case "outside-run":
		if p.RunID != nil {
			return false
		}
		if i.Kind == "process" {
			v.actual.Outside++
		}
	case "unknown":
		if p.RunID != nil || !v.unknown {
			return false
		}
		if i.Kind == "process" {
			v.actual.Unknown++
		}
	default:
		return false
	}
	if i.Kind == "process" {
		v.actual.Running++
	} else {
		v.otherRows++
	}
	return true
}

// checkResult checks that the check answer is one the counts and the exclusions allow.
func (v *validator) checkResult() bool {
	s := v.s
	if (s.Check == "unreadable-observed" || s.Check == "none-observed-allow-unreadable") && (len(s.UnreadableProgramPIDs) == 0 || s.Counts.Outside != 0 || s.Counts.Unknown != 0 || s.Status == "failed" || s.Boot == nil || has(s.Exclusions, "outer-pid-namespace")) {
		return false
	}
	if s.Check == "none-observed" && len(s.UnreadableProgramPIDs) != 0 {
		return false
	}
	if s.Check == "outside-observed" && s.Counts.Outside == 0 || s.Check == "none-observed" && (s.Counts.Outside > 0 || s.Counts.Unknown > 0 || s.Status == "failed" || s.Boot == nil || has(s.Exclusions, "outer-pid-namespace")) {
		return false
	}
	return true
}

func dependencyPath(id, path string) bool {
	switch id {
	case "dep-claude", "dep-codex", "dep-opencode", "dep-gemini", "dep-pi", "dep-langgraph-js":
		return filepath.Base(path) == "package.json"
	case "dep-langgraph", "dep-crewai":
		return filepath.Base(path) == "requirements.txt"
	}
	return false
}
func markerPath(id, path string) bool {
	switch id {
	case "marker-langgraph":
		return filepath.Base(path) == "langgraph.json"
	case "marker-crew":
		return filepath.Base(path) == "crew.jsonc"
	case "marker-agents":
		return filepath.Base(path) == "agents.yaml" && filepath.Base(filepath.Dir(path)) == "config"
	}
	return false
}

func metadataName(s string) bool { return len(s) > 0 && len(s) <= 256 && printable(s) }
func catalogProgram(s, catalog string) bool {
	return one(s, "claude-native|codex-native|opencode-native|gemini-native") || s == "pi-native" && one(catalog, piCatalogs)
}
func unitName(s string) bool {
	if !metadataName(s) || !(s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z' || s[0] >= '0' && s[0] <= '9' || s[0] == '_') {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_.@:-", r)) {
			return false
		}
	}
	return true
}

func unitProgram(id, name string) bool {
	return strings.HasPrefix(id, name+"-") && one(id, "claude-native|claude-node|codex-native|codex-node|opencode-native|opencode-node|gemini-native|gemini-node-bin|gemini-node-dist|pi-native|pi-node")
}
