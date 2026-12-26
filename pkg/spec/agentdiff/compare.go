// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// Direction is the ordering of a family's compiled authority.
type Direction string

const (
	Unchanged      Direction = "unchanged"
	Narrowed       Direction = "narrowed"
	Widened        Direction = "widened"
	CannotClassify Direction = "cannot classify"
)

// The names NewlyAllowed gives a family that lost its whole allow list and so restricts nothing. A caller that has
// plainer words for such a change (which section of the file is gone) finds it by these.
const (
	NoDestinationList = "Connect without a destination allow list"
	NoProgramList     = "Run programs without an image allow list"
	WholeEnvironment  = "Pass all environment variables except refusals"
	// CredentialEnvironment is a contract with no pass list whose run no longer leaves out the variables that look like
	// credentials: one compiled as a generated contract (agent.WithWholeEnvironment).
	CredentialEnvironment = "Pass the environment variables that look like credentials"
	// ValueUncheckedEnvironment starts the entry of a pass list that replaces the credential filter: the names it lists
	// were left out when their values looked like credentials, and now pass whatever their values look like.
	ValueUncheckedEnvironment = "Pass these environment variables whatever their values look like"
)

// Result describes one family. NewlyAllowed names grants or increased bounds,
// never environment values. Widened includes changes that also remove grants.
type Result struct {
	Family       string
	Direction    Direction
	NewlyAllowed []string
	// Swapped is set on a Widened family that also gives something up: compared the other way round it widens too, so
	// the family both adds and removes entries (or raises one bound and lowers another).
	Swapped bool
	// NoLongerAllowed names what the change takes away: what its undo would newly allow, in the same words. A narrowed
	// family names something here, and so does a swapped one.
	NoLongerAllowed []string
}

// Row assigns compiler fields to exactly one family. Fields use RuleTable's
// field names, including private fields, with Contract fields as Contract.<field>.
// Classified means the family has an ordering implementation; it may still
// return CannotClassify for an incomparable or unsupported change.
type Row struct {
	Family     string
	Fields     []string
	Classified bool
}

type family struct {
	Row
	compare func(*agent.RuleTable, *agent.RuleTable) Result
}

var families = []family{
	{Row{"filesystem", []string{"FS", "Contract.FS"}, true}, filesystem},
	{Row{"filesystem approvals", []string{"FSAsk"}, true}, fsApprovals},
	{Row{"filesystem protection", []string{"AskDenyWrite", "DenyWrite", "DenyWriteLinked", "GitDirs", "NameDeny", "NameExempt", "NameLeftOut", "Reads", "OwnState", "OwnReadable", "DenyReadPatterns", "AbsentDenyRead", "AskReadRelaxes", "BuiltInRows", "RootOnlyPlaces"}, true}, fsProtection},
	{Row{"programs", []string{"Exec", "Contract.Exec"}, true}, programs},
	// The names each GNU coreutils file the programs grant may start under (ADR 0174 D18) are argument-level rules too.
	{Row{"program arguments", []string{"ExecCommands", "CoreFiles"}, true}, programArguments},
	// What each exec.allow package:<name> entry granted (ADR 0174 D12): its files are Exec's rules, compared there; a
	// change to the resolution itself is not ordered.
	{Row{"toolchain packages", []string{"Packages", "ExecKeptOut"}, false}, nil},
	{Row{"destinations", []string{"Net", "Contract.Net"}, true}, destinations},
	{Row{"destination approvals", []string{"NetAsk"}, true}, netApprovals},
	{Row{"environment", []string{"Env", "Deny", "EnvKeep", "EnvWhole"}, true}, environment},
	{Row{"environment assignments", []string{"Set"}, false}, nil},
	{Row{"run limits", []string{"Limits"}, true}, limits},
	{Row{"network limits", []string{"NetLimits"}, true}, netLimits},
	{Row{"approval configuration", []string{"AskConfig"}, true}, askConfig},
	{Row{"credentials", []string{"Contract.Credentials"}, true}, credentials},
	{Row{"read recording", []string{"ReasonReads"}, true}, readRecording},
	{Row{"listeners", []string{"Listen"}, false}, nil},
	{Row{"own servers", []string{"OwnServers"}, true}, ownServers},
	{Row{"ingress", []string{"Ingress"}, false}, nil},
	{Row{"DNS", []string{"DNS", "DNSQueries", "DeniedResolved"}, true}, lookups},
	{Row{"proxy", []string{"Proxy"}, false}, nil},
	{Row{"HTTP", []string{"HTTP"}, true}, requests},
	{Row{"gate", []string{"Gate", "Workdir"}, false}, nil},
	{Row{"live controls", []string{"Live", "Contract.Live"}, false}, nil},
	{Row{"assurance", []string{"NetAssurance", "FSAssurance", "ExecAssurance"}, false}, nil},
	{Row{"recording", []string{"Record"}, false}, nil},
	{Row{"protection tier", []string{"Tier", "Reach"}, false}, nil},
	{Row{"capture", []string{"Capture"}, false}, nil},
	{Row{"harness", []string{"Harness", "HarnessHook"}, false}, nil},
	{Row{"launch grants", []string{"RunCommandGrant"}, false}, nil},
	{Row{"built-in refusals", []string{"Builtins"}, false}, nil},
	// The agent's uid and the adoption mark decide whether "only root can change it" holds (AgentMayBeRoot): a change
	// cannot be classified.
	{Row{"compile context", []string{"Home", "Cwd", "ContractPath", "PATH", "agentUID", "adopted"}, false}, nil},
	{Row{"business rules", []string{"businessRules"}, false}, nil},
	{Row{"machine baseline", []string{"EffectiveContract", "Baseline", "replayed", "baselineReplayFacts", "Contract.materialized", "Contract.baselineCounts"}, false}, machineBaseline},
	{Row{"MCP", []string{"Contract.MCP"}, true}, mcpTools},
	{Row{"models", []string{"Contract.Models"}, false}, nil},
	{Row{"process privileges", []string{"Contract.IOUring", "Contract.Keyring", "Contract.IPC", "Contract.Setuid", "Contract.HostSockets", "Contract.KeepDescendants"}, true}, privileges},
	{Row{"launch command", []string{"Contract.Command"}, false}, nil},
	{Row{"reserved declarations", []string{"Contract.Prompt", "Contract.Skills", "Contract.Visibility", "Contract.Docker", "Contract.Containers"}, false}, nil},
	// These declarations are represented by the compiled fields above. Their
	// spelling, source positions and profile names confer no additional authority.
	// DevShellWritable is a warning the compile gave about the write and ask entries
	// (compared in their own families) and the project's files: it grants nothing.
	{Row{"compiler metadata", []string{"Hash", "EffectiveHash", "Profiles", "DevShellWritable", "Contract.Learn", "Contract.Version", "Contract.Name", "Contract.Revision", "Contract.Extends", "Contract.Env", "Contract.Limits", "Contract.Record", "Contract.Tier", "Contract.Capture", "Contract.Harness", "Contract.Reason", "Contract.Gate", "Contract.Ask", "Contract.file", "Contract.origins", "Contract.loaded", "Contract.profiles",
		// Whether a net: section is the default one or a recorded one from before ADR 0179 says where it came from; what
		// it allows is Net's, compared in destinations.
		"Contract.netDefault", "Contract.netLegacy"}, true}, metadata},
}

// Rows returns an independent copy of the exhaustive family matrix.
func Rows() []Row {
	out := make([]Row, len(families))
	for i, f := range families {
		out[i] = f.Row
		out[i].Fields = slices.Clone(f.Fields)
	}
	return out
}

// Compare orders each family independently. It performs no I/O or evaluation.
// A nil table is unclassifiable. All rows, including unchanged rows, are returned
// in matrix order. Consumers must require review of every CannotClassify result.
//
// The tables are compared as a review reads them (agent.RuleTable.ReviewView): the two are compiled one after the other,
// and a file another program makes or removes in the person's session folders in between is no change of the rules.
func Compare(a, b *agent.RuleTable) []Result {
	a, b = a.ReviewView(), b.ReviewView()
	out := make([]Result, 0, len(families))
	for _, f := range families {
		r := Result{Family: f.Family, Direction: Unchanged}
		switch {
		case a == nil || b == nil:
			r.Direction = CannotClassify
		case f.compare != nil:
			r = f.compare(a, b)
			r.Family = f.Family
			if r.Direction != Unchanged {
				back := f.compare(b, a)
				r.Swapped = r.Direction == Widened && back.Direction == Widened
				r.NoLongerAllowed = back.NewlyAllowed
			}
		default:
			for _, field := range f.Fields {
				if !compiledEqual(fieldValue(a, field), fieldValue(b, field), map[equalPointerPair]bool{}) {
					r.Direction = CannotClassify
					break
				}
			}
		}
		out = append(out, r)
	}
	return out
}

// The explicit matrix, rather than all fields found by reflection, defines what
// is compared. Reflection is confined to equal comparisons of unclassified rows;
// TestFamilyCoverage rejects any compiler field absent from that matrix.
func fieldValue(t *agent.RuleTable, path string) reflect.Value {
	v := reflect.ValueOf(t).Elem()
	for _, name := range strings.Split(path, ".") {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				v = reflect.Zero(v.Type().Elem())
			} else {
				v = v.Elem()
			}
		}
		v = v.FieldByName(name)
	}
	return v
}

func metadata(_, _ *agent.RuleTable) Result { return Result{Direction: Unchanged} }

// Empty-baseline compilation retains the source as its effective contract. Its
// changes belong to the existing source/compiled families. A separately
// materialized effective contract and every baseline/replay fact are frozen
// context: differences require review until composition can be proved.
func machineBaseline(a, b *agent.RuleTable) Result {
	sourceOnly := func(t *agent.RuleTable) bool {
		return t.EffectiveContract == nil || compiledEqual(reflect.ValueOf(t.EffectiveContract), reflect.ValueOf(t.Contract), map[equalPointerPair]bool{})
	}
	if !(sourceOnly(a) && sourceOnly(b)) && !compiledEqual(reflect.ValueOf(a.EffectiveContract), reflect.ValueOf(b.EffectiveContract), map[equalPointerPair]bool{}) {
		return unknown()
	}
	for _, field := range []string{"Baseline", "replayed", "baselineReplayFacts", "Contract.materialized", "Contract.baselineCounts"} {
		if !compiledEqual(fieldValue(a, field), fieldValue(b, field), map[equalPointerPair]bool{}) {
			return unknown()
		}
	}
	return Result{Direction: Unchanged}
}

func order(added, removed []string) Result {
	if len(added) > 0 {
		slices.Sort(added)
		return Result{Direction: Widened, NewlyAllowed: slices.Compact(added)}
	}
	if len(removed) > 0 {
		return Result{Direction: Narrowed}
	}
	return Result{Direction: Unchanged}
}

func unknown() Result { return Result{Direction: CannotClassify} }

func sets(a, b []string, prefix string) Result {
	var added, removed []string
	before, after := setOf(a), setOf(b)
	for _, v := range b {
		if !before.has(v) {
			added = append(added, prefix+v)
		}
	}
	for _, v := range a {
		if !after.has(v) {
			removed = append(removed, prefix+v)
		}
	}
	return order(added, removed)
}

// namePasses answers RuleTable.PassesName for the names of a long list. PassesName reads its table's three name lists
// for the one name it is asked about, so it is asked here with a table whose lists hold that name or nothing.
type namePasses struct {
	table           agent.RuleTable
	env, keep, deny textSet
}

func newNamePasses(t *agent.RuleTable) namePasses {
	return namePasses{table: *t, env: setOf(t.Env), keep: setOf(t.EnvKeep), deny: setOf(t.Deny)}
}

func (n *namePasses) of(name string) agent.EnvPass {
	only := func(s textSet) []string {
		if s.has(name) {
			return []string{name}
		}
		return []string{}
	}
	n.table.EnvKeep, n.table.Deny = only(n.keep), only(n.deny)
	if n.table.Env != nil { // no pass list at all is not an empty one
		n.table.Env = only(n.env)
	}
	return n.table.PassesName(name)
}

func environment(a, b *agent.RuleTable) Result {
	// Pass-list nil means the universe less deny and, unless the contract is a generated one, less what the credential
	// filter leaves out: a credential's name env.keep does not name, and any other unkept name whose value looks like
	// a credential (PassesName). Each name either table writes is judged in both; a name a pass list or env.keep now
	// passes whatever its value widens, even though it passed before when its value looked ordinary. Assignments have
	// their own row.
	var added, removed []string
	if a.Env != nil && b.Env == nil {
		added = append(added, WholeEnvironment)
	}
	if a.Env == nil && b.Env != nil {
		removed = append(removed, "environment pass list")
	}
	if a.Env == nil && b.Env == nil && a.EnvWhole != b.EnvWhole {
		if b.EnvWhole {
			added = append(added, CredentialEnvironment)
		} else {
			removed = append(removed, "environment variables that look like credentials")
		}
	}
	var unchecked []string
	before, after := newNamePasses(a), newNamePasses(b)
	for v := range setOf(slices.Concat(b.Env, b.EnvKeep, a.Deny, a.Env, a.EnvKeep, b.Deny)) {
		switch pa, pb := before.of(v), after.of(v); {
		case pb > pa && pa == agent.EnvUnlessCredentialValue && b.Env != nil:
			unchecked = append(unchecked, v)
		case pb > pa:
			added = append(added, "Pass environment variable "+v)
		case pb < pa:
			removed = append(removed, v)
		}
	}
	if len(unchecked) > 0 {
		slices.Sort(unchecked)
		added = append(added, ValueUncheckedEnvironment+": "+strings.Join(unchecked, ", "))
	}
	return order(added, removed)
}

func readRecording(a, b *agent.RuleTable) Result {
	// This switch changes visibility of refusals, not the allowed operations.
	// A changed recording choice still gets an explicit family review.
	if a.ReasonReads == b.ReasonReads {
		return Result{Direction: Unchanged}
	}
	if b.ReasonReads == agent.ReasonReadsOn {
		return Result{Direction: Narrowed}
	}
	if a.ReasonReads == agent.ReasonReadsOn {
		return Result{Direction: Widened, NewlyAllowed: []string{"Run without recording every refused read at Basic protection"}}
	}
	return unknown()
}

func credentials(a, b *agent.RuleTable) Result {
	entries := func(t *agent.RuleTable) []string {
		var out []string
		if t.Contract == nil {
			return out
		}
		for _, c := range t.Contract.Credentials {
			for _, raw := range c.Allow {
				authority, ok := agent.ParseCredentialAuthority(raw)
				if !ok {
					authority = raw
				}
				entry := fmt.Sprintf("Use credential %s through %s at %s", c.Name, c.Env, authority)
				if c.BaseURLEnv != "" {
					entry += " (base URL variable " + c.BaseURLEnv + ")"
				}
				out = append(out, entry)
			}
		}
		return out
	}
	return sets(entries(a), entries(b), "")
}

// ownServers compares net.own_servers (ADR 0206): turned on, the agent may do more, unless the other table leaves the
// network open, where nothing restricts a listener.
func ownServers(a, b *agent.RuleTable) Result {
	what := []string{"Run TCP servers of its own on this computer and connect to them"}
	switch {
	case b.OwnServers && !a.OwnServers && !a.NetUnrestricted():
		return order(what, nil)
	case a.OwnServers && !b.OwnServers && !b.NetUnrestricted():
		return order(nil, what)
	}
	return Result{Direction: Unchanged}
}

func privileges(a, b *agent.RuleTable) Result {
	flags := func(t *agent.RuleTable) map[string]bool {
		c := t.Contract
		if c == nil {
			c = &agent.Contract{}
		}
		return map[string]bool{"Use io_uring": c.IOUring, "Use kernel keyring": c.Keyring, "Use System V IPC": c.IPC, "Use setuid programs": c.Setuid, "Use host sockets": c.HostSockets, "Keep descendants after the main program ends": c.KeepDescendants}
	}
	x, y := flags(a), flags(b)
	var added, removed []string
	for key, v := range y {
		if v && !x[key] {
			added = append(added, key)
		}
		if !v && x[key] {
			removed = append(removed, key)
		}
	}
	return order(added, removed)
}
