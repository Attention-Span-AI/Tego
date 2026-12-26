// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/dnspolicy"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// brokered is a table whose broker answers the types for the names, compiled as CompileDNSPolicy leaves it.
func brokered(tb testing.TB, names, types []string) *agent.RuleTable {
	tb.Helper()
	t := table()
	var err error
	t.DNS, t.DNSQueries, err = agent.CompileDNSPolicy(&agent.Contract{Net: &agent.NetSection{DNS: &agent.DNSPolicy{Mode: "broker", Allow: names, Types: types}}})
	if err != nil {
		tb.Fatal(err)
	}
	return t
}

func TestLookupListsAreOrderedByWhatTheBrokerAnswers(t *testing.T) {
	list := func(names ...string) *agent.RuleTable { return brokered(t, append([]string{}, names...), nil) }
	typed := func(types ...string) *agent.RuleTable { return brokered(t, []string{"a.example"}, types) }
	changed := func(change func(*agent.RuleTable)) *agent.RuleTable {
		t := list()
		change(t)
		return t
	}
	system := &agent.RuleTable{Contract: &agent.Contract{}, DNS: agent.DNSPolicy{Mode: "system"}}
	for _, tc := range []struct {
		name          string
		a, b          *agent.RuleTable
		there, back   Direction
		allows, gives []string
	}{
		{"the machine's resolvers on both sides", system, &agent.RuleTable{Contract: &agent.Contract{}, DNS: agent.DNSPolicy{Mode: "system"}}, Unchanged, Unchanged, nil, nil},
		{"the same names in another order and case", list("a.example", "b.example"), list("B.example.", "a.example"), Unchanged, Unchanged, nil, nil},
		{"a type written as its number, and the types left out", typed("A", "AAAA"), typed("TYPE28", "TYPE1"), Unchanged, Unchanged, nil, nil},
		{"a name gone", list("a.example", "b.example"), list("a.example"), Narrowed, Widened, nil, []string{"Look up the name b.example"}},
		{"the last name gone", list("a.example"), list(), Narrowed, Widened, nil, []string{"Look up the name a.example"}},
		{"the first list", brokered(t, nil, nil), list("a.example"), Narrowed, Widened, nil, []string{"Look up every name"}},
		{"every name beneath made one", list("*.example"), list("a.example"), Narrowed, Widened, nil, []string{"Look up any name beneath example"}},
		{"the name above is not beneath itself", list("*.example"), list("example"), Widened, Widened, []string{"Look up the name example"}, []string{"Look up any name beneath example"}},
		{"a longer name above", list("*.example"), list("*.a.example"), Narrowed, Widened, nil, []string{"Look up any name beneath example"}},
		{"a name whose text ends another", list("*.example"), list("*.anexample"), Widened, Widened, []string{"Look up any name beneath anexample"}, []string{"Look up any name beneath example"}},
		{"a name another entry holds", list("*.example"), list("*.example", "a.b.example"), Unchanged, Unchanged, nil, nil},
		{"the root", list("*.example"), list("*.example", "."), Widened, Narrowed, []string{"Look up the name ."}, nil},
		{"a type gone", typed("A", "MX"), typed("A"), Narrowed, Widened, nil, []string{"Look up records of the type MX"}},
		{"a type no name has", typed("A"), typed("A", "TYPE4711"), Widened, Narrowed, []string{"Look up records of the type TYPE4711"}, nil},
		{"fewer names, more types", brokered(t, []string{"a.example", "b.example"}, []string{"A"}), typed("A", "MX"), Widened, Widened, []string{"Look up records of the type MX"}, []string{"Look up the name b.example"}},
		{"names of no type", brokered(t, []string{"a.example"}, []string{}), brokered(t, []string{"b.example"}, []string{}), Unchanged, Unchanged, nil, nil},
		{"another mode", system, list("a.example"), CannotClassify, CannotClassify, nil, nil},
		{"no lookups at all", changed(func(t *agent.RuleTable) { t.DNS, t.DNSQueries = agent.DNSPolicy{Mode: "off"}, nil }), list(), CannotClassify, CannotClassify, nil, nil},
		{"another cache", list("a.example"), changed(func(t *agent.RuleTable) { t.DNS.Cache = new(int) }), CannotClassify, CannotClassify, nil, nil},
		{"more queries at once", list("a.example"), changed(func(t *agent.RuleTable) { t.DNS.MaxParallel = 9 }), CannotClassify, CannotClassify, nil, nil},
		{"a stale time", list("a.example"), changed(func(t *agent.RuleTable) { t.DNS.MaxStale = new(agent.Duration) }), CannotClassify, CannotClassify, nil, nil},
		{"a refused address", list("a.example"), changed(func(t *agent.RuleTable) { t.DeniedResolved = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }), CannotClassify, CannotClassify, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			there, back := rowResult(t, "DNS", tc.a, tc.b), rowResult(t, "DNS", tc.b, tc.a)
			if there.Direction != tc.there || !slices.Equal(there.NewlyAllowed, tc.allows) {
				t.Errorf("the change: %+v, want %s %q", there, tc.there, tc.allows)
			}
			if back.Direction != tc.back || !slices.Equal(back.NewlyAllowed, tc.gives) {
				t.Errorf("its undo: %+v, want %s %q", back, tc.back, tc.gives)
			}
		})
	}
}

// The parts drawn lists are made of. The universe asks about each name, one beneath it and one beside them all.
var (
	lookupNames = []string{"example", "a.example", "b.a.example", "an-example", "*.example", "*.a.example", "*.b.a.example", "."}
	lookupTypes = []string{"A", "AAAA", "MX", "TYPE4711"}
)

func lookupUniverse() []asked {
	var out []asked
	for _, name := range []string{"example", "a.example", "b.a.example", "an-example", "fresh.example", "fresh.a.example", "x.fresh.example", "fresh.b.a.example", "example.fresh", "fresh", "."} {
		for _, typ := range append(slices.Clone(lookupTypes), "TXT") {
			number, _ := dnspolicy.Type(typ)
			out = append(out, asked{typ + " " + name, func(t *agent.RuleTable) int {
				if _, answered := t.DNSQueries.Match(name, number); answered {
					return 1
				}
				return 0
			}})
		}
	}
	return out
}

func lookupProperty(universe []asked) func(*testing.T, []byte) Direction {
	return func(t *testing.T, data []byte) Direction {
		p := (*picks)(&data)
		a, b := brokered(t, p.listed(lookupNames), p.listed(lookupTypes)), brokered(t, p.listed(lookupNames), p.listed(lookupTypes))
		return agrees(t, "DNS", a, b, universe).Direction
	}
}

// TestLookupListsNeverCallALooserTableNarrower holds the DNS family to dnspolicy.Match.
func TestLookupListsNeverCallALooserTableNarrower(t *testing.T) {
	randomPairs(t, lookupProperty(lookupUniverse()), Unchanged, Narrowed, Widened)
}

func FuzzLookupLists(f *testing.F) {
	f.Add([]byte{1, 16, 0, 1, 2, 0})
	property := lookupProperty(lookupUniverse())
	f.Fuzz(func(t *testing.T, data []byte) { property(t, data) })
}
