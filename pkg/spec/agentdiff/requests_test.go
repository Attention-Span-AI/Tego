// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/httppolicy"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// sending is a table whose request list has the entries.
func sending(tb testing.TB, entries ...httppolicy.Rule) *agent.RuleTable {
	tb.Helper()
	t := table()
	var err error
	if t.HTTP, err = httppolicy.Compile(entries); err != nil {
		tb.Fatal(err)
	}
	return t
}

func to(host string, prefixes []string, methods ...string) httppolicy.Rule {
	return httppolicy.Rule{Host: host, Port: 443, Allow: prefixes, Methods: methods}
}

func TestRequestListsAreOrderedByWhatTheForwarderSends(t *testing.T) {
	v1, files := []string{"/v1"}, []string{"/v1/files"}
	list := func(entries ...httppolicy.Rule) *agent.RuleTable { return sending(t, entries...) }
	for _, tc := range []struct {
		name          string
		a, b          *agent.RuleTable
		there, back   Direction
		allows, gives []string
	}{
		{"no list on either side", table(), table(), Unchanged, Unchanged, nil, nil},
		{"the same entries in another order", list(to("a", v1, "GET"), to("b", v1)), list(to("b", v1), to("a", v1, "GET")), Unchanged, Unchanged, nil, nil},
		{"one entry written as two", list(to("a", v1, "GET", "PUT")), list(to("a", v1, "GET"), to("a", []string{"/v1/"}, "PUT")), Unchanged, Unchanged, nil, nil},
		{"the first list", table(), list(to("a", []string{"/"})), Narrowed, Widened, nil, []string{NoRequestList}},
		{"the first list, of nothing", table(), list(), Narrowed, Widened, nil, []string{NoRequestList}},
		{"a longer prefix", list(to("a", v1, "GET")), list(to("a", files, "GET")), Narrowed, Widened, nil, []string{"Send GET requests to a:443 under /v1"}},
		{"a prefix whose text begins another", list(to("a", v1, "GET")), list(to("a", []string{"/v10"}, "GET")), Widened, Widened,
			[]string{"Send GET requests to a:443 under /v10"}, []string{"Send GET requests to a:443 under /v1"}},
		{"the root made a prefix", list(to("a", []string{"/"}, "GET")), list(to("a", v1, "GET")), Narrowed, Widened, nil, []string{"Send GET requests to a:443 under /"}},
		{"a shorter prefix in place of two longer ones", list(to("a", []string{"/v1/a", "/v1/b"}, "GET")), list(to("a", v1, "GET")), Widened, Narrowed, []string{"Send GET requests to a:443 under /v1"}, nil},
		{"a method gone", list(to("a", v1, "GET", "PUT")), list(to("a", v1, "GET")), Narrowed, Widened, nil, []string{"Send PUT requests to a:443 under /v1"}},
		{"a method in another case", list(to("a", v1, "GET")), list(to("a", v1, "get")), Widened, Widened, []string{"Send get requests to a:443 under /v1"}, []string{"Send GET requests to a:443 under /v1"}},
		{"every method made one", list(to("a", v1)), list(to("a", v1, "GET")), Narrowed, Widened, nil, []string{"Send requests of every method to a:443 under /v1"}},
		{"a method the longer prefix keeps", list(to("a", v1, "GET"), to("a", files, "PUT")), list(to("a", v1, "GET", "PUT")), Widened, Narrowed, []string{"Send PUT requests to a:443 under /v1"}, nil},
		{"an entry beneath one of every method", list(to("a", v1)), list(to("a", v1), to("a", files, "PUT")), Unchanged, Unchanged, nil, nil},
		{"the paths of a host gone", list(to("a", v1), to("b", v1)), list(to("a", v1), to("b", nil)), Narrowed, Widened, nil, []string{"Send requests of every method to b:443 under /v1"}},
		{"the first entry of a host", list(to("a", v1)), list(to("a", v1), to("b", v1, "GET")), Widened, Narrowed, []string{"Send GET requests to b:443 under /v1"}, nil},
		{"another port", list(httppolicy.Rule{Host: "a", Port: 8443, Allow: v1}), list(to("a", v1)), Widened, Widened,
			[]string{"Send requests of every method to a:443 under /v1"}, []string{"Send requests of every method to a:8443 under /v1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			there, back := rowResult(t, "HTTP", tc.a, tc.b), rowResult(t, "HTTP", tc.b, tc.a)
			if there.Direction != tc.there || !slices.Equal(there.NewlyAllowed, tc.allows) {
				t.Errorf("the change: %+v, want %s %q", there, tc.there, tc.allows)
			}
			if back.Direction != tc.back || !slices.Equal(back.NewlyAllowed, tc.gives) {
				t.Errorf("its undo: %+v, want %s %q", back, tc.back, tc.gives)
			}
		})
	}
}

// The parts drawn entries are made of. The universe asks about every prefix as a path, a path beneath each and beside
// one, and a method, a host and a path no entry has.
var (
	requestHosts    = []string{"a", "b"}
	requestMethods  = []string{"GET", "PUT", "get"}
	requestPrefixes = []string{"/", "/v1", "/v1/", "/v1/files", "/v1/files/x", "/v10", "/caf%C3%A9"}
)

func requestUniverse() []asked {
	ask := func(method, host, path string) asked {
		authority := httppolicy.Authority(host, 443)
		return asked{method + " " + host + path, func(t *agent.RuleTable) int {
			if t.HTTP == nil {
				return 1
			}
			if _, allowed, _ := t.HTTP.Match(authority, method, path); allowed {
				return 1
			}
			return 0
		}}
	}
	out := []asked{ask("GET", "fresh", "/v1")}
	for _, host := range requestHosts {
		for _, method := range append(slices.Clone(requestMethods), "FRESH") {
			for _, path := range []string{"/", "/fresh", "/v1", "/v1/fresh", "/v1/files", "/v1/files/fresh", "/v1/files/x/fresh", "/v10", "/caf%c3%a9"} {
				out = append(out, ask(method, host, path))
			}
		}
	}
	return out
}

func drawRequests(t *testing.T, p *picks) *agent.RuleTable {
	if p.n(16) == 0 {
		return table()
	}
	entries := make([]httppolicy.Rule, p.n(4))
	for i := range entries {
		entries[i] = to(requestHosts[p.n(2)], p.some(requestPrefixes), p.listed(requestMethods)...)
	}
	return sending(t, entries...)
}

func requestProperty(universe []asked) func(*testing.T, []byte) Direction {
	return func(t *testing.T, data []byte) Direction {
		p := (*picks)(&data)
		return agrees(t, "HTTP", drawRequests(t, p), drawRequests(t, p), universe).Direction
	}
}

// TestRequestListsNeverCallALooserTableNarrower holds the HTTP family to httppolicy.Match.
func TestRequestListsNeverCallALooserTableNarrower(t *testing.T) {
	randomPairs(t, requestProperty(requestUniverse()), Unchanged, Narrowed, Widened)
}

func FuzzRequestLists(f *testing.F) {
	f.Add([]byte{1, 1, 0, 2, 1, 1, 1, 1, 0, 8, 1, 1})
	property := requestProperty(requestUniverse())
	f.Fuzz(func(t *testing.T, data []byte) { property(t, data) })
}
