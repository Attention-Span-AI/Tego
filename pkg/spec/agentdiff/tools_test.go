// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/mcptool"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// served is a table with the servers.
func served(servers ...agent.MCPServer) *agent.RuleTable {
	t := table()
	t.Contract.MCP = servers
	return t
}

func github(tools *agent.MCPTools) agent.MCPServer {
	return agent.MCPServer{Name: "github", Command: []string{"gh-mcp"}, Tools: tools}
}

func TestToolListsAreOrderedByWhatTheRelayDecides(t *testing.T) {
	lists := func(allow, ask, deny []string) *agent.RuleTable {
		return served(github(&agent.MCPTools{Allow: allow, Ask: ask, Deny: deny}))
	}
	get, both := []string{"get_issue"}, []string{"get_issue", "delete_repo"}
	del := []string{"delete_repo"}
	docs := agent.MCPServer{Name: "docs", URL: "https://docs.example/mcp", Tools: &agent.MCPTools{}}
	for _, tc := range []struct {
		name        string
		a, b        *agent.RuleTable
		there, back Direction
		// allows is what the change lets through more, gives what its undo does.
		allows, gives []string
	}{
		{"the same lists in another order", lists(both, nil, nil), lists([]string{"delete_repo", "get_issue"}, nil, nil), Unchanged, Unchanged, nil, nil},
		{"a tool leaves the allow list", lists(both, nil, nil), lists(get, nil, nil), Narrowed, Widened, nil, []string{"Call the tool delete_repo of the server github"}},
		{"the last tool leaves the allow list", lists(get, nil, nil), lists([]string{}, nil, nil), Narrowed, Widened, nil, []string{"Call the tool get_issue of the server github"}},
		{"a tool is refused", lists(nil, nil, nil), lists(nil, nil, del), Narrowed, Widened, nil, []string{"Call the tool delete_repo of the server github"}},
		{"a tool is asked about", lists(nil, nil, nil), lists(nil, del, nil), Narrowed, Widened, nil, []string{"Call the tool delete_repo of the server github without asking"}},
		{"a question made a refusal", lists(nil, del, nil), lists(nil, nil, del), Narrowed, Widened, nil, []string{"Call the tool delete_repo of the server github after asking (it was refused)"}},
		{"the first allow list", lists(nil, nil, nil), lists(get, nil, nil), Narrowed, Widened, nil, []string{"Call every tool of the server github that no list names"}},
		{"an allow list in place of a refusal", lists(nil, nil, del), lists(get, nil, nil), Narrowed, Widened, nil, []string{"Call every tool of the server github that no list names"}},
		// The relay asks about a tool on the ask list whether or not the allow list names it.
		{"a question beside an allow list", lists(get, nil, nil), lists(get, del, nil), Widened, Narrowed, []string{"Call the tool delete_repo of the server github after asking (it was refused)"}, nil},
		{"a refusal the allow list made already", lists(get, nil, nil), lists(get, nil, del), Unchanged, Unchanged, nil, nil},
		{"one tool for another", lists(get, nil, nil), lists(del, nil, nil), Widened, Widened, []string{"Call the tool delete_repo of the server github"}, []string{"Call the tool get_issue of the server github"}},
		{"two servers, each changed the other way", served(github(&agent.MCPTools{Deny: del}), docs), served(github(&agent.MCPTools{}), agent.MCPServer{Name: "docs", URL: docs.URL, Tools: &agent.MCPTools{Deny: get}}),
			Widened, Widened, []string{"Call the tool delete_repo of the server github"}, []string{"Call the tool get_issue of the server docs"}},
		{"a server that joins the relay", served(github(nil)), served(github(&agent.MCPTools{Deny: del})), CannotClassify, CannotClassify, nil, nil},
		{"a server only one table has", served(github(&agent.MCPTools{})), served(github(&agent.MCPTools{}), docs), CannotClassify, CannotClassify, nil, nil},
		{"a server with another command", served(github(&agent.MCPTools{Allow: both})), served(agent.MCPServer{Name: "github", Command: []string{"gh-mcp", "--all"}, Tools: &agent.MCPTools{Allow: get}}), CannotClassify, CannotClassify, nil, nil},
		{"a server with another address", served(docs), served(agent.MCPServer{Name: "docs", URL: "https://docs.example/other", Tools: &agent.MCPTools{Deny: del}}), CannotClassify, CannotClassify, nil, nil},
		{"a server under another name", served(docs), served(agent.MCPServer{Name: "pages", URL: docs.URL, Tools: &agent.MCPTools{}}), CannotClassify, CannotClassify, nil, nil},
		{"a business rule gone", served(agent.MCPServer{Name: "docs", URL: docs.URL, Tools: &agent.MCPTools{}, BusinessRules: &agent.BusinessRules{}}), served(docs), CannotClassify, CannotClassify, nil, nil},
		{"no contract", &agent.RuleTable{}, served(docs), CannotClassify, CannotClassify, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			there, back := rowResult(t, "MCP", tc.a, tc.b), rowResult(t, "MCP", tc.b, tc.a)
			if there.Direction != tc.there || !slices.Equal(there.NewlyAllowed, tc.allows) {
				t.Errorf("the change: %+v, want %s %q", there, tc.there, tc.allows)
			}
			if back.Direction != tc.back || !slices.Equal(back.NewlyAllowed, tc.gives) {
				t.Errorf("its undo: %+v, want %s %q", back, tc.back, tc.gives)
			}
			if swapped := tc.there == Widened && tc.back == Widened; there.Swapped != swapped || back.Swapped != swapped {
				t.Errorf("swapped %v and %v, want %v", there.Swapped, back.Swapped, swapped)
			}
		})
	}
}

// toolNames are the tools the drawn lists name; toolUniverse asks about them and about one that no list names.
var toolNames = []string{"get", "put", "delete", "list"}

func toolUniverse() []asked {
	rank := map[string]int{mcptool.Deny: 0, mcptool.Ask: 1, mcptool.Allow: 2}
	var out []asked
	for i, server := range []string{"one", "two"} {
		for _, tool := range append(slices.Clone(toolNames), "fresh") {
			out = append(out, asked{server + "/" + tool, func(t *agent.RuleTable) int {
				l := t.Contract.MCP[i].Tools
				if l == nil {
					return rank[mcptool.Allow]
				}
				return rank[mcptool.Decide(mcptool.Rules{Allow: l.Allow, Deny: l.Deny, Ask: l.Ask}, "", server, tool).Decision]
			}})
		}
	}
	return out
}

// drawTools is a pair of tables of two servers; a list may name a tool another list names too.
func drawTools(p *picks) (a, b *agent.RuleTable) {
	lists := func() *agent.MCPTools {
		if p.n(24) == 0 {
			return nil
		}
		return &agent.MCPTools{Allow: p.listed(toolNames), Deny: p.listed(toolNames), Ask: p.listed(toolNames)}
	}
	first, second := lists(), lists()
	a = served(agent.MCPServer{Name: "one", Tools: first}, agent.MCPServer{Name: "two", Tools: second})
	switch p.n(4) {
	case 0: // both servers drawn again
		b = served(agent.MCPServer{Name: "one", Tools: lists()}, agent.MCPServer{Name: "two", Tools: lists()})
	default: // one list of one server drawn again
		next := *a.Contract
		next.MCP = slices.Clone(next.MCP)
		if s := &next.MCP[p.n(2)]; s.Tools != nil {
			l := *s.Tools
			*[]*[]string{&l.Allow, &l.Deny, &l.Ask}[p.n(3)] = p.listed(toolNames)
			s.Tools = &l
		}
		b = &agent.RuleTable{Contract: &next}
	}
	return a, b
}

func toolProperty(universe []asked) func(*testing.T, []byte) Direction {
	return func(t *testing.T, data []byte) Direction {
		a, b := drawTools((*picks)(&data))
		return agrees(t, "MCP", a, b, universe).Direction
	}
}

// TestToolListsNeverCallALooserTableNarrower holds the MCP family to mcptool.Decide over every tool the drawn lists
// name and one they do not.
func TestToolListsNeverCallALooserTableNarrower(t *testing.T) {
	randomPairs(t, toolProperty(toolUniverse()), Unchanged, Narrowed, Widened, CannotClassify)
}

func FuzzToolLists(f *testing.F) {
	f.Add([]byte{1, 1, 3, 1, 4, 1, 8, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1})
	property := toolProperty(toolUniverse())
	f.Fuzz(func(t *testing.T, data []byte) { property(t, data) })
}
