// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"slices"

	"github.com/attention-span-ai/tego/pkg/policy/mcptool"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// The MCP family: which tools of each declared server the agent may call. The relay asks mcptool.Decide about every
// call, and that decision reads nothing of a tool but whether each list holds its name. So the names either table
// writes, and one name neither writes, stand for every tool there is.
//
// Only the lists are ordered. A server only one table has brings a program or a destination the agent may use, and one
// with a tools section in only one table goes behind the relay or comes out of it, which changes who connects to the
// server and what the process may do: those, and any other changed field, are CannotClassify.

// mcpTools orders the tool lists of the servers both tables declare.
func mcpTools(a, b *agent.RuleTable) Result {
	x, y := mcpServers(a), mcpServers(b)
	if len(x) != len(y) {
		return unknown()
	}
	var added, removed []string
	for i := range x {
		if !sameServer(x[i], y[i]) {
			return unknown()
		}
		if x[i].Tools != nil {
			more, less := toolChanges(x[i].Name, newToolLists(x[i].Tools), newToolLists(y[i].Tools))
			added, removed = append(added, more...), append(removed, less...)
		}
	}
	return order(added, removed)
}

func mcpServers(t *agent.RuleTable) []agent.MCPServer {
	if t.Contract == nil {
		return nil
	}
	return t.Contract.MCP
}

// sameServer reports whether two entries differ in the names of their tool lists at most.
func sameServer(x, y agent.MCPServer) bool {
	if (x.Tools == nil) != (y.Tools == nil) {
		return false
	}
	x.Tools, y.Tools = nil, nil
	return sameCompiled(x, y)
}

// toolChanges are the calls the lists y let through more than x, and those they let through less.
func toolChanges(server string, x, y toolLists) (more, less []string) {
	const notNamed = "" // no tool has this name (agent.validateMCPTools)
	names := setOf(slices.Concat(x.names, y.names, []string{notNamed}))
	for name := range names {
		what := "Call the tool " + name + " of the server " + server
		if name == notNamed {
			what = "Call every tool of the server " + server + " that no list names"
		}
		before, after := x.decide(name), y.decide(name)
		switch {
		case before == after:
		case !mcptool.Loosens(before, after):
			less = append(less, what)
		case before == mcptool.Ask:
			more = append(more, what+" without asking")
		case after == mcptool.Ask:
			more = append(more, what+" after asking (it was refused)")
		default:
			more = append(more, what)
		}
	}
	return more, less
}

// toolLists answers mcptool.Decide for the names of long lists: Decide reads the lists it is given for one name, so it
// is asked with lists that hold that name or nothing.
type toolLists struct {
	names            []string
	allow, deny, ask textSet
	allowList        bool
}

func newToolLists(t *agent.MCPTools) toolLists {
	return toolLists{names: slices.Concat(t.Allow, t.Deny, t.Ask), allow: setOf(t.Allow), deny: setOf(t.Deny), ask: setOf(t.Ask),
		allowList: t.Allow != nil}
}

func (l toolLists) decide(name string) string {
	only := func(s textSet) []string {
		if s.has(name) {
			return []string{name}
		}
		return []string{}
	}
	r := mcptool.Rules{Deny: only(l.deny), Ask: only(l.ask)}
	if l.allowList { // no allow list at all is not an empty one
		r.Allow = only(l.allow)
	}
	return mcptool.Contract(r, "", name).Decision
}
