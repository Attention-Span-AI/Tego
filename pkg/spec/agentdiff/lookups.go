// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"strings"

	"github.com/attention-span-ai/tego/pkg/policy/dnspolicy"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// The DNS family: which names the broker looks up for the agent. dnspolicy.Policy.Match answers a query whose record
// type the policy lists and whose name it lists, or lists a name above with "*.". So a policy is names times types,
// and one is within another when it lets nothing through or both its parts are within the other's.
//
// Only the two lists are ordered, and only between two brokers alike in everything else: another mode changes who asks
// the resolvers and what the agent may connect to, and the cache, the stale time, the number of queries at once and the
// refused addresses each act on more than which query is answered.

func lookups(a, b *agent.RuleTable) Result {
	if !sameCompiled(withoutLookups(a.DNS), withoutLookups(b.DNS)) || !sameCompiled(a.DeniedResolved, b.DeniedResolved) {
		return unknown()
	}
	if a.DNSQueries == nil || b.DNSQueries == nil {
		if sameCompiled(a.DNS, b.DNS) && a.DNSQueries == b.DNSQueries {
			return Result{Direction: Unchanged}
		}
		return unknown()
	}
	x, y := newLookupList(a.DNSQueries), newLookupList(b.DNSQueries)
	return order(y.beyond(x), x.beyond(y))
}

// withoutLookups is p without what DNSQueries was compiled from.
func withoutLookups(p agent.DNSPolicy) agent.DNSPolicy {
	p.Allow, p.Types = nil, nil
	return p
}

// lookupList is what one policy answers: names, those beneath the names above, or every name, of the types.
type lookupList struct {
	dnspolicy.Grant
	names, beneath, types textSet
}

func newLookupList(p *dnspolicy.Policy) lookupList {
	g := p.Grant()
	return lookupList{Grant: g, names: setOf(g.Names), beneath: setOf(g.Beneath), types: setOf(g.Types)}
}

// beyond are the names and the types x answers and y does not.
func (x lookupList) beyond(y lookupList) []string {
	if len(x.Types) == 0 || !x.Every && len(x.Names)+len(x.Beneath) == 0 {
		return nil
	}
	var out []string
	if x.Every && !y.Every {
		out = append(out, "Look up every name")
	}
	for _, name := range x.Names {
		if !y.Every && !y.names.has(name) && !y.holdsAbove(name) {
			out = append(out, "Look up the name "+name)
		}
	}
	for _, name := range x.Beneath {
		if !y.Every && !y.beneath.has(name) && !y.holdsAbove(name) {
			out = append(out, "Look up any name beneath "+name)
		}
	}
	for _, t := range x.Types {
		if !y.types.has(t) {
			out = append(out, "Look up records of the type "+t)
		}
	}
	return out
}

// holdsAbove reports whether x answers every name beneath one that name itself is beneath.
func (x lookupList) holdsAbove(name string) bool {
	for _, above, found := strings.Cut(name, "."); found; _, above, found = strings.Cut(above, ".") {
		if x.beneath.has(above) {
			return true
		}
	}
	return false
}
