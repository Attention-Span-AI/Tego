// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import "github.com/attention-span-ai/tego/pkg/spec/agent"

// The HTTP family: which requests the forwarder sends to the declared model hosts. httppolicy.Policy.Match lets a
// request through when one entry of its host names its method, or names none, and holds its path at or beneath a prefix.
//
// So each method and prefix of an entry is a row of its own, and a row is within a table when that table has a row of
// the same host at the same prefix or above it that takes the method. Two rows never hold a third one together: the
// prefix itself is a path none of the longer ones hold, and there is always a method no entry names. A host without an
// entry is refused every request. With no list at all the forwarder sends every request, upgrades included, which no
// list allows: so the first entry of a list narrows, whatever it says, and the last one that goes widens.

// NoRequestList is what a table that lost its whole request list newly allows.
const NoRequestList = "Send any request to the declared model hosts, without a list of requests"

func requests(a, b *agent.RuleTable) Result {
	switch {
	case a.HTTP == nil && b.HTTP == nil:
		return Result{Direction: Unchanged}
	case b.HTTP == nil:
		return Result{Direction: Widened, NewlyAllowed: []string{NoRequestList}}
	case a.HTTP == nil:
		return Result{Direction: Narrowed}
	}
	x, y := requestRows(a), requestRows(b)
	before, after := newRequestIndex(x), newRequestIndex(y)
	var added, removed []string
	for _, r := range y {
		if !before.covers(r) {
			added = append(added, r.name())
		}
	}
	for _, r := range x {
		if !after.covers(r) {
			removed = append(removed, r.name())
		}
	}
	return order(added, removed)
}

// requestPlace is a host with its port, and a path prefix of it.
type requestPlace struct{ authority, prefix string }

// requestRow is the requests of one method beneath one place; a method of "" is every method.
type requestRow struct {
	requestPlace
	method string
}

func (r requestRow) name() string {
	if r.method == "" {
		return "Send requests of every method to " + r.authority + " under " + r.prefix
	}
	return "Send " + r.method + " requests to " + r.authority + " under " + r.prefix
}

func requestRows(t *agent.RuleTable) []requestRow {
	var out []requestRow
	for _, g := range t.HTTP.Grants() {
		methods := g.Methods
		if len(methods) == 0 {
			methods = []string{""}
		}
		for _, prefix := range g.Prefixes {
			for _, m := range methods {
				out = append(out, requestRow{requestPlace{g.Authority, prefix}, m})
			}
		}
	}
	return out
}

// requestIndex finds the methods a table takes at a place.
type requestIndex map[requestPlace]textSet

func newRequestIndex(rows []requestRow) requestIndex {
	x := requestIndex{}
	for _, r := range rows {
		if x[r.requestPlace] == nil {
			x[r.requestPlace] = textSet{}
		}
		x[r.requestPlace][r.method] = true
	}
	return x
}

func (x requestIndex) covers(r requestRow) bool {
	for prefix := range holders(r.prefix) {
		if methods := x[requestPlace{r.authority, prefix}]; methods.has(r.method) || methods[""] {
			return true
		}
	}
	return false
}
