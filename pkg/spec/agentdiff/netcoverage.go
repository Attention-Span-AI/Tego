// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

func canonicalIPs(in []netip.Addr) []netip.Addr {
	out := slices.Clone(in)
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// netList is a list of destination rows: as the table has them, for their names, and as netAuthority gives them, for
// the comparison.
type netList struct {
	declared, rows []agent.NetRule
}

func newNetList(in []agent.NetRule) netList {
	l := netList{declared: in, rows: make([]agent.NetRule, len(in))}
	for i, r := range in {
		l.rows[i] = netAuthority(r)
	}
	return l
}

// missingFrom is row i, which other does not cover, as a person is told of it: only its TCP or its UDP half where the
// row allows both and other allows one. An entry whose place a server's url takes is such a row: the url's own rule is
// TCP alone.
func (l netList) missingFrom(other netIndex, i int) agent.NetRule {
	r, declared := l.rows[i], l.declared[i]
	if r.Proto != agent.ProtoInet {
		return declared
	}
	r.Proto = agent.ProtoTCP
	tcp := other.covers(r)
	r.Proto = agent.ProtoUDP
	udp := other.covers(r)
	if tcp != udp {
		declared.Raw, declared.Proto = "", agent.ProtoTCP
		if tcp {
			declared.Proto = agent.ProtoUDP
		}
	}
	return declared
}

// compareNetwork orders two lists. name says row i of a list, which the other list does not cover.
func compareNetwork(a, b netList, name func(l netList, i int, other netIndex) string) Result {
	var added, removed []string
	before, after := newNetIndex(a.rows), newNetIndex(b.rows)
	for i, r := range b.rows {
		if !before.covers(r) {
			added = append(added, name(b, i, before))
		}
	}
	for i, r := range a.rows {
		if !after.covers(r) {
			removed = append(removed, name(a, i, after))
		}
	}
	return order(added, removed)
}

// netRuntimeChanged reports whether a row of a and a row of b are one destination with other runtime facts.
// Resolved-address guarantees and runtime expiry affect authority. They are not ordered as destination declarations:
// their supported scope is compared separately, and these facts require review.
func netRuntimeChanged(a, b []agent.NetRule) bool {
	scopeOf := func(r agent.NetRule) agent.NetRule {
		r.ExpiresAt, r.IPs, r.Denied, r.PublicAnswer = time.Time{}, nil, nil, false
		return r
	}
	// destination is one scope: the first row of a that has it, and whether a has others with it that differ.
	type destination struct {
		scope, first agent.NetRule
		differ       bool
	}
	destinations := map[netKey][]*destination{}
	find := func(scope agent.NetRule) *destination {
		found := destinations[netKeyOf(scope)]
		for _, d := range found {
			step()
			if reflect.DeepEqual(d.scope, scope) {
				return d
			}
		}
		if len(found) == 0 {
			step()
		}
		return nil
	}
	for _, r := range a {
		scope := scopeOf(r)
		if d := find(scope); d != nil {
			d.differ = d.differ || !reflect.DeepEqual(d.first, r)
			continue
		}
		k := netKeyOf(scope)
		destinations[k] = append(destinations[k], &destination{scope: scope, first: r})
	}
	return slices.ContainsFunc(b, func(r agent.NetRule) bool {
		d := find(scopeOf(r))
		return d != nil && (d.differ || !reflect.DeepEqual(d.first, r))
	})
}
