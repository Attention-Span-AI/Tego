// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// This file finds the rows a comparison has to look at, so that a row of one table is not held against every row of the
// other. It finds and does not decide: a row it brings is put to fsCovers, execCovers or netCovers like any other.

// onStep is called for each row a lookup reads and for each place it asks that holds none. It is nil outside
// TestCompareWorkGrowsWithTheRows, which counts by it.
var onStep func()

func step() {
	if onStep != nil {
		onStep()
	}
}

// holders yields every place that holds p (within), each once: p itself, then from the nearest up. Whatever holds p
// begins it, so of two holders the longer lies within the shorter.
func holders(p string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		if !yield(p) {
			return
		}
		for i := len(p) - 1; i >= 0; i-- {
			if p[i] != '/' {
				continue
			}
			// The parent as it is written with its slash, "/" among them, and without.
			if i+1 < len(p) && !yield(p[:i+1]) {
				return
			}
			if i > 0 && p[i-1] != '/' && !yield(p[:i]) {
				return
			}
		}
	}
}

// indexBy groups the places of rows by key.
func indexBy[K comparable, T any](rows []T, key func(T) K) map[K][]int {
	m := make(map[K][]int, len(rows))
	for i, r := range rows {
		k := key(r)
		m[k] = append(m[k], i)
	}
	return m
}

// placesOf is the set of the places rows are at.
func placesOf(rows []agent.FSRule, place func(agent.FSRule) string) map[string]bool {
	m := make(map[string]bool, len(rows))
	for _, r := range rows {
		m[place(r)] = true
	}
	return m
}

// nestedIndex finds the row of a list that covers another row with no row of another list between the two
// (compareNested).
type nestedIndex struct {
	rows []agent.FSRule
	at   map[string][]int // by the path as written
	// written and resolved are the places of the other lists' rows, as written and as resolved.
	written, resolved map[string]bool
}

func newNestedIndex(rows, others []agent.FSRule) nestedIndex {
	asWritten := func(r agent.FSRule) string { return r.Path }
	return nestedIndex{rows: rows, at: indexBy(rows, asWritten), written: placesOf(others, asWritten), resolved: placesOf(others, fsPath)}
}

func (x nestedIndex) covers(y agent.FSRule) bool {
	for _, i := range x.at[y.Path] {
		step()
		if reflect.DeepEqual(x.rows[i], y) {
			return true
		}
	}
	// A row of another list lies between a row and y when it holds y and lies at or beneath that row's place. All
	// that hold y lie within one another, so only the nearest one has to be asked, by its length.
	written, resolved := nearestLength(x.written, y.Path), nearestLength(x.resolved, fsPath(y))
	for p := range holders(y.Path) {
		if written >= len(p) {
			return false // it lies between y and every row from here up
		}
		if len(x.at[p]) == 0 {
			step()
		}
		for _, i := range x.at[p] {
			step()
			if r := x.rows[i]; resolved < len(fsPath(r)) && fsCovers(r, y) {
				return true
			}
		}
	}
	return false
}

// nearestLength is the length of the nearest of places that holds p, -1 when none does.
func nearestLength(places map[string]bool, p string) int {
	if len(places) == 0 {
		return -1
	}
	for q := range holders(p) {
		step()
		if places[q] {
			return len(q)
		}
	}
	return -1
}

// programIndex finds the row of an allow list that covers another program row.
type programIndex struct {
	rows []agent.ExecRule
	at   map[string][]int // by the path as written
}

func newProgramIndex(rows []agent.ExecRule) programIndex {
	return programIndex{rows, indexBy(rows, func(r agent.ExecRule) string { return r.Path })}
}

func (x programIndex) covers(y agent.ExecRule) bool {
	for p := range holders(y.Path) {
		if len(x.at[p]) == 0 {
			step()
		}
		for _, i := range x.at[p] {
			step()
			if execCovers(x.rows[i], y) {
				return true
			}
		}
	}
	return false
}

// netKey holds facts two destination rows must share to cover one another. A key that leaves one out makes a lookup
// read more rows; netCovers still decides.
type netKey struct {
	host, proto, unixPath, unixResolved, runtime string
	port                                         int
	verdict                                      agent.Verdict
	expires                                      time.Time
	cidr                                         netip.Prefix
}

func netKeyOf(r agent.NetRule) netKey {
	k := netKey{host: r.Host, proto: r.Proto, unixPath: r.UnixPath, unixResolved: r.UnixResolved, runtime: r.Runtime,
		port: r.Port, verdict: r.Verdict, expires: r.ExpiresAt}
	if r.CIDR != nil {
		k.cidr = *r.CIDR
	}
	return k
}

// destinationKey leaves out the protocol: an inet row covers a tcp and a udp one.
func destinationKey(r agent.NetRule) netKey {
	k := netKeyOf(r)
	k.proto = ""
	return k
}

// rangeKey leaves out the place as well: ranges of one key can cover one another, and together.
func rangeKey(r agent.NetRule) netKey {
	k := destinationKey(r)
	k.host, k.cidr = "", netip.Prefix{}
	return k
}

func isRange(r agent.NetRule) bool { return r.CIDR != nil && r.CIDR.IsValid() }

// netIndex finds what covers a destination row among the rows of a list, all as netAuthority gives them.
type netIndex struct {
	rows []agent.NetRule  // the hosts and sockets
	at   map[netKey][]int // by destinationKey
	// ranges are the address ranges by rangeKey, one entry for each set of rows alike in all but their place.
	ranges map[netKey][]*rangeSet
}

// rangeSet is the addresses of the ranges that cover what row covers, but for the place.
type rangeSet struct {
	row      agent.NetRule
	prefixes []netip.Prefix
	// The ranges together make stretches of addresses, no two of them touching. ends are the stretches' last addresses,
	// starts is the stretch each range's first address lies in, and lengths are the ranges' prefix lengths, each once.
	ends    []netip.Addr
	starts  map[netip.Addr]int
	lengths []int
}

func newNetIndex(rows []agent.NetRule) netIndex {
	x := netIndex{ranges: map[netKey][]*rangeSet{}}
	for _, r := range rows {
		if isRange(r) {
			x.addRange(r)
		} else {
			x.rows = append(x.rows, r)
		}
	}
	x.at = indexBy(x.rows, destinationKey)
	for _, sets := range x.ranges {
		for _, s := range sets {
			s.join(sets)
		}
	}
	return x
}

func (x netIndex) addRange(r agent.NetRule) {
	k, prefix := rangeKey(r), r.CIDR.Masked()
	for _, s := range x.ranges[k] {
		step()
		if s.row.Proto == r.Proto && netCovers(s.row, placedAs(r, s.row)) {
			s.prefixes = append(s.prefixes, prefix)
			return
		}
	}
	x.ranges[k] = append(x.ranges[k], &rangeSet{row: r, prefixes: []netip.Prefix{prefix}})
}

// placedAs is r at the range of x. Asking whether x covers it asks whether all their other facts let a range of x
// stand for a part of r.
func placedAs(r, x agent.NetRule) agent.NetRule {
	r.CIDR = x.CIDR
	return r
}

// join makes the stretches of s from the ranges of every set that covers what s does.
func (s *rangeSet) join(sets []*rangeSet) {
	var all []netip.Prefix
	for _, o := range sets {
		step()
		if netCovers(o.row, placedAs(s.row, o.row)) {
			all = append(all, o.prefixes...)
		}
	}
	slices.SortFunc(all, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	s.starts = make(map[netip.Addr]int, len(all))
	for _, p := range all {
		first, last := p.Addr(), lastAddress(p)
		n := len(s.ends) - 1
		// Next of the last address there is, of either family, is no address and equals none.
		if n >= 0 && (first.Compare(s.ends[n]) <= 0 || first == s.ends[n].Next()) {
			if last.Compare(s.ends[n]) > 0 {
				s.ends[n] = last
			}
		} else {
			s.ends = append(s.ends, last)
			n++
		}
		s.starts[first] = n
		if !slices.Contains(s.lengths, p.Bits()) { // 129 of them at most
			s.lengths = append(s.lengths, p.Bits())
		}
	}
}

// holds reports whether the ranges of s, one alone or several together, hold every address of p.
func (s *rangeSet) holds(p netip.Prefix) bool {
	// The range that holds p's first address starts at that address, or is wider than p and starts where p would if
	// it were as wide.
	last := lastAddress(p)
	from := func(first netip.Addr) bool {
		step()
		n, starts := s.starts[first]
		return starts && s.ends[n].Compare(last) >= 0
	}
	return from(p.Addr()) || slices.ContainsFunc(s.lengths, func(bits int) bool {
		return bits < p.Bits() && from(netip.PrefixFrom(p.Addr(), bits).Masked().Addr())
	})
}

// lastAddress is the last address of a masked range.
func lastAddress(p netip.Prefix) netip.Addr {
	fill := func(b []byte) {
		for i := p.Bits(); i < len(b)*8; i++ {
			b[i/8] |= 1 << (7 - i%8)
		}
	}
	if p.Addr().Is4() {
		b := p.Addr().As4()
		fill(b[:])
		return netip.AddrFrom4(b)
	}
	b := p.Addr().As16()
	fill(b[:])
	return netip.AddrFrom16(b)
}

func (x netIndex) covers(y agent.NetRule) bool {
	if isRange(y) {
		return slices.ContainsFunc(x.ranges[rangeKey(y)], func(s *rangeSet) bool {
			step()
			return netCovers(s.row, placedAs(y, s.row)) && s.holds(y.CIDR.Masked())
		})
	}
	found := x.at[destinationKey(y)]
	if len(found) == 0 {
		step()
	}
	return slices.ContainsFunc(found, func(i int) bool {
		step()
		return netCovers(x.rows[i], y)
	})
}

// textSet is a list of texts asked for its members.
type textSet map[string]bool

func setOf(list []string) textSet {
	s := make(textSet, len(list))
	for _, v := range list {
		s[v] = true
	}
	return s
}

func (s textSet) has(v string) bool {
	step()
	return s[v]
}
