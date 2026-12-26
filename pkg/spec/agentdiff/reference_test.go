// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// This file is the comparison written without the index: every row of one table against every row of the other. It is
// what TestTheIndexGivesTheAnswerOfEveryPair holds the package to, so it stays plain and slow and shares only the
// functions that decide about one or two rows. Each scan* function is the family function of the same name.

func scanBetween(others []agent.FSRule, x, y agent.FSRule) bool {
	return slices.ContainsFunc(others, func(o agent.FSRule) bool {
		return within(o.Path, x.Path) && within(y.Path, o.Path) || within(fsPath(o), fsPath(x)) && within(fsPath(y), fsPath(o))
	})
}

// scanOrder orders two lists by a question asked of each row and the whole other list.
func scanOrder[T any](a, b []T, coveredByA, coveredByB func(T) bool, name func(T) string) Result {
	var added, removed []string
	for _, r := range b {
		if !coveredByA(r) {
			added = append(added, name(r))
		}
	}
	for _, r := range a {
		if !coveredByB(r) {
			removed = append(removed, name(r))
		}
	}
	return order(added, removed)
}

func scanNested(a, b, aOthers, bOthers []agent.FSRule, name func(agent.FSRule) string) Result {
	covered := func(by, others []agent.FSRule) func(agent.FSRule) bool {
		return func(y agent.FSRule) bool {
			return slices.ContainsFunc(by, func(x agent.FSRule) bool {
				return reflect.DeepEqual(x, y) || fsCovers(x, y) && !scanBetween(others, x, y)
			})
		}
	}
	return scanOrder(a, b, covered(a, bOthers), covered(b, aOthers), name)
}

func scanFilesystem(a, b *agent.RuleTable) Result {
	split := func(t *agent.RuleTable) (grants, refusals, rest []agent.FSRule) {
		for _, r := range t.FS {
			switch r = fsAuthority(r); {
			case reflect.DeepEqual(r, agent.FSRule{Path: "/", Resolved: "/", Kind: agent.FSImplicit}):
			case r.Kind == agent.FSWrite:
				grants = append(grants, r)
			case r.Kind == agent.FSDenyRead:
				refusals = append(refusals, r)
			default:
				rest = append(rest, r)
			}
		}
		return
	}
	ag, ad, ar := split(a)
	bg, bd, br := split(b)
	if !reflect.DeepEqual(ar, br) {
		return unknown()
	}
	refusals, ok := scanRefusals(ad, bd, ag, bg)
	if !ok {
		return unknown()
	}
	return merge(scanNested(ag, bg, otherRows(a, false), otherRows(b, false), func(r agent.FSRule) string { return "Write " + fsPath(r) }), refusals)
}

func scanFSApprovals(a, b *agent.RuleTable) Result {
	clean := func(in []agent.FSRule) (out []agent.FSRule) {
		for _, r := range in {
			out = append(out, fsAuthority(r))
		}
		return out
	}
	return scanNested(clean(a.FSAsk), clean(b.FSAsk), otherRows(a, true), otherRows(b, true), func(r agent.FSRule) string { return "Ask to write " + fsPath(r) })
}

func scanNearestAbove(p string, refusals map[string][]agent.FSRule, grants []agent.FSRule) (level strictness, grant bool) {
	best := -1
	for q, rows := range refusals {
		if q != p && within(p, q) && len(q) > best {
			best, level, grant = len(q), levelOf(rows), false
		}
	}
	for _, g := range grants {
		if q := fsPath(g); q != p && within(p, q) && len(q) > best {
			best, level, grant = len(q), 0, true
		}
	}
	return
}

func scanRefusals(a, b, ag, bg []agent.FSRule) (Result, bool) {
	am, bm := byPath(a), byPath(b)
	var tight, loose []string
	paths := map[string]bool{}
	for p := range am {
		paths[p] = true
	}
	for p := range bm {
		paths[p] = true
	}
	for p := range paths {
		la, lb := levelOf(am[p]), levelOf(bm[p])
		if la == lb {
			if la != 0 && !reflect.DeepEqual(am[p], bm[p]) {
				return Result{}, false
			}
			continue
		}
		for _, g := range append(slices.Clone(ag), bg...) {
			if fsPath(g) == p {
				return Result{}, false
			}
		}
		if lb > la {
			if above, grant := scanNearestAbove(p, am, ag); la == 0 && !grant && above > lb {
				return Result{}, false
			}
			tight = append(tight, p)
			continue
		}
		if lb == 0 {
			if above, grant := scanNearestAbove(p, bm, bg); !grant && above >= la {
				continue
			}
		}
		switch {
		case la == 1:
			loose = append(loose, "Read "+p+" without asking")
		case lb == 1:
			loose = append(loose, "Read "+p+" after asking (it was refused)")
		default:
			loose = append(loose, "Read "+p+" (it was refused)")
		}
	}
	return order(loose, tight), true
}

func scanNetCovers(x, y agent.NetRule) bool {
	x, y = netAuthority(x), netAuthority(y)
	if reflect.DeepEqual(x, y) {
		return true
	}
	if x.Port != y.Port || x.Verdict != y.Verdict || x.Proto != y.Proto && (x.Proto != agent.ProtoInet || y.Proto != agent.ProtoTCP && y.Proto != agent.ProtoUDP) {
		return false
	}
	x.Proto = y.Proto
	if reflect.DeepEqual(x, y) {
		return true
	}
	if x.CIDR != nil && y.CIDR != nil {
		xc, yc := *x.CIDR, *y.CIDR
		x.CIDR, y.CIDR = nil, nil
		x.Host, y.Host = "", ""
		return reflect.DeepEqual(x, y) && xc.Bits() <= yc.Bits() && xc.Contains(yc.Addr())
	}
	return false
}

func scanNetCovered(target agent.NetRule, old []agent.NetRule) bool {
	if slices.ContainsFunc(old, func(r agent.NetRule) bool { return scanNetCovers(r, target) }) {
		return true
	}
	if target.CIDR == nil {
		return false
	}
	var prefixes []netip.Prefix
	for _, r := range old {
		if r.CIDR == nil {
			continue
		}
		fragment := target
		fragment.CIDR = r.CIDR
		if scanNetCovers(r, fragment) {
			prefixes = append(prefixes, r.CIDR.Masked())
		}
	}
	return scanPrefixCovered(target.CIDR.Masked(), prefixes)
}

// scanPrefixCovered halves the target until one old range holds each part, or a part holds none.
func scanPrefixCovered(target netip.Prefix, old []netip.Prefix) bool {
	hasFragment := false
	for _, p := range old {
		if p.Bits() <= target.Bits() && p.Contains(target.Addr()) {
			return true
		}
		hasFragment = hasFragment || target.Contains(p.Addr())
	}
	if !hasFragment || target.Bits() >= target.Addr().BitLen() {
		return false
	}
	bits := target.Bits()
	addr := target.Addr()
	var high netip.Addr
	if addr.Is4() {
		v := addr.As4()
		v[bits/8] |= 1 << (7 - bits%8)
		high = netip.AddrFrom4(v)
	} else {
		v := addr.As16()
		v[bits/8] |= 1 << (7 - bits%8)
		high = netip.AddrFrom16(v)
	}
	return scanPrefixCovered(netip.PrefixFrom(addr, bits+1), old) && scanPrefixCovered(netip.PrefixFrom(high, bits+1), old)
}

func scanNetRuntimeChanged(a, b []agent.NetRule) bool {
	for _, x := range a {
		for _, y := range b {
			xx, yy := netAuthority(x), netAuthority(y)
			if reflect.DeepEqual(xx, yy) {
				continue
			}
			xx.ExpiresAt, yy.ExpiresAt = time.Time{}, time.Time{}
			xx.IPs, yy.IPs, xx.Denied, yy.Denied = nil, nil, nil, nil
			xx.PublicAnswer, yy.PublicAnswer = false, false
			if reflect.DeepEqual(xx, yy) {
				return true
			}
		}
	}
	return false
}

func scanNetwork(a, b []agent.NetRule, name func(agent.NetRule) string) Result {
	covered := func(by []agent.NetRule) func(agent.NetRule) bool {
		return func(r agent.NetRule) bool { return scanNetCovered(r, by) }
	}
	return scanOrder(a, b, covered(a), covered(b), name)
}

// scanMissingFrom is r, or the one half of it that no row of other holds.
func scanMissingFrom(other []agent.NetRule, r agent.NetRule) agent.NetRule {
	if r.Proto != agent.ProtoInet {
		return r
	}
	var missing []agent.NetRule
	for _, proto := range []string{agent.ProtoTCP, agent.ProtoUDP} {
		half := r
		half.Proto, half.Raw = proto, ""
		if !scanNetCovered(half, other) {
			missing = append(missing, half)
		}
	}
	if len(missing) == 1 {
		return missing[0]
	}
	return r
}

func scanDestinations(a, b *agent.RuleTable) Result {
	if scanNetRuntimeChanged(a.Net, b.Net) {
		return unknown()
	}
	names := func(rows, other []agent.NetRule) []string {
		var out []string
		for _, r := range rows {
			if !scanNetCovered(r, other) {
				out = append(out, "Connect to "+netName(scanMissingFrom(other, r)))
			}
		}
		return out
	}
	return order(names(b.Net, a.Net), names(a.Net, b.Net))
}

func scanNetApprovals(a, b *agent.RuleTable) Result {
	if scanNetRuntimeChanged(a.NetAsk, b.NetAsk) {
		return unknown()
	}
	candidates := func(t *agent.RuleTable) []agent.NetRule {
		var out []agent.NetRule
		for _, r := range t.NetAsk {
			allow := r
			allow.Verdict = agent.VerdictAllow
			if !scanNetCovered(allow, t.Net) {
				out = append(out, r)
			}
		}
		return out
	}
	return scanNetwork(candidates(a), candidates(b), func(r agent.NetRule) string { return "Ask to connect to " + netName(r) })
}

func scanExecCovers(x, y agent.ExecRule) bool {
	if reflect.DeepEqual(x, y) {
		return true
	}
	xp, yp, xr, yr, dir, childDir := x.Path, y.Path, x.Resolved, y.Resolved, x.IsDir, y.IsDir
	if y.ByName && (!x.ByName || x.Basename != y.Basename) {
		return false
	}
	x.Path, y.Path, x.Resolved, y.Resolved, x.IsDir, y.IsDir = "", "", "", "", false, false
	x.Basename, y.Basename, x.ByName, y.ByName = "", "", false, false
	return reflect.DeepEqual(x, y) && (dir && within(yp, xp) && within(yr, xr) || !childDir && xp == yp && xr == yr)
}

// scanPrograms orders the program rows of two tables that both have an allow list.
func scanPrograms(a, b *agent.RuleTable) Result {
	clean := func(in []agent.ExecRule) []agent.ExecRule {
		out := slices.Clone(in)
		for i := range out {
			out[i].Raw, out[i].Pos, out[i].Source, out[i].Derived, out[i].Script = "", agent.Pos{}, "", nil, nil
		}
		return out
	}
	covered := func(by []agent.ExecRule) func(agent.ExecRule) bool {
		return func(r agent.ExecRule) bool {
			return slices.ContainsFunc(by, func(x agent.ExecRule) bool { return scanExecCovers(x, r) })
		}
	}
	ag, bg := clean(a.Exec), clean(b.Exec)
	return scanOrder(ag, bg, covered(ag), covered(bg), func(r agent.ExecRule) string { return "Run " + r.Path })
}

func scanSets(a, b []string, prefix string) Result {
	in := func(s []string) func(string) bool { return func(v string) bool { return slices.Contains(s, v) } }
	return scanOrder(a, b, in(a), in(b), func(v string) string { return prefix + v })
}

func scanEnvironment(a, b *agent.RuleTable) Result {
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
	var names []string
	for _, v := range slices.Concat(b.Env, b.EnvKeep, a.Deny, a.Env, a.EnvKeep, b.Deny) {
		if !slices.Contains(names, v) {
			names = append(names, v)
		}
	}
	var unchecked []string
	for _, v := range names {
		switch pa, pb := a.PassesName(v), b.PassesName(v); {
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

// scanPatterns orders the deny_read patterns of two tables equal in the rest of the protection family.
func scanPatterns(a, b *agent.RuleTable) Result {
	patterns := func(t *agent.RuleTable) (out []string) {
		for _, p := range append(slices.Clone(t.DenyReadPatterns), t.Reads.Patterns...) {
			out = append(out, p.Pattern+"\x00"+p.Rule)
		}
		return out
	}
	gone := scanSets(patterns(b), patterns(a), "")
	if gone.Direction != Widened {
		return gone
	}
	var out []string
	for _, p := range gone.NewlyAllowed {
		out = append(out, "Read files matching "+strings.SplitN(p, "\x00", 2)[0]+" (they were refused)")
	}
	return order(out, nil)
}
