// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

func within(path, parent string) bool {
	if path == "" || parent == "" {
		return path == parent
	}
	return path == parent || strings.HasPrefix(path, strings.TrimSuffix(parent, "/")+"/")
}

func fsPath(r agent.FSRule) string {
	if r.Resolved != "" {
		return r.Resolved
	}
	return r.Path
}

func fsAuthority(r agent.FSRule) agent.FSRule {
	r.Raw, r.Pos = "", agent.Pos{}
	// The filesystem's descriptive name does not grant rights. Device and
	// object facts remain, because backend compaction reads them.
	r.Mount, r.Filesystem = "", ""
	return r
}

// fsCovers reports whether x holds what y does by the two rows alone: the same row, or y's place within x's, x's
// access holding y's and their other facts equal. What lies between the two is compareNested's to ask.
func fsCovers(x, y agent.FSRule) bool {
	if reflect.DeepEqual(x, y) {
		return true
	}
	xp, yp, xr, yr, xa, ya := x.Path, y.Path, fsPath(x), fsPath(y), x.Access, y.Access
	x.Path, y.Path, x.Resolved, y.Resolved, x.Access, y.Access = "", "", "", "", 0, 0
	return reflect.DeepEqual(x, y) && xa.Has(ya) && within(yp, xp) && within(yr, xr) && (!x.Regular || xp == yp && xr == yr)
}

// otherRows is every compiled filesystem row of t that is not of the list being ordered: for the write grants, the FS
// rows that are no write grant, the approval rows and the write refusals; for the approval rows (approvals), every FS
// row and the write refusals.
func otherRows(t *agent.RuleTable, approvals bool) []agent.FSRule {
	var out []agent.FSRule
	for _, r := range t.FS {
		if approvals || r.Kind != agent.FSWrite {
			out = append(out, r)
		}
	}
	if !approvals {
		out = append(out, t.FSAsk...)
	}
	return append(append(out, t.DenyWrite...), t.AskDenyWrite...)
}

// compareNested orders two lists of rows that hold what lies beneath them: the write grants, or the approval rows. A
// row of one table is covered by the other table's when that table has the same row, or a row that covers it (fsCovers)
// with no row of another list between the two in the row's own table. A row inside a place another list holds is so a
// row of its own, added or removed.
//
// A row lies between when it is at or beneath the covering row's place and at or above the covered one's, by the paths
// as written or as resolved. The nearest entry decides, so such a row decides for the covered one before the covering
// one does; a row at either end counts, since which of two entries at one place decides is not ordered here.
func compareNested(a, b, aOthers, bOthers []agent.FSRule, name func(agent.FSRule) string) Result {
	var added, removed []string
	before, after := newNestedIndex(a, bOthers), newNestedIndex(b, aOthers)
	for _, r := range b {
		if !before.covers(r) {
			added = append(added, name(r))
		}
	}
	for _, r := range a {
		if !after.covers(r) {
			removed = append(removed, name(r))
		}
	}
	return order(added, removed)
}

func filesystem(a, b *agent.RuleTable) Result {
	// An assertion about AppArmor is authority the compiled FS slice does not
	// duplicate. A changed assertion cannot be ordered as a path grant.
	appArmor := func(t *agent.RuleTable) bool {
		return t.Contract != nil && t.Contract.FS != nil && t.Contract.FS.AppArmorAssumeRootNamespace
	}
	if appArmor(a) != appArmor(b) {
		return unknown()
	}
	// A read refusal of the built-in list and a declared one at its place refuse the same reads. Only an Adjustable run
	// tells them apart: it starts where a built-in one holds its run directory.
	adjustable := a.Live != nil || b.Live != nil
	writes := func(t *agent.RuleTable) (grants, other []agent.FSRule) {
		for _, r := range t.FS {
			r = fsAuthority(r)
			if r.Kind == agent.FSDenyRead && r.BuiltinRule == "" && !adjustable {
				r.BuiltIn = false
			}
			// fs.write: [] emits this root read sentinel. Reads already default
			// to allowed; it adds no write authority and disappears on the first
			// write grant. Every other implicit or refusal change stays visible.
			if reflect.DeepEqual(r, agent.FSRule{Path: "/", Resolved: "/", Kind: agent.FSImplicit}) {
				continue
			}
			if r.Kind == agent.FSWrite {
				grants = append(grants, r)
			} else {
				other = append(other, r)
			}
		}
		return
	}
	ag, ao := writes(a)
	bg, bo := writes(b)
	// Read refusals (deny_read, ask_read and the built-in list) are ordered by fsRefusals; every other
	// non-write row must be equal.
	ad, ar := splitRefusals(ao)
	bd, br := splitRefusals(bo)
	if !reflect.DeepEqual(ar, br) {
		return unknown()
	}
	refusals, ok := fsRefusals(ad, bd, ag, bg)
	if !ok {
		return unknown()
	}
	grants := compareNested(ag, bg, otherRows(a, false), otherRows(b, false), func(r agent.FSRule) string { return "Write " + fsPath(r) })
	return merge(grants, refusals)
}

func fsApprovals(a, b *agent.RuleTable) Result {
	clean := func(in []agent.FSRule) []agent.FSRule {
		out := make([]agent.FSRule, len(in))
		for i, r := range in {
			out[i] = fsAuthority(r)
		}
		return out
	}
	return compareNested(clean(a.FSAsk), clean(b.FSAsk), otherRows(a, true), otherRows(b, true), func(r agent.FSRule) string { return "Ask to write " + fsPath(r) })
}

func programs(a, b *agent.RuleTable) Result {
	unrestricted := func(t *agent.RuleTable) bool { return t.Contract.ExecUnrestricted() }
	anon := func(t *agent.RuleTable) bool { return t.Contract.ExecAnonymous() }
	var added, removed []string
	if !unrestricted(a) && unrestricted(b) {
		added = append(added, NoProgramList)
	}
	if unrestricted(a) && !unrestricted(b) {
		removed = append(removed, "unrestricted programs")
	}
	if !anon(a) && anon(b) {
		added = append(added, "Run anonymous programs")
	}
	if anon(a) && !anon(b) {
		removed = append(removed, "anonymous programs")
	}
	clean := func(in []agent.ExecRule) []agent.ExecRule {
		out := slices.Clone(in)
		for i := range out {
			// Derived says why compile granted a wrapper's file (ADR 0174 D3), as Source does: the same file is the same
			// authority whichever entry led to it. Script is a fact of the file and of the core tools' rule, whose family
			// (program arguments) orders what that rule refuses.
			out[i].Raw, out[i].Pos, out[i].Source, out[i].Derived, out[i].Script = "", agent.Pos{}, "", nil, nil
		}
		return out
	}
	if !unrestricted(a) && !unrestricted(b) {
		ag, bg := clean(a.Exec), clean(b.Exec)
		before, after := newProgramIndex(ag), newProgramIndex(bg)
		for _, r := range bg {
			if !before.covers(r) {
				added = append(added, "Run "+r.Path)
			}
		}
		for _, r := range ag {
			if !after.covers(r) {
				removed = append(removed, r.Path)
			}
		}
	}
	return order(added, removed)
}

// execCovers reports whether x lets run what y does by the two rows alone, as programs gives them.
func execCovers(x, y agent.ExecRule) bool {
	if reflect.DeepEqual(x, y) {
		return true
	}
	xp, yp, xr, yr, dir, childDir := x.Path, y.Path, x.Resolved, y.Resolved, x.IsDir, y.IsDir
	// A directory covers an image's paths, but only a matching basename
	// grant can cover that image's additional name authority at tier 3.
	if y.ByName && (!x.ByName || x.Basename != y.Basename) {
		return false
	}
	x.Path, y.Path, x.Resolved, y.Resolved, x.IsDir, y.IsDir = "", "", "", "", false, false
	x.Basename, y.Basename, x.ByName, y.ByName = "", "", false, false
	// Basename matching applies only at some tiers. Do not collapse a
	// different name into directory coverage across all tiers.
	return reflect.DeepEqual(x, y) && (dir && within(yp, xp) && within(yr, xr) || !childDir && xp == yp && xr == yr)
}

func netAuthority(r agent.NetRule) agent.NetRule {
	// MCP is the server whose url the row was derived from. It names the row in the record and decides no connect.
	r.Raw, r.Pos, r.MCP = "", agent.Pos{}, ""
	r.ResolvedAt, r.TTL = time.Time{}, 0
	r.ExpiresAt = r.ExpiresAt.UTC()
	r.IPs, r.Denied = canonicalIPs(r.IPs), canonicalIPs(r.Denied)
	return r
}

// netCovers reports whether x allows every destination y does by the two rows alone, as netAuthority gives them. What
// several ranges allow together is rangeSet's to ask.
func netCovers(x, y agent.NetRule) bool {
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
	// A CIDR containment comparison covers every address, not a probe of its
	// first IP. Other changed resolution facts remain conservatively distinct.
	if x.CIDR != nil && y.CIDR != nil {
		xc, yc := *x.CIDR, *y.CIDR
		x.CIDR, y.CIDR = nil, nil
		x.Host, y.Host = "", ""
		return reflect.DeepEqual(x, y) && xc.Bits() <= yc.Bits() && xc.Contains(yc.Addr())
	}
	return false
}

func netName(r agent.NetRule) string {
	if r.Raw != "" {
		return r.Raw
	}
	if r.CIDR != nil {
		return fmt.Sprintf("%s://%s:%d", r.Proto, r.CIDR, r.Port)
	}
	if r.UnixPath != "" {
		if r.UnixResolved != "" {
			return "unix:" + r.UnixResolved
		}
		return "unix:" + r.UnixPath
	}
	return fmt.Sprintf("%s://%s:%d", r.Proto, r.Host, r.Port)
}

func destinations(a, b *agent.RuleTable) Result {
	before, after := newNetList(a.Net), newNetList(b.Net)
	if netRuntimeChanged(before.rows, after.rows) {
		return unknown()
	}
	unrestricted := func(t *agent.RuleTable) bool { return t.Contract != nil && t.Contract.Net == nil }
	if !unrestricted(a) && unrestricted(b) {
		return Result{Direction: Widened, NewlyAllowed: []string{NoDestinationList}}
	}
	if unrestricted(a) && !unrestricted(b) {
		return Result{Direction: Narrowed}
	}
	if unrestricted(a) && unrestricted(b) {
		return Result{Direction: Unchanged}
	}
	return compareNetwork(before, after, func(l netList, i int, other netIndex) string { return "Connect to " + netName(l.missingFrom(other, i)) })
}

func netApprovals(a, b *agent.RuleTable) Result {
	before, after := newNetList(a.NetAsk), newNetList(b.NetAsk)
	if netRuntimeChanged(before.rows, after.rows) {
		return unknown()
	}
	// Ordinary allow entries dominate approval candidates. Omit a candidate
	// already covered by an ordinary grant when comparing the approval scope.
	candidates := func(asks netList, allowed []agent.NetRule) netList {
		var out netList
		if len(asks.rows) == 0 {
			return out
		}
		allow := newNetIndex(newNetList(allowed).rows)
		for i, r := range asks.rows {
			allowing := r
			allowing.Verdict = agent.VerdictAllow
			if !allow.covers(allowing) {
				out.declared, out.rows = append(out.declared, asks.declared[i]), append(out.rows, r)
			}
		}
		return out
	}
	return compareNetwork(candidates(before, a.Net), candidates(after, b.Net), func(l netList, i int, _ netIndex) string { return "Ask to connect to " + netName(l.declared[i]) })
}
