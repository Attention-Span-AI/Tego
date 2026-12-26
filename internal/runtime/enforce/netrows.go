// SPDX-License-Identifier: AGPL-3.0-only

package enforce

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	ebpfbindings "github.com/attention-span-ai/tego/internal/bpf"
	cgroupenforce "github.com/attention-span-ai/tego/internal/runtime/enforce/cgroup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// NetRowDiagnostics is what compile says of a table whose network or socket rows the kernel maps of tier cgroup or
// bpflsm do not hold, or hold only once, when the table can land there (RuleTable.Tier or Reach): the rows a start
// builds, by the call a start makes (cgroup.BuildRuleMaps), so the check and the start cannot disagree. resolvers are
// the endpoints the run's port-53 exception covers, which get rows too. A run's own listeners (the capture forwarder,
// the DNS broker) are not counted: each adds at most four rows, and only the run knows them.
//
// A table no root tier holds is an error where the run is compiled for one, pinned or as the highest this caller gets,
// and a warning where it only may land at one. One that fits only where a decision plane decides the run, whose rows
// make some socket rows unnecessary (decide.PlaneRows.CompactedAt), is a warning at tier cgroup, which has a plane on
// some machines and not on others. One past half of a map is a warning that two such runs at once do not fit, since one
// map serves all runs of a build.
func NetRowDiagnostics(rt *agent.RuleTable, file string, resolvers []netip.AddrPort) []agent.Diagnostic {
	tiers := rootTiersOf(rt)
	if len(tiers) == 0 {
		return nil
	}
	planeRows, planeErr := holdablePlaneRows(rt)
	if planeErr != nil {
		// No plane holds the table (decide.PlaneDiagnostic says so), so tier bpflsm refuses it for that reason and
		// tier cgroup decides it on the fanotify listener.
		tiers = slices.DeleteFunc(tiers, func(t backend.Tier) bool { return t == backend.TierBPFLSM })
		if len(tiers) == 0 {
			return nil
		}
	}
	r := netRowReport{rt: rt, file: file, tiers: tiers, atLeast: hostsNotLookedUp(rt)}
	listener, listenerErr := cgroupenforce.BuildRuleMaps(rt, 0, resolvers, nil)
	best, bestErr := listener, listenerErr
	if planeErr == nil {
		best, bestErr = cgroupenforce.BuildRuleMaps(rt, 0, resolvers, planeRows)
	}
	if bestErr != nil {
		sev := agent.SeverityWarning
		if rt.Tier == backend.TierCgroup || rt.Tier == backend.TierBPFLSM {
			sev = agent.SeverityError // pinned there, or the tier this caller's run is given
		}
		return r.refused(best, bestErr, sev, "tier "+tierWords(tiers)+" cannot start this contract")
	}
	var out []agent.Diagnostic
	worst := best
	if slices.Contains(tiers, backend.TierCgroup) {
		if listenerErr != nil {
			out = r.refused(listener, listenerErr, agent.SeverityWarning,
				"tier cgroup starts this contract only where a decision plane (lsm or fmod_ret) decides the run, and not on the fanotify listener")
		} else {
			worst = listener
		}
	}
	return append(out, r.once(worst)...)
}

// rootTiersOf is which of tiers cgroup and bpflsm a run of rt can be given, as decide.PlaneDiagnostic reads it.
func rootTiersOf(rt *agent.RuleTable) []backend.Tier {
	if rt == nil {
		return nil
	}
	var out []backend.Tier
	for _, t := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
		if rt.Tier == t || slices.Contains(rt.Reach, t) {
			out = append(out, t)
		}
	}
	return out
}

func tierWords(tiers []backend.Tier) string {
	if len(tiers) == 2 {
		return string(tiers[0]) + " or " + string(tiers[1])
	}
	return string(tiers[0])
}

// hostsNotLookedUp reports a net entry named by a host that has no address in the table: an offline compile's, or one
// whose lookup failed. A start looks it up and its rows come on top.
func hostsNotLookedUp(rt *agent.RuleTable) bool {
	return slices.ContainsFunc(rt.Net, func(r agent.NetRule) bool {
		return r.Proto != agent.ProtoUnix && r.Host != "" && r.CIDR == nil && len(r.IPs) == 0
	})
}

type netRowReport struct {
	rt      *agent.RuleTable
	file    string
	tiers   []backend.Tier
	atLeast bool
}

// netRowMap is one of the three maps a table's network rows go into: what its rows are, how many the table needs, how
// many the map holds, and what to shorten.
type netRowMap struct {
	rows      string
	have, max int
	fix       string
}

func (r netRowReport) maps(m cgroupenforce.RuleMaps) []netRowMap {
	return []netRowMap{
		{"network addresses", len(m.Exact), ebpfbindings.NetRowsMax,
			"shorten net.allow (an IPv4 address of a host needs up to 4 rows, an IPv6 address 2), or name one address range in place of many addresses, which allows every address in it"},
		{"address ranges", len(m.CIDR), ebpfbindings.NetRowsMax,
			"shorten net.allow (an IPv4 range needs up to 4 rows, an IPv6 range 2); a wider range in place of several also allows what lies between them"},
		{"socket names", len(m.Unix), ebpfbindings.UnixRowsMax, socketNamesFix(r.rt)},
	}
}

// socketNamesFix names the list most socket rows come from. Each unix: entry is one row, and each write entry, and each
// refusal beneath one, is two.
func socketNamesFix(rt *agent.RuleTable) string {
	sockets, writes, refusals := 0, 0, 0
	for i := range rt.Net {
		if rt.Net[i].Proto == agent.ProtoUnix {
			sockets++
		}
	}
	for i := range rt.FS {
		switch rt.FS[i].Kind {
		case agent.FSWrite:
			writes += 2
		case agent.FSDenyRead:
			refusals += 2
		}
	}
	switch {
	case sockets >= writes && sockets >= refusals:
		return "shorten the unix: entries of net.allow"
	case writes >= refusals:
		return "shorten fs.write (an entry needs 2 rows); one folder in place of the places in it lets the run write everything in that folder"
	}
	return "narrow fs.write so that fewer files fs.deny_read refuses lie beneath it (each needs 2 rows), or shorten fs.deny_read"
}

func (r netRowReport) count(n int) string {
	if r.atLeast {
		return fmt.Sprintf("at least %d (hosts not looked up here come on top)", n)
	}
	return fmt.Sprint(n)
}

// refused is one finding for each map the rows pass, or the error itself when it is of another kind.
func (r netRowReport) refused(m cgroupenforce.RuleMaps, err error, severity, what string) []agent.Diagnostic {
	var out []agent.Diagnostic
	if errors.Is(err, cgroupenforce.ErrMapFull) {
		for _, t := range r.maps(m) {
			if t.have > t.max {
				out = append(out, r.finding(severity, fmt.Sprintf("%s: its %s need %s rows, and the kernel map that holds them has %d for all runs at once",
					what, t.rows, r.count(t.have), t.max), t.fix+", or run it at tier landlock, which has no such map"))
			}
		}
	}
	if len(out) == 0 {
		out = append(out, r.finding(severity, what+": "+err.Error(), "shorten net.allow, or run it at tier landlock"))
	}
	return out
}

// once warns of the fullest map when the rows fit and take more than half of it.
func (r netRowReport) once(m cgroupenforce.RuleMaps) []agent.Diagnostic {
	fullest := netRowMap{max: 1}
	for _, t := range r.maps(m) {
		if t.have*fullest.max > fullest.have*t.max {
			fullest = t
		}
	}
	if 2*fullest.have <= fullest.max {
		return nil
	}
	return []agent.Diagnostic{r.finding(agent.SeverityWarning, fmt.Sprintf("two runs of this contract at once do not fit at tier %s: its %s need %s of the %d rows the kernel map has for all runs, so the second start is refused",
		tierWords(r.tiers), fullest.rows, r.count(fullest.have), fullest.max), fullest.fix)}
}

func (r netRowReport) finding(severity, message, fix string) agent.Diagnostic {
	return agent.Diagnostic{File: r.file, Line: 1, Code: agent.CodeUnenforced, Severity: severity, Message: message, Fix: fix, OfLevel: true}
}
