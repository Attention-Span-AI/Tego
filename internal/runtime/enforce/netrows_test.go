// SPDX-License-Identifier: AGPL-3.0-only

package enforce

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	ebpfbindings "github.com/attention-span-ai/tego/internal/bpf"
	cgroupenforce "github.com/attention-span-ai/tego/internal/runtime/enforce/cgroup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// rowsTable is a table compiled for tier, with no mount to key a plane row on.
func rowsTable(t *testing.T, tier backend.Tier, reach ...backend.Tier) *agent.RuleTable {
	t.Helper()
	prev := planeMounts
	planeMounts = func() ([]string, error) { return nil, nil }
	t.Cleanup(func() { planeMounts = prev })
	withPlaneFDCap(t, 1<<20)
	rt := table(tier, "")
	rt.Contract.Net = &agent.NetSection{}
	rt.Reach = reach
	return rt
}

func rowsSay(ds []agent.Diagnostic, words string) bool {
	return slices.ContainsFunc(ds, func(d agent.Diagnostic) bool { return strings.Contains(d.Message, words) })
}

// hosts adds n hosts of one IPv4 address each, tcp and udp: 4 rows a host.
func hosts(rt *agent.RuleTable, n int) *agent.RuleTable {
	for i := range n {
		ip := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
		rt.Net = append(rt.Net, agent.NetRule{Raw: "h", Host: "h" + strconv.Itoa(i), Port: 443, Proto: agent.ProtoInet, Verdict: agent.VerdictAllow, IPs: []netip.Addr{ip}})
	}
	return rt
}

func ranges(rt *agent.RuleTable, n int) *agent.RuleTable {
	for i := range n {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
		rt.Net = append(rt.Net, agent.NetRule{Raw: p.String() + ":443", Port: 443, Proto: agent.ProtoInet, Verdict: agent.VerdictAllow, CIDR: &p})
	}
	return rt
}

func writes(rt *agent.RuleTable, n int) *agent.RuleTable {
	for i := range n {
		p := "/w/" + strconv.Itoa(i)
		rt.FS = append(rt.FS, agent.FSRule{Kind: agent.FSWrite, Path: p, Resolved: p})
	}
	return rt
}

func sockets(rt *agent.RuleTable, n int) *agent.RuleTable {
	for i := range n {
		rt.Net = append(rt.Net, agent.NetRule{Raw: "unix", Proto: agent.ProtoUnix, UnixPath: "/s/" + strconv.Itoa(i), Verdict: agent.VerdictAllow})
	}
	return rt
}

// TestNetRowDiagnosticsAnswersAsTheStart: at each map's limit the check refuses a table exactly when the call a start
// makes (cgroup.BuildRuleMaps) returns ErrMapFull, and its words name the count, the limit and the list to shorten.
func TestNetRowDiagnosticsAnswersAsTheStart(t *testing.T) {
	resolver := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}
	for _, tc := range []struct {
		name      string
		add       func(*agent.RuleTable, int) *agent.RuleTable
		n         int
		resolvers []netip.AddrPort
		full      bool
		words     []string
	}{
		{"hosts at the limit", hosts, 1024, nil, false, nil},
		{"hosts over it", hosts, 1025, nil, true, []string{"network addresses need 4100 rows", "has 4096 for all runs", "net.allow"}},
		{"hosts with the run's resolver at the limit", hosts, 1023, resolver, false, nil},
		{"hosts with the run's resolver over it", hosts, 1024, resolver, true, []string{"network addresses need 4100 rows"}},
		{"ranges at the limit", ranges, 1024, nil, false, nil},
		{"ranges over it", ranges, 1025, nil, true, []string{"address ranges need 4100 rows", "has 4096", "also allows what lies between them"}},
		{"write entries at the limit", writes, 2048, nil, false, nil},
		{"write entries over it", writes, 2049, nil, true, []string{"socket names need 4098 rows", "has 4096", "shorten fs.write"}},
		{"sockets at the limit", sockets, 4096, nil, false, nil},
		{"sockets over it", sockets, 4097, nil, true, []string{"socket names need 4097 rows", "unix: entries of net.allow"}},
	} {
		// The plane holds no more than 4096 write entries either; tier cgroup on its listener is the start asked here.
		rt := tc.add(rowsTable(t, backend.TierCgroup, backend.TierCgroup), tc.n)
		_, err := cgroupenforce.BuildRuleMaps(rt, 7, tc.resolvers, nil)
		if errors.Is(err, cgroupenforce.ErrMapFull) != tc.full {
			t.Fatalf("%s: the start's call answers %v, want full %v", tc.name, err, tc.full)
		}
		ds := NetRowDiagnostics(rt, "agent.yaml", tc.resolvers)
		if slices.ContainsFunc(ds, agent.Diagnostic.IsError) != tc.full {
			t.Errorf("%s: %+v, want an error %v", tc.name, ds, tc.full)
		}
		for _, w := range tc.words {
			if !rowsSay(ds, w) && !strings.Contains(ds[0].Fix, w) {
				t.Errorf("%s: %+v does not say %q", tc.name, ds, w)
			}
		}
	}
}

// TestNetRowDiagnosticsWhereTheRunLands: an error where the table is compiled for a root tier, a warning where it only
// may land at one, nothing where it can land at none, whoever pinned what.
func TestNetRowDiagnosticsWhereTheRunLands(t *testing.T) {
	all := []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM}
	for _, tc := range []struct {
		tier     backend.Tier
		reach    []backend.Tier
		severity string
		names    string
	}{
		{backend.TierCgroup, []backend.Tier{backend.TierCgroup}, agent.SeverityError, "tier cgroup cannot"},
		{backend.TierBPFLSM, nil, agent.SeverityError, "tier bpflsm cannot"},
		{backend.TierBPFLSM, all, agent.SeverityError, "tier cgroup or bpflsm cannot"},
		{backend.TierLandlock, all, agent.SeverityWarning, "tier cgroup or bpflsm cannot"},
		{backend.TierLandlock, []backend.Tier{backend.TierLandlock}, "", ""},
	} {
		ds := NetRowDiagnostics(hosts(rowsTable(t, tc.tier, tc.reach...), 1025), "agent.yaml", nil)
		if tc.severity == "" {
			if len(ds) != 0 {
				t.Errorf("tier %s reach %v: %+v, want nothing", tc.tier, tc.reach, ds)
			}
			continue
		}
		if len(ds) != 1 || ds[0].Severity != tc.severity || !strings.Contains(ds[0].Message, tc.names) || ds[0].File != "agent.yaml" {
			t.Errorf("tier %s reach %v: %+v, want one %s naming %q", tc.tier, tc.reach, ds, tc.severity, tc.names)
		}
	}
	if ds := NetRowDiagnostics(nil, "agent.yaml", nil); ds != nil {
		t.Errorf("no table: %+v", ds)
	}
}

// envFiles is a table with a write entry and n covered .env files beneath it, which a decision plane decides by name
// (ADR 0043 D6): their socket rows are needed on the fanotify listener alone.
func envFiles(rt *agent.RuleTable, n int) *agent.RuleTable {
	rt.FS = append(rt.FS, agent.FSRule{Kind: agent.FSWrite, Path: "/w/", Resolved: "/w"})
	for i := range n {
		p := "/w/s" + strconv.Itoa(i) + "/.env"
		rt.FS = append(rt.FS, agent.FSRule{Kind: agent.FSDenyRead, Path: p, Resolved: p, BuiltIn: true, Unenforced: true,
			Regular: true, Nlink: 1, Filesystem: "ext4", DirCaseExact: true})
	}
	scopes := []agent.NameScope{{Canonical: "/w", Spelling: "/w"}}
	rt.NameDeny = []agent.NameDenyRule{
		{Literal: ".env", Scopes: scopes, BuiltIn: true},
		{Literal: ".env.", Prefix: true, Except: []string{".env.example", ".env.sample", ".env.template", ".env.dist"}, Scopes: scopes, BuiltIn: true},
	}
	return rt
}

// TestNetRowDiagnosticsWithAPlaneOnly: a table that fits only where a decision plane decides the run is a warning that
// says so at tier cgroup, and nothing at tier bpflsm, where a plane always decides.
func TestNetRowDiagnosticsWithAPlaneOnly(t *testing.T) {
	rt := envFiles(rowsTable(t, backend.TierCgroup, backend.TierCgroup), 4500)
	if _, err := holdablePlaneRows(rt); err != nil {
		t.Skipf("this machine's mount table lets no plane hold the table: %v", err)
	}
	ds := NetRowDiagnostics(rt, "agent.yaml", nil)
	if slices.ContainsFunc(ds, agent.Diagnostic.IsError) || !rowsSay(ds, "only where a decision plane") || !rowsSay(ds, "need 9002 rows") {
		t.Errorf("tier cgroup: %+v, want a warning that names the plane and the rows", ds)
	}
	rt.Tier, rt.Reach = backend.TierBPFLSM, []backend.Tier{backend.TierBPFLSM}
	if ds := NetRowDiagnostics(rt, "agent.yaml", nil); rowsSay(ds, "decision plane") || slices.ContainsFunc(ds, agent.Diagnostic.IsError) {
		t.Errorf("tier bpflsm: %+v, want no word about a plane", ds)
	}
}

// TestNetRowDiagnosticsHostsNotLookedUp: a host with no address yet has no rows, so the count is a lower bound and says
// so.
func TestNetRowDiagnosticsHostsNotLookedUp(t *testing.T) {
	rt := hosts(rowsTable(t, backend.TierCgroup, backend.TierCgroup), 1025)
	if ds := NetRowDiagnostics(rt, "agent.yaml", nil); rowsSay(ds, "at least") {
		t.Errorf("every host looked up: %+v", ds)
	}
	rt.Net = append(rt.Net, agent.NetRule{Raw: "later:443", Host: "later", Port: 443, Proto: agent.ProtoInet, Verdict: agent.VerdictAllow})
	if ds := NetRowDiagnostics(rt, "agent.yaml", nil); !rowsSay(ds, "at least 4100") {
		t.Errorf("a host not looked up: %+v, want \"at least 4100\"", ds)
	}
}

// TestNetRowDiagnosticsTwoRunsAtOnce: past half of a map one warning says that two such runs at once do not fit.
func TestNetRowDiagnosticsTwoRunsAtOnce(t *testing.T) {
	half := ebpfbindings.NetRowsMax / 2 / 4
	if ds := NetRowDiagnostics(hosts(rowsTable(t, backend.TierCgroup, backend.TierCgroup), half), "agent.yaml", nil); len(ds) != 0 {
		t.Errorf("half of the map: %+v, want nothing", ds)
	}
	ds := NetRowDiagnostics(hosts(rowsTable(t, backend.TierCgroup, backend.TierCgroup), half+1), "agent.yaml", nil)
	if len(ds) != 1 || ds[0].Severity != agent.SeverityWarning || !rowsSay(ds, "two runs of this contract at once") ||
		!rowsSay(ds, "2052 of the 4096 rows") {
		t.Errorf("past half: %+v, want one warning with both numbers", ds)
	}
}
