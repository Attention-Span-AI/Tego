// SPDX-License-Identifier: AGPL-3.0-only

package agentdiff

import (
	"fmt"
	"maps"
	"math/bits"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// oneIn is true once in n.
func oneIn(r *rand.Rand, n int) bool { return r.IntN(n) == 0 }

func oneOf[T any](r *rand.Rand, from ...T) T { return from[r.IntN(len(from))] }

// randomPath is a place of at most four names out of three, so that places meet, hold each other and repeat. One in
// thirty is spelled as no compiled row is: empty, relative, or with a slash too many.
func randomPath(r *rand.Rand) string {
	p := ""
	for range r.IntN(5) {
		p += "/" + oneOf(r, "a", "b", "ab")
	}
	if oneIn(r, 30) {
		return oneOf(r, "", "a", "a/b", p+"/", p+"//b", "/"+p)
	}
	if p == "" {
		return "/"
	}
	return p
}

// randomRows are up to n rows of one kind. A few land in another place than they are written at, a few differ in one
// fact, and a few are given twice.
func randomRows(r *rand.Rand, n int, kind agent.FSKind) []agent.FSRule {
	var out []agent.FSRule
	for range r.IntN(n + 1) {
		x := agent.FSRule{Kind: kind, Path: randomPath(r)}
		x.Resolved = x.Path
		if oneIn(r, 6) {
			x.Resolved = oneOf(r, "", randomPath(r), randomPath(r))
		}
		switch kind {
		case agent.FSWrite, agent.FSAsk:
			x.Access = oneOf(r, agent.AccessWriteSet, agent.AccessWriteSet, agent.AccessWriteFile)
			x.Regular = oneIn(r, 6)
		case agent.FSDenyRead:
			x.AskRead = oneIn(r, 2)
		}
		switch r.IntN(24) {
		case 0:
			x.Device = 7
		case 1:
			x.Fence = true
		case 2:
			x.Names = []agent.HeldName{{Path: "/a"}}
		case 3:
			x.Raw, x.Mount = "./a", "/mnt"
		}
		out = append(out, x)
		if oneIn(r, 8) {
			out = append(out, x)
		}
	}
	return out
}

// edited is rows with some left out and some of more added.
func edited[T any](r *rand.Rand, rows, more []T) []T {
	var out []T
	for _, x := range rows {
		if !oneIn(r, 4) {
			out = append(out, x)
		}
	}
	for _, x := range more {
		if oneIn(r, 3) {
			out = append(out, x)
		}
	}
	return out
}

func randomPrefix(r *rand.Rand) netip.Prefix {
	low := byte(r.IntN(16))
	var a netip.Addr
	switch r.IntN(8) {
	case 0, 1:
		a = netip.AddrFrom16([16]byte{0: 0x20, 1: 0x01, 15: low})
	case 2:
		a = netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 10, 15: low}) // IPv4 written as IPv6
	case 3:
		a = netip.AddrFrom4([4]byte{255, 255, 255, 240 | low}) // up to the last address there is
	default:
		a = netip.AddrFrom4([4]byte{10, 0, 0, low})
	}
	p := netip.PrefixFrom(a, a.BitLen()-r.IntN(6))
	switch {
	case oneIn(r, 40):
		return netip.PrefixFrom(a, 0)
	case oneIn(r, 60):
		return netip.Prefix{}
	case oneIn(r, 6):
		return p // as written, its first address not that of the range
	}
	return p.Masked()
}

var someTime = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

// randomDestinations are up to n rows: hosts, address ranges and sockets, a few of them grants of the runtime's own.
func randomDestinations(r *rand.Rand, n int, verdict agent.Verdict) []agent.NetRule {
	var out []agent.NetRule
	for range r.IntN(n + 1) {
		x := agent.NetRule{Port: oneOf(r, 443, 443, 80), Verdict: verdict, Proto: oneOf(r, agent.ProtoInet, agent.ProtoInet, agent.ProtoTCP, agent.ProtoUDP)}
		switch r.IntN(6) {
		case 0:
			x.Host = oneOf(r, "a.example", "b.example")
			if oneIn(r, 3) {
				x.IPs = []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(r.IntN(2))}), netip.AddrFrom4([4]byte{10, 0, 0, 1})}
			}
			if oneIn(r, 8) {
				x.Denied, x.PublicAnswer = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}, true
			}
		case 1:
			x.Proto, x.Port, x.Static, x.UnixPath = agent.ProtoUnix, 0, true, oneOf(r, "/run/a", "/run/b")
			x.UnixResolved = oneOf(r, x.UnixPath, x.UnixPath, "/run/a", "")
			x.Abstract = oneIn(r, 8)
		default:
			p := randomPrefix(r)
			x.CIDR, x.Static = &p, true
			if oneIn(r, 12) {
				x.Host = "10.0.0.0"
			}
		}
		if oneIn(r, 10) {
			x.Runtime = "capture"
		}
		if oneIn(r, 25) {
			x.ExpiresAt = someTime.Add(time.Duration(r.IntN(2)) * time.Hour)
			if oneIn(r, 2) {
				x.ExpiresAt = x.ExpiresAt.In(time.FixedZone("EST", -5*3600))
			}
		}
		if oneIn(r, 25) {
			x.MCP = "docs"
		}
		out = append(out, x)
		if oneIn(r, 8) {
			out = append(out, x)
		}
	}
	return out
}

// oneInParts gives one table a range and the other its two halves, one pair of tables in four.
func oneInParts(r *rand.Rand, verdict agent.Verdict, halves, whole *[]agent.NetRule) {
	p := randomPrefix(r).Masked()
	if !oneIn(r, 4) || !p.IsValid() || p.Bits() == p.Addr().BitLen() {
		return
	}
	row := func(p netip.Prefix) agent.NetRule {
		return agent.NetRule{Port: 443, Verdict: verdict, Proto: oneOf(r, agent.ProtoInet, agent.ProtoInet, agent.ProtoTCP), CIDR: &p, Static: true}
	}
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	high := netip.PrefixFrom(lastAddress(low).Next(), p.Bits()+1)
	*halves, *whole = append(*halves, row(low), row(high)), append(*whole, row(p))
}

func randomPrograms(r *rand.Rand, n int) []agent.ExecRule {
	var out []agent.ExecRule
	for range r.IntN(n + 1) {
		x := agent.ExecRule{Path: randomPath(r), Verdict: agent.VerdictAllow, IsDir: oneIn(r, 3), ByName: oneIn(r, 4)}
		x.Resolved, x.Basename = x.Path, x.Path[strings.LastIndexByte(x.Path, '/')+1:]
		if oneIn(r, 6) {
			x.Resolved = oneOf(r, "", randomPath(r))
		}
		if oneIn(r, 12) {
			x.Interp = "/lib/ld.so"
		}
		if oneIn(r, 12) {
			x.Source = "command"
		}
		out = append(out, x)
		if oneIn(r, 8) {
			out = append(out, x)
		}
	}
	return out
}

func randomNames(r *rand.Rand) []string {
	var out []string
	for range r.IntN(5) {
		out = append(out, oneOf(r, "LANG", "TERM", "API_TOKEN", "DB_PASSWORD", "HTTP_PROXY", "EDITOR", agent.RuntimeReservedPrefix+"X"))
	}
	return out
}

// comparedPairs makes a pair of tables of one family and gives the answer of every pair of rows for them.
var comparedPairs = []struct {
	family string
	make   func(r *rand.Rand, a, b *agent.RuleTable)
	scan   func(a, b *agent.RuleTable) Result
}{
	{"filesystem", func(r *rand.Rand, a, b *agent.RuleTable) {
		randomOthers(r, a, b)
		w := randomRows(r, 5, agent.FSWrite)
		a.FS, b.FS = append(a.FS, w...), append(b.FS, edited(r, w, randomRows(r, 4, agent.FSWrite))...)
		a.FSAsk = randomRows(r, 1, agent.FSAsk)
		b.FSAsk = a.FSAsk
	}, scanFilesystem},
	{"filesystem approvals", func(r *rand.Rand, a, b *agent.RuleTable) {
		randomOthers(r, a, b)
		a.FSAsk = randomRows(r, 5, agent.FSAsk)
		b.FSAsk = edited(r, a.FSAsk, randomRows(r, 4, agent.FSAsk))
	}, scanFSApprovals},
	{"filesystem protection", func(r *rand.Rand, a, b *agent.RuleTable) {
		some := func() (out []agent.DenyReadPattern) {
			for range r.IntN(5) {
				out = append(out, agent.DenyReadPattern{Pattern: oneOf(r, "/a/*", "/b/*", "/*/b"), Rule: oneOf(r, "x", "y")})
			}
			return out
		}
		a.DenyReadPatterns, a.Reads.Patterns = some(), some()
		b.DenyReadPatterns, b.Reads.Patterns = edited(r, a.DenyReadPatterns, some()), edited(r, a.Reads.Patterns, some())
	}, scanPatterns},
	{"programs", func(r *rand.Rand, a, b *agent.RuleTable) {
		a.Exec = randomPrograms(r, 6)
		b.Exec = edited(r, a.Exec, randomPrograms(r, 5))
	}, scanPrograms},
	{"destinations", func(r *rand.Rand, a, b *agent.RuleTable) {
		a.Net = randomDestinations(r, 9, agent.VerdictAllow)
		b.Net = edited(r, a.Net, randomDestinations(r, 9, agent.VerdictAllow))
		oneInParts(r, agent.VerdictAllow, &a.Net, &b.Net)
		oneInParts(r, agent.VerdictAllow, &b.Net, &a.Net)
	}, scanDestinations},
	{"destination approvals", func(r *rand.Rand, a, b *agent.RuleTable) {
		a.Net, b.Net = randomDestinations(r, 6, agent.VerdictAllow), randomDestinations(r, 6, agent.VerdictAllow)
		a.NetAsk = randomDestinations(r, 6, agent.VerdictAsk)
		b.NetAsk = edited(r, a.NetAsk, randomDestinations(r, 6, agent.VerdictAsk))
		oneInParts(r, agent.VerdictAsk, &a.NetAsk, &b.NetAsk)
	}, scanNetApprovals},
	{"environment", func(r *rand.Rand, a, b *agent.RuleTable) {
		for _, t := range []*agent.RuleTable{a, b} {
			t.Env, t.EnvKeep, t.Deny, t.EnvWhole = randomNames(r), randomNames(r), randomNames(r), oneIn(r, 4)
		}
		if oneIn(r, 2) {
			b.Env, b.EnvKeep, b.Deny = edited(r, a.Env, nil), a.EnvKeep, edited(r, a.Deny, nil)
		}
	}, scanEnvironment},
	{"credentials", func(r *rand.Rand, a, b *agent.RuleTable) {
		for _, t := range []*agent.RuleTable{a, b} {
			for range r.IntN(4) {
				t.Contract.Credentials = append(t.Contract.Credentials, agent.Credential{Name: oneOf(r, "x", "y"), Env: "K", Allow: []string{oneOf(r, "a.example:443", "b.example:443")}})
			}
		}
	}, func(a, b *agent.RuleTable) Result {
		entries := func(t *agent.RuleTable) (out []string) {
			for _, c := range t.Contract.Credentials {
				out = append(out, fmt.Sprintf("Use credential %s through %s at %s", c.Name, c.Env, c.Allow[0]))
			}
			return out
		}
		return scanSets(entries(a), entries(b), "")
	}},
}

// randomOthers gives a pair of tables the rows that can lie between two grants: read and write refusals, some of them
// changed.
func randomOthers(r *rand.Rand, a, b *agent.RuleTable) {
	a.FS = randomRows(r, 3, agent.FSDenyRead)
	b.FS = slices.Clone(a.FS)
	if oneIn(r, 2) {
		b.FS = edited(r, a.FS, randomRows(r, 2, agent.FSDenyRead))
	}
	a.DenyWrite, a.AskDenyWrite = randomRows(r, 2, agent.FSDenyWrite), randomRows(r, 1, agent.FSDenyWrite)
	b.DenyWrite, b.AskDenyWrite = edited(r, a.DenyWrite, randomRows(r, 1, agent.FSDenyWrite)), a.AskDenyWrite
}

func familyNamed(t *testing.T, name string) family {
	t.Helper()
	for _, f := range families {
		if f.Family == name {
			return f
		}
	}
	t.Fatalf("no family %q", name)
	return family{}
}

// TestTheIndexGivesTheAnswerOfEveryPair: the comparison looks its rows up in an index, and says for every pair of tables
// what reading every row against every other says (reference_test.go): the direction, and the entries newly allowed in
// their order and words.
func TestTheIndexGivesTheAnswerOfEveryPair(t *testing.T) {
	pairs := 200_000 / len(comparedPairs)
	if testing.Short() || raceEnabled {
		pairs /= 10
	}
	for _, fam := range comparedPairs {
		t.Run(fam.family, func(t *testing.T) {
			seed := rand.Uint64()
			t.Logf("seed %d", seed)
			r := rand.New(rand.NewPCG(seed, 0))
			compare, seen := familyNamed(t, fam.family).compare, map[Direction]int{}
			for i := range pairs {
				a, b := table(), table()
				fam.make(r, a, b)
				want, got := fam.scan(a, b), compare(a, b)
				seen[want.Direction]++
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("seed %d, pair %d: the index says %+v, every pair says %+v\nbefore: %s\nafter: %s", seed, i, got, want, rowsText(a), rowsText(b))
				}
			}
			t.Log(seen)
			for _, d := range []Direction{Unchanged, Narrowed, Widened} {
				if seen[d] < pairs/100 {
					t.Errorf("%d of %d pairs are %s: too few to hold the comparison to anything", seen[d], pairs, d)
				}
			}
		})
	}
}

func rowsText(t *agent.RuleTable) string {
	var b strings.Builder
	for _, r := range slices.Concat(t.FS, t.FSAsk, t.DenyWrite, t.AskDenyWrite) {
		fmt.Fprintf(&b, "\n  %+v", r)
	}
	for _, r := range slices.Concat(t.Net, t.NetAsk) {
		fmt.Fprintf(&b, "\n  %s %s cidr=%v %+v", r.Verdict, netName(r), r.CIDR, r)
	}
	for _, r := range t.Exec {
		fmt.Fprintf(&b, "\n  %+v", r)
	}
	fmt.Fprintf(&b, "\n  env=%q keep=%q deny=%q whole=%v patterns=%v %v credentials=%v", t.Env, t.EnvKeep, t.Deny, t.EnvWhole, t.DenyReadPatterns, t.Reads.Patterns, t.Contract.Credentials)
	return b.String()
}

// TestHoldersAreEveryPlaceThatHoldsAPath: holders yields exactly the texts within calls a path's parents, from the
// longest to the shortest and each once: between and nearestAbove take the first one they find for the nearest.
func TestHoldersAreEveryPlaceThatHoldsAPath(t *testing.T) {
	for _, p := range []string{"", "/", "//", "a", "a/", "a/b", "/a", "/a/", "/a//b", "/a/b/c", "//a/b", "/ab/a/", "/a///"} {
		// Whatever holds p begins it, so p's beginnings are every candidate there is.
		var want []string
		for n := len(p); n >= 0; n-- {
			if within(p, p[:n]) {
				want = append(want, p[:n])
			}
		}
		if got := slices.Collect(holders(p)); !slices.Equal(got, want) {
			t.Errorf("holders(%q) = %q, want %q", p, got, want)
		}
	}
}

// workKinds makes, for each kind of row, two tables of about n rows of that kind on its own, one of them changed.
var workKinds = []struct {
	name  string
	sizes []int
	make  func(t *testing.T, a, b *agent.RuleTable, n int)
}{
	{"flat writes", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.FS, b.FS = oneChanged(n, func(i int) agent.FSRule { return writeGrant(fmt.Sprintf("/srv/d%d", i)) })
	}},
	{"nested writes", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.FS, b.FS = oneChanged(n, func(i int) agent.FSRule {
			return writeGrant([]string{fmt.Sprintf("/srv/g%d", i), fmt.Sprintf("/srv/g%d/h", i-1), fmt.Sprintf("/srv/g%d/h/k", i-2)}[i%3])
		})
	}},
	{"fs.ask", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.FSAsk, b.FSAsk = oneChanged(n, func(i int) agent.FSRule {
			return agent.FSRule{Kind: agent.FSAsk, Path: fmt.Sprintf("/srv/d%d", i), Resolved: fmt.Sprintf("/srv/d%d", i), Access: agent.AccessWriteSet}
		})
	}},
	// A refusal that stayed is never looked for among the others, so here every one changed.
	{"deny_read, every row changed", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		for i := range n {
			a.FS, b.FS = append(a.FS, deny(fmt.Sprintf("/srv/a%d", i), false)), append(b.FS, deny(fmt.Sprintf("/srv/b%d", i), false))
		}
	}},
	// A write refusal is looked for between two grants, so here the grants are new ones beneath one that stayed.
	{"deny_write, between grants", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.FS, b.FS = []agent.FSRule{writeGrant("/srv")}, []agent.FSRule{writeGrant("/srv")}
		for i := range n {
			b.FS = append(b.FS, writeGrant(fmt.Sprintf("/srv/d%d", i)))
			a.DenyWrite = append(a.DenyWrite, agent.FSRule{Kind: agent.FSDenyWrite, Path: fmt.Sprintf("/srv/x%d", i), Resolved: fmt.Sprintf("/srv/x%d", i)})
		}
		b.DenyWrite = a.DenyWrite
	}},
	// Every refusal goes together with the entry it lay beneath, and each asks at every folder above it what the other
	// table, which has as many entries elsewhere, opens there.
	{"write refusals that go with their entries", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		for i := range n {
			at := fmt.Sprintf("/d%d", i)
			a.FS, b.FS = append(a.FS, writeGrant(at)), append(b.FS, writeGrant(fmt.Sprintf("/o%d", i)))
			a.DenyWrite = append(a.DenyWrite, refusedWrite(at+"/.vscode", at+"/.vscode"))
		}
	}},
	{"write refusals that go with their approval scopes", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		for i := range n {
			at := fmt.Sprintf("/d%d", i)
			a.FSAsk, b.FSAsk = append(a.FSAsk, askScope(at)), append(b.FSAsk, askScope(fmt.Sprintf("/o%d", i)))
			a.AskDenyWrite = append(a.AskDenyWrite, refusedWrite(at+"/.vscode", at+"/.vscode"))
		}
	}},
	{"read refusals inside write entries that go", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		for i := range n {
			at := fmt.Sprintf("/srv/d%d", i)
			env := deny(at+"/.env", false)
			a.FS, b.FS = append(a.FS, writeGrant(at), env), append(b.FS, env)
			a.Reads.Nested = append(a.Reads.Nested, agent.NestedRead{Path: env.Path, Resolved: env.Resolved, Write: at, WriteResolved: at})
		}
	}},
	{"hosts", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.Net, b.Net = oneChanged(n, func(i int) agent.NetRule { return hostRow(i, agent.VerdictAllow) })
	}},
	{"ranges", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.Net, b.Net = oneChanged(n, func(i int) agent.NetRule { return rangeRow(i*256, 24) })
	}},
	// The new row is one wide range that at least half of the others hold only together.
	{"ranges that only together cover one", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		for i := range n {
			a.Net = append(a.Net, rangeRow(i*256, 24))
		}
		b.Net = append(slices.Clone(a.Net), rangeRow(0, 24-(bits.Len(uint(n))-1)))
	}},
	{"unix sockets", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.Net, b.Net = oneChanged(n, func(i int) agent.NetRule {
			return agent.NetRule{Proto: agent.ProtoUnix, Static: true, Verdict: agent.VerdictAllow, UnixPath: fmt.Sprintf("/run/s%d", i), UnixResolved: fmt.Sprintf("/run/s%d", i)}
		})
	}},
	{"runtime grants", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.Net, b.Net = oneChanged(n, func(i int) agent.NetRule {
			x := hostRow(i, agent.VerdictAllow)
			x.Runtime, x.ExpiresAt = "capture", someTime.Add(time.Duration(i)*time.Second)
			return x
		})
	}},
	{"net.ask beside net.allow", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.NetAsk, b.NetAsk = oneChanged(n, func(i int) agent.NetRule { return hostRow(i, agent.VerdictAsk) })
		for i := range n {
			a.Net = append(a.Net, hostRow(2*n+i, agent.VerdictAllow))
		}
		b.Net = a.Net
	}},
	{"programs", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.Exec, b.Exec = oneChanged(n, func(i int) agent.ExecRule {
			p := fmt.Sprintf("/opt/t%d", i)
			return agent.ExecRule{Path: p, Resolved: p, Basename: p[5:], Verdict: agent.VerdictAllow}
		})
	}},
	{"environment names", nil, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		a.Env, b.Env = oneChanged(n, func(i int) string { return fmt.Sprintf("NAME_%d", i) })
	}},
	{"tools", []int{250, 1000, 4000}, func(_ *testing.T, a, b *agent.RuleTable, n int) {
		x, y := oneChanged(n, func(i int) string { return fmt.Sprintf("tool_%d", i) })
		a.Contract.MCP, b.Contract.MCP = served(github(&agent.MCPTools{Allow: x})).Contract.MCP, served(github(&agent.MCPTools{Allow: y})).Contract.MCP
	}},
	{"request paths", []int{250, 1000, 4000}, func(t *testing.T, a, b *agent.RuleTable, n int) {
		x, y := oneChanged(n, func(i int) string { return fmt.Sprintf("/v1/p%d", i) })
		a.HTTP, b.HTTP = sending(t, to("a", x, "GET")).HTTP, sending(t, to("a", y, "GET")).HTTP
	}},
	// 256 is the most names a DNS policy may hold (dnspolicy.MaxNames).
	{"lookup names", []int{64, 128, 256}, func(t *testing.T, a, b *agent.RuleTable, n int) {
		x, y := oneChanged(n, func(i int) string { return fmt.Sprintf("*.n%d.example", i) })
		before, after := brokered(t, x, nil), brokered(t, y, nil)
		a.DNS, a.DNSQueries, b.DNS, b.DNSQueries = before.DNS, before.DNSQueries, after.DNS, after.DNSQueries
	}},
	// 512 is the most command rules a contract may hold.
	{"command entries", []int{128, 256, 512}, func(t *testing.T, a, b *agent.RuleTable, n int) {
		x, y := oneChanged(n, func(i int) string { return fmt.Sprintf("allow:kubectl get r%d", i) })
		a.ExecCommands, b.ExecCommands = ruled(t, execmatch.IndexOptions{}, nil, x...).ExecCommands, ruled(t, execmatch.IndexOptions{}, nil, y...).ExecCommands
	}},
}

// oneChanged is n rows, and the same rows with the middle one replaced by another.
func oneChanged[T any](n int, row func(int) T) (a, b []T) {
	for i := range n {
		a = append(a, row(i))
	}
	b = slices.Clone(a)
	b[n/2] = row(n + 3)
	return a, b
}

func hostRow(i int, v agent.Verdict) agent.NetRule {
	return agent.NetRule{Host: fmt.Sprintf("h%d.example", i), Port: 443, Proto: agent.ProtoInet, Verdict: v, IPs: []netip.Addr{netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})}}
}

func rangeRow(first, bits int) agent.NetRule {
	p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(10 + first>>24), byte(first >> 16), byte(first >> 8), byte(first)}), bits)
	return agent.NetRule{CIDR: &p, Port: 443, Proto: agent.ProtoInet, Verdict: agent.VerdictAllow, Static: true}
}

func rowCount(t *agent.RuleTable) int {
	n := len(t.FS) + len(t.FSAsk) + len(t.DenyWrite) + len(t.AskDenyWrite) + len(t.Reads.Nested) + len(t.Net) + len(t.NetAsk) + len(t.Exec) + len(t.Env)
	if t.ExecCommands != nil {
		n += len(t.ExecCommands.Index.Patterns())
	}
	for _, s := range t.Contract.MCP {
		n += len(s.Tools.Allow) + len(s.Tools.Deny) + len(s.Tools.Ask)
	}
	n += len(requestRows(t)) + len(t.DNS.Allow)
	return n
}

// TestCompareWorkGrowsWithTheRows: for each kind of row in workKinds, the index reads at most a fixed number of rows for
// each row Compare is given, however many there are. It says nothing about a whole preview, which compiles both contracts
// first. A step is one row read, or one place asked that holds no row. A changed family is read twice, once each way
// (Result.NoLongerAllowed).
func TestCompareWorkGrowsWithTheRows(t *testing.T) {
	const perRow, constant = 4, 64
	for _, kind := range workKinds {
		t.Run(kind.name, func(t *testing.T) {
			sizes := kind.sizes
			if sizes == nil {
				sizes = []int{1000, 4000, 16000}
			}
			if raceEnabled {
				sizes = sizes[:2]
			}
			steps := 0
			t.Cleanup(func() { onStep = nil })
			var lastRows int
			var lastAllocs float64
			for _, n := range sizes {
				a, b := table(), table()
				kind.make(t, a, b, n)
				rows := rowCount(a) + rowCount(b)
				steps = 0
				onStep = func() { steps++ }
				results := Compare(a, b)
				onStep = nil
				readings := 1
				if slices.ContainsFunc(results, func(r Result) bool { return r.Direction != Unchanged }) {
					readings = 2
				}
				if steps == 0 || steps > perRow*rows*readings+constant {
					t.Fatalf("n=%d: %d steps for %d rows read %d time(s), want some and at most %d a row", n, steps, rows, readings, perRow)
				}
				allocs := testing.AllocsPerRun(1, func() { Compare(a, b) })
				t.Logf("n=%d: %d rows read %d time(s), %d steps, %.0f allocations", n, rows, readings, steps, allocs)
				if lastRows > 0 {
					if linear := lastAllocs * float64(rows) / float64(lastRows); allocs > 1.15*linear {
						t.Fatalf("n=%d: %.0f allocations, %.0f would be linear", n, allocs, linear)
					}
				}
				lastRows, lastAllocs = rows, allocs
			}
		})
	}
}

// TestARowIsFoundByWhatTheKeysName: a key of the index names every fact two rows must share to cover one another, so a
// lookup never misses a row that netCovers would take; and a fact that no key names still decides.
func TestARowIsFoundByWhatTheKeysName(t *testing.T) {
	base := hostRow(1, agent.VerdictAllow)
	for name, change := range map[string]func(*agent.NetRule){
		"the port": func(r *agent.NetRule) { r.Port = 80 }, "the host": func(r *agent.NetRule) { r.Host = "other.example" },
		"the verdict": func(r *agent.NetRule) { r.Verdict = agent.VerdictAsk }, "the runtime's mark": func(r *agent.NetRule) { r.Runtime = "capture" },
		"static": func(r *agent.NetRule) { r.Static = true }, "the live fence": func(r *agent.NetRule) { r.Fence = true },
	} {
		for _, ranged := range []bool{false, true} {
			x := base
			if ranged {
				if name == "the host" { // a range's host is its own text again and decides nothing
					continue
				}
				x = rangeRow(0, 24)
				x.Static = false
			}
			y := x
			change(&y)
			ix := newNetIndex(newNetList([]agent.NetRule{x}).rows)
			if !ix.covers(netAuthority(x)) {
				t.Errorf("ranged %v: the row itself is not found", ranged)
			}
			if ix.covers(netAuthority(y)) {
				t.Errorf("ranged %v: a row that differs in %s is found", ranged, name)
			}
		}
	}
}

// TestSubsetReadsTheSecondList: subset is slices.Contains of each member, with the list read once.
func TestSubsetReadsTheSecondList(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	seen := map[bool]int{}
	for range 5000 {
		x, y := randomNames(r), append(randomNames(r), randomNames(r)...)
		want := !slices.ContainsFunc(x, func(v string) bool { return !slices.Contains(y, v) })
		seen[want]++
		if got := subset(x, y); got != want {
			t.Fatalf("subset(%q, %q) = %v", x, y, got)
		}
	}
	if len(slices.Collect(maps.Keys(seen))) != 2 {
		t.Fatalf("one answer only: %v", seen)
	}
}
