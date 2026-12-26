// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// namedRule is a contract's entry for a name over proto, whose addresses came from Tego's own lookup.
func namedRule(raw, host string, port int, proto string, ips ...string) agent.NetRule {
	r := netRule(raw, host, port, ips...)
	r.Proto, r.Static = proto, false
	return r
}

// TestARefusedAddressSaysWhatItIsToTheAllowedNames: a refusal on a port the rules allow for a name says when none of
// Tego's lookups returned the address. The refusal itself stays: the errno, the rule and the reason are the ones of any
// address no entry names.
func TestARefusedAddressSaysWhatItIsToTheAllowedNames(t *testing.T) {
	api := namedRule("tcp://api.example.com:443", "api.example.com", 443, agent.ProtoTCP, "93.184.216.34", "2001:db8::1")
	api.IPs = append(api.IPs, netip.MustParseAddr("93.184.216.35"))
	for _, tc := range []struct {
		name  string
		rules []agent.NetRule
		dst   string
		udp   bool
		what  string
	}{
		{name: "an address the lookups did not return", rules: []agent.NetRule{api}, dst: "203.0.113.9:443",
			what: "an address Tego's own lookups of api.example.com did not return"},
		{name: "two names on the port", rules: []agent.NetRule{api, namedRule("b.example:443", "b.example", 443, agent.ProtoInet, "192.0.2.1")},
			dst: "203.0.113.9:443", what: "an address Tego's own lookups of api.example.com and b.example did not return"},
		{name: "four names on the port", rules: []agent.NetRule{api, namedRule("b.example:443", "b.example", 443, agent.ProtoInet, "192.0.2.1"),
			namedRule("c.example:443", "c.example", 443, agent.ProtoInet), namedRule("d.example:443", "d.example", 443, agent.ProtoInet)},
			dst: "203.0.113.9:443", what: "an address Tego's own lookups of api.example.com, b.example and 2 more did not return"},
		{name: "another port", rules: []agent.NetRule{api}, dst: "203.0.113.9:8443"},
		{name: "UDP to an address of no name", rules: []agent.NetRule{api}, dst: "203.0.113.9:443", udp: true},
		{name: "loopback", rules: []agent.NetRule{api}, dst: "127.0.0.1:443"},
		{name: "an entry that names an address", rules: []agent.NetRule{netRule("192.0.2.1:443", "192.0.2.1", 443, "192.0.2.1")}, dst: "203.0.113.9:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ap := netip.MustParseAddrPort(tc.dst)
			f := newFake()
			f.sockType, f.sockDomain = unix.SOCK_STREAM, unix.AF_INET
			if tc.udp {
				f.sockType, f.sockProto = unix.SOCK_DGRAM, unix.IPPROTO_UDP
			}
			sa := sockaddrIn4(ap.Addr().String(), ap.Port())
			f.put(0x40000, sa)
			l, sink := newTestLoop(t, f, testPolicy(tc.rules, nil, nil))
			l.handle(notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(sa))))
			if got, ok := f.lastResp(); !ok || got.Error != -int32(unix.EACCES) || len(f.connects) != 0 {
				t.Fatalf("response = %+v, connects %v, want one EACCES and nothing connected", got, f.connects)
			}
			ev := sink.one(t)
			var p record.NetPayload
			if err := ev.DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			if ev.Rule != ruleUnmatched || ev.Reason != record.ReasonNetNotAllowed || p.Dst != tc.dst || p.Host != "" {
				t.Errorf("line = %s %s %+v, want the refusal of any address no entry names", ev.Rule, ev.Reason, p)
			}
			if p.What != tc.what {
				t.Errorf("what %q, want %q", p.What, tc.what)
			}
			if err := ev.Validate(); err != nil {
				t.Errorf("the line does not validate: %v", err)
			}
		})
	}
}

// TestARefusedAddressIsReadAgainstTheLiveAnswers: the names' addresses are the ones of the latest lookups, not the ones
// the run started with.
func TestARefusedAddressIsReadAgainstTheLiveAnswers(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	api := namedRule("tcp://api.example.com:443", "api.example.com", 443, agent.ProtoTCP, "93.184.216.34")
	api.ResolvedAt = now
	rules := []agent.NetRule{api}
	lookup := &rebindResolver{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.9")}}
	set := dns.NewSet(rules, nil, dns.Options{Lookup: lookup, MinTTL: time.Second, Now: func() time.Time { return now }})
	pol := testPolicy(rules, nil, nil)
	pol.Resolver = set
	now = now.Add(time.Hour)
	if err := set.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := &compiled{pol: pol}
	const stranger = "an address Tego's own lookups of api.example.com did not return"
	for addr, want := range map[string]string{
		"203.0.113.9:443":   "",
		"203.0.113.10:443":  stranger,
		"93.184.216.34:443": stranger, // the answer of an hour ago, kept five minutes (ADR 0176)
	} {
		if got := c.aboutRefused(netip.MustParseAddrPort(addr), protoTCP, nil, lookedUp); got != want {
			t.Errorf("%s after the refresh: %q, want %q", addr, got, want)
		}
	}
}
