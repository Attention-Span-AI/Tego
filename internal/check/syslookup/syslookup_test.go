// SPDX-License-Identifier: AGPL-3.0-only

package syslookup

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func TestRoutine(t *testing.T) {
	const off = "unmatched"
	for _, c := range []struct {
		dst, rule string
		want      bool
	}{
		{"unix:/var/run/nscd/socket", off, true},
		{"/run/nscd/socket", off, true},
		{"unix:/run/systemd/userdb/io.systemd.Multiplexer", off, true},
		{"unix:/run/systemd/resolve/io.systemd.Resolve", off, true},
		{"unix:/run/dbus/system_bus_socket", off, true},
		{"unix:/run/user/1000/bus", off, true},
		{"unix:/run/user/1000/bus2", off, false},
		{"/run/user/x/bus", off, false},
		{"unix:/var/run/docker.sock", off, false},
		{"unix:/tmp/agent.sock", off, false},
		// Port 53 on this machine is a stub resolver, whatever the line's rule.
		{"127.0.0.53:53", ResolverRule, true},
		{"127.0.0.53:53", off, true},
		{"[::1]:53", off, true},
		{"[::ffff:127.0.0.53]:53", off, true},
		{"localhost:53", off, true},
		// Anywhere else only the engine's word makes it a lookup: the port says nothing.
		{"8.8.8.8:53", ResolverRule, true},
		{"[2001:db8::53]:53", ResolverRule, true},
		{"dns.google:53", ResolverRule, true},
		{"8.8.8.8:53", off, false},
		{"203.0.113.9:53", off, false},
		{"203.0.113.9:53", "net[203.0.113.9:53]", false},
		{"[2001:db8::53]:53", off, false},
		{"dns.google:53", off, false},
		{"127.attacker.example:53", off, false},
		{"127.0.0.1:9821", off, false},
		{"10.0.0.1:530", off, false},
		{"fe80::53", off, false},
		{"", off, false},
	} {
		if got := Routine(c.dst, c.rule); got != c.want {
			t.Errorf("Routine(%q, %q) = %v, want %v", c.dst, c.rule, got, c.want)
		}
	}
}

// TestNoPlace: an AF_UNSPEC connect and a netlink socket name no place, whatever their verdict; every other destination
// does, a unix socket, an address and any other family included (a vsock, family 40, can carry the run's data).
func TestNoPlace(t *testing.T) {
	for _, c := range []struct {
		dst, rule string
		want      bool
	}{
		{"unspec", UnspecRule, true},
		{"unspec", "unmatched", true},
		{"unspec", "", true},
		{"family(16)", "route-query", true},
		{"family(16)", "route-change", true},
		{"family(16)", "unmatched", true},
		{"netlink", "", true}, // the dashboard's name for family(16)
		{"", UnspecRule, true},
		{"203.0.113.9:9", LookupProbeRule, true},
		{"203.0.113.9:9", "unmatched", false},
		{"family(40)", "unmatched", false},
		{"family(1)", "unmatched", false},
		{"family(160)", "unmatched", false},
		{"family(16", "unmatched", false},
		{"unix:/tmp/agent.sock", "unmatched", false},
		{"unix:unspec", "unmatched", false},
		{"203.0.113.9:443", "unmatched", false},
		{"unspec:443", "unmatched", false},
		{"netlink.example:443", "unmatched", false},
		{"", "unmatched", false},
	} {
		if got := NoPlace(c.dst, c.rule); got != c.want {
			t.Errorf("NoPlace(%q, %q) = %v, want %v", c.dst, c.rule, got, c.want)
		}
		if c.want && Routine(c.dst, c.rule) {
			t.Errorf("Routine(%q, %q): a socket that names no place is no system lookup", c.dst, c.rule)
		}
	}
}

// TestResolverRuleIsTheEngines: the classifier reads the rules the engine writes, which it cannot import.
func TestResolverRuleIsTheEngines(t *testing.T) {
	if LookupProbeRule != agent.LookupProbeRule {
		t.Errorf("LookupProbeRule = %q, the engine writes %q", LookupProbeRule, agent.LookupProbeRule)
	}
	if ResolverRule != agent.ResolverRule {
		t.Errorf("ResolverRule = %q, the engine writes %q", ResolverRule, agent.ResolverRule)
	}
}

// SSSD's user and group pipe is opened by glibc's sss module on its own, like nscd's socket: a refused one is a routine lookup.
func TestSSSDUserPipeIsARoutineLookup(t *testing.T) {
	for _, target := range []string{"unix:/var/lib/sss/pipes/nss", "/var/lib/sss/pipes/nss"} {
		if !IsSocket(target) {
			t.Errorf("%s is not a routine lookup", target)
		}
	}
	if IsSocket("unix:/var/lib/sss/pipes/private/sbus-dp_example") {
		t.Error("an SSSD private pipe is a routine lookup")
	}
}

// TestLookupAttempt: only a refused UDP connect the default made, on a port no service uses, is a name lookup's for
// certain. A record from before the send op is certain for port 0 alone.
func TestLookupAttempt(t *testing.T) {
	sure := Connect{Dst: "203.0.113.9:9", Proto: "udp", Rule: "unmatched", Minor: record.MinorAttemptMarks}
	for _, c := range []struct {
		name string
		set  func(*Connect)
		want bool
	}{
		{"port 9", func(*Connect) {}, true},
		{"named op", func(c *Connect) { c.Op = "connect" }, true},
		{"port 65535, IPv6", func(c *Connect) { c.Dst = "[2001:db8::9]:65535" }, true},
		{"port 0 in an old record", func(c *Connect) { c.Dst, c.Minor = "203.0.113.9:0", 0 }, true},
		{"port 0 on this machine", func(c *Connect) { c.Dst = "127.0.0.2:0" }, true},
		{"port 9 in an old record", func(c *Connect) { c.Minor-- }, false},
		{"port 9 on this machine", func(c *Connect) { c.Dst = "127.0.0.1:9" }, false},
		{"a datagram", func(c *Connect) { c.Op = record.NetOpSend }, false},
		{"TCP", func(c *Connect) { c.Proto = "tcp" }, false},
		{"a service's port", func(c *Connect) { c.Dst = "203.0.113.9:443" }, false},
		{"a live block's refusal", func(c *Connect) { c.Rule = "live.block[net:203.0.113.9]" }, false},
		{"a bare IPv6 address", func(c *Connect) { c.Dst = "2001:db8::9" }, false},
		{"no port", func(c *Connect) { c.Dst = "203.0.113.9" }, false},
	} {
		in := sure
		c.set(&in)
		if got := LookupAttempt(in); got != c.want {
			t.Errorf("%s: LookupAttempt(%+v) = %t, want %t", c.name, in, got, c.want)
		}
	}
}

// TestResolverSet: a destination the run's start line names as its resolver is a lookup, by address and port, wherever the
// machine lies; the same address on another port, another address, a unix socket and a run with no list are not.
func TestResolverSet(t *testing.T) {
	set := NewResolverSet([]string{"192.0.2.53:53", "[2001:db8::53]:53", "not-an-address", "198.51.100.7:5353"})
	for _, c := range []struct {
		dst, rule string
		want      bool
	}{
		{"192.0.2.53:53", "unmatched", true},
		{"192.0.2.53:53", "net[192.0.2.53:53]", true},
		{"[2001:db8::53]:53", "unmatched", true},
		{"[::ffff:192.0.2.53]:53", "unmatched", true},
		{"198.51.100.7:5353", "unmatched", true},
		{"192.0.2.53:443", "unmatched", false},
		{"192.0.2.54:53", "unmatched", false},
		{"198.51.100.7:53", "unmatched", false},
		{"unix:/tmp/192.0.2.53:53", "unmatched", false},
		{"dns.example:53", "unmatched", false},
		{"192.0.2.53", "unmatched", false},
		{"127.0.0.53:53", "unmatched", true}, // this machine's own stub, as before
	} {
		if got := ResolverIn(c.dst, c.rule, set); got != c.want {
			t.Errorf("ResolverIn(%q, %q) = %t, want %t", c.dst, c.rule, got, c.want)
		}
		if got := RoutineIn(c.dst, c.rule, set); got != c.want {
			t.Errorf("RoutineIn(%q, %q) = %t, want %t", c.dst, c.rule, got, c.want)
		}
	}
	var none ResolverSet
	if ResolverIn("192.0.2.53:53", "unmatched", none) || none.Has("192.0.2.53:53") || len(NewResolverSet(nil)) != 0 {
		t.Error("a run with no list names no resolver")
	}
	if !RoutineIn("unix:/var/run/nscd/socket", "unmatched", none) {
		t.Error("a system lookup socket is routine with or without a list")
	}
}

// TestLocalSocket: a Unix socket by path or by abstract name, and nothing that has an address or a port.
func TestLocalSocket(t *testing.T) {
	for dst, want := range map[string]bool{"unix:/var/run/docker.sock": true, "unix:@relay": true, "127.0.0.1:3128": false, "[::1]:80": false,
		"localhost:80": false, "unix.example:443": false, "": false} {
		if LocalSocket(dst) != want {
			t.Errorf("LocalSocket(%q) = %v", dst, !want)
		}
	}
}
