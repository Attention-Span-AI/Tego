// SPDX-License-Identifier: AGPL-3.0-only

package syslookup

import (
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ResolverRule is the rule a net line carries on a query to a resolver the run has, in every tier, a watched one too:
// the engine's own word for it (agent.ResolverRule, which this package does not import).
const ResolverRule = "net.resolver"

// LookupProbeRule is the rule of a name lookup's address probe the runtime made on a socket it had first shut for
// sending (agent.LookupProbeRule, which this package does not import): the program learned whether there is a route, and
// nothing can go to the address, so the line names no place the run connected to.
const LookupProbeRule = "net.lookup-probe"

// Connect is what a net line says of a connect, as LookupAttempt reads it.
type Connect struct {
	Dst, Proto, Rule string
	// Op is the line's op: "" or "connect" for a connect(2).
	Op string
	// Minor is the run's record revision (run_start.record_minor), 0 when it states none.
	Minor int
}

// LookupAttempt reports whether a refused net line is a name lookup's address probe and nothing else: a UDP connect,
// which sends nothing itself, that the default refused (rule unmatched), to a port no service uses: 0, and on another
// machine 9 or 65535. Every reader counts such a refusal apart from what the agent tried, and none leaves it out.
//
// A record from before revision 42 may lack the op that tells a datagram from a connect. There only port 0 is certain,
// since the kernel sends no datagram to it.
func LookupAttempt(c Connect) bool {
	if c.Proto != "udp" || c.Rule != "unmatched" || c.Op != "" && c.Op != "connect" {
		return false
	}
	i := strings.LastIndexByte(c.Dst, ':')
	if i <= 0 {
		return false
	}
	host := c.Dst[:i]
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return false // a bare IPv6 address with no port
	}
	switch c.Dst[i+1:] {
	case "0":
		return true
	case "9", "65535":
		return c.Minor >= record.MinorAttemptMarks && !thisMachine(host)
	}
	return false
}

// UnspecRule is the rule the supervisor writes on connect(fd, {AF_UNSPEC}): the defined request to dissolve a socket's
// association, which names no destination (its line's dst is "unspec").
const UnspecRule = "net.unspec"

// UnspecSendRule is the rule the supervisor writes in an observe run on a send (sendto, sendmsg, sendmmsg) whose address
// is AF_UNSPEC (GAPS C61). The call was continued: an attempted send whose destination and result were not established
// (IPv4 UDP or raw sockets can use the sockaddr_in behind the family word; IPv6 UDP can use its existing peer), so
// the line's dst "unspec" names no address the record holds. It is no disconnect (UnspecRule is
// connect(2)'s alone), so NoPlace is false for it, and every reader names it UnreadSendPlace.
const UnspecSendRule = "net.unspec-send"

// UnreadSendPlace is how the receipt and the dashboard label an UnspecSendRule attempt whose destination and result
// were not established. It has no ':' or parenthesis, so it reads as one name wherever a destination is split into
// host and port.
const UnreadSendPlace = "unread address, AF_UNSPEC send"

// PlaceOf is the place a net line to dst under rule names: UnreadSendPlace for a send whose address was AF_UNSPEC and was
// continued, else dst.
func PlaceOf(dst, rule string) string {
	if rule == UnspecSendRule {
		return UnreadSendPlace
	}
	return dst
}

// Sockets are the unix sockets the C library and system services open on their own for name, user and host lookups
// (nscd, systemd's userdb and resolved, the D-Bus system bus): record.SystemLookupSockets, the one list, which the
// reason file's writer reads too.
var Sockets = record.SystemLookupSockets

// IsSocket reports whether target (a dst or refused target, "unix:<path>" or a bare path) names one of Sockets, or a
// user's D-Bus session bus (/run/user/<uid>/bus), which desktop libraries open on their own in the same way.
func IsSocket(target string) bool { return record.IsSystemLookupSocket(target) }

// Resolver reports whether a line to dst under rule is a DNS lookup: the engine named it a query to a resolver
// (ResolverRule), or it goes to port 53 on this machine, a local stub resolver, which a run under net.dns.mode off or
// broker is refused. Port 53 of any other address is a connect like any other: any server can listen there, and read
// from the port alone an attacker's would be routine, on every try, right after a key read. A unix socket and a bare
// IPv6 address have no port.
func Resolver(dst, rule string) bool {
	if rule == ResolverRule {
		return true
	}
	if strings.HasPrefix(dst, "unix:") {
		return false
	}
	i := strings.LastIndexByte(dst, ':')
	if i <= 0 || dst[i+1:] != "53" {
		return false
	}
	host := dst[:i]
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return false // a bare IPv6 address with no port
	}
	return thisMachine(host)
}

// thisMachine reports whether host is a loopback address or localhost. Only digits and dots after 127: a name that
// starts the same way is someone else's machine.
func thisMachine(host string) bool {
	h := strings.TrimPrefix(strings.Trim(host, "[]"), "::ffff:")
	if h == "localhost" || h == "::1" {
		return true
	}
	return strings.HasPrefix(h, "127.") && strings.Trim(h, "0123456789.") == ""
}

// LocalSocket reports whether dst, as a line names it, is a Unix socket: a place on this machine that no other machine
// reaches. The leak rule's readers take a send to one for no leak: a tool that reads its own settings and talks to its own
// daemon (docker) looks like that. A loopback port is not counted here: a proxy or a relay listens on one.
func LocalSocket(dst string) bool { return strings.HasPrefix(dst, "unix:") }

// Routine reports whether a line to dst under rule is a routine system lookup: a system lookup socket (IsSocket) or a
// DNS lookup (Resolver).
func Routine(dst, rule string) bool { return IsSocket(dst) || Resolver(dst, rule) }

// ResolverSet is the DNS resolvers a run was given, as its start line records them (run_start.resolvers, record
// revision 43): the machine's own nameservers, wherever that machine is. A run under net.dns.mode off or broker is refused
// the resolver of /etc/resolv.conf with no engine word on the line, and a LAN address is a connect to any other reader;
// the set is what says the destination was the run's configured resolver. The set is empty for a ledger without the field
// (an older revision, or a run with no resolver), and every reader then keeps the rule it had. This package is pure text
// handling, so the set holds canonical address:port strings (resolverKey), not parsed addresses.
type ResolverSet map[string]struct{}

// resolverKey is dst, "address:port" as a line or the start line writes it, in one spelling: an IPv6 address in brackets and
// lower case, an IPv4-mapped one as the IPv4 address. "" for anything else (no port, a bare IPv6 address, a socket path).
func resolverKey(dst string) string {
	i := strings.LastIndexByte(dst, ':')
	if i <= 0 || strings.HasPrefix(dst, "unix:") {
		return ""
	}
	host, port := dst[:i], dst[i+1:]
	if port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
		return ""
	}
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return ""
		}
		host = strings.ToLower(host[1 : len(host)-1])
		if !strings.Contains(host, ":") {
			return ""
		}
		if v4, ok := strings.CutPrefix(host, "::ffff:"); ok && strings.Contains(v4, ".") {
			return v4 + ":" + port
		}
		return "[" + host + "]:" + port
	}
	if host == "" || strings.Contains(host, ":") {
		return "" // a bare IPv6 address has no port to read
	}
	return strings.ToLower(host) + ":" + port
}

// NewResolverSet reads the list of run_start.resolvers: each entry address:port; one that is not is left out.
func NewResolverSet(list []string) ResolverSet {
	var s ResolverSet
	for _, r := range list {
		if k := resolverKey(r); k != "" {
			if s == nil {
				s = ResolverSet{}
			}
			s[k] = struct{}{}
		}
	}
	return s
}

// Has reports whether dst, a destination as a line writes it ("192.0.2.53:53", "[2001:db8::53]:53"), is one of the
// resolvers, by address and port: the same address on another port is no resolver the run was given.
func (s ResolverSet) Has(dst string) bool {
	if len(s) == 0 {
		return false
	}
	k := resolverKey(dst)
	if k == "" {
		return false
	}
	_, ok := s[k]
	return ok
}

// ResolverIn is Resolver for a run whose start line names its resolvers: a line to one of them is a DNS lookup too.
func ResolverIn(dst, rule string, set ResolverSet) bool { return Resolver(dst, rule) || set.Has(dst) }

// RoutineIn is Routine for a run whose start line names its resolvers.
func RoutineIn(dst, rule string, set ResolverSet) bool {
	return IsSocket(dst) || ResolverIn(dst, rule, set)
}

// NoPlace reports whether a line to dst under rule names no place: an AF_UNSPEC connect (dst "unspec", or rule
// UnspecRule), which dissolves a socket's association (glibc's getaddrinfo resets every probe socket so), a name lookup's
// address probe (rule LookupProbeRule), whose dst is an address nothing can be sent to on that socket, or a netlink
// socket, the kernel's own (dst "family(16)", AF_NETLINK, which the dashboard names "netlink"), where the C library
// reads the machine's addresses and routes. Any other family is a place: a vsock (family 40) can carry the run's data
// off the machine as well as an address can. It is no system lookup (Routine): the receipt counts the two apart, and
// the dashboard folds both away. A send an observe run continued (UnspecSendRule) is no such call. It reads no verdict, and a refused line is no routine call: the supervisor writes dst
// "unspec" for a send whose address is AF_UNSPEC too, which it refuses (R4), and a refused family(16) line for a
// netlink send that is no route query. Every reader keeps such a line as a refusal and names it as no place.
func NoPlace(dst, rule string) bool {
	if rule == UnspecSendRule {
		return false // an attempted send whose destination and result were not established stays visible
	}
	return rule == UnspecRule || rule == LookupProbeRule || dst == "unspec" || dst == "family(16)" || dst == "netlink"
}
