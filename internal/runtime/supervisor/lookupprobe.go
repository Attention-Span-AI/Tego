// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"errors"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// lookupProbePorts are the ports a C library or a language runtime connects a UDP socket to, for each address a name
// lookup returned, to learn whether the kernel has a route and which source address it would use (RFC 6724): 0 is
// glibc's when the caller names no service, 9 is Go's, 65535 musl's. With a named service glibc takes the service's own
// port, which is a probe's only where an entry names it for TCP (isLookupProbe).
var lookupProbePorts = []uint16{0, 9, 65535}

// relayLookupProbe makes a lookup's address probe for the agent and reports whether it answered the notification
// (ADR 0041, note of 2026-12-25): a UDP connect to a probe's port that no entry admits, on a socket that can neither
// send nor hear a datagram afterwards. False leaves the connect to the refusal it has without this. A connect refused by
// anything but the want of an entry (a deny, a built-in rule, a models[] guard, a live block), one an observe run
// records, and one whose address the kernel would not take as given are never probes.
//
// The connect itself sends nothing, but it is the only decision a UDP socket's later datagrams get (R13a), and it gives
// the socket a local port to hear on. So both directions are shut first, on the open file description every duplicate
// shares (shutBothWays).
func (l *Loop) relayLookupProbe(n *notif, c *compiled, t *target, d dest, raw []byte) bool {
	if t.dec.allowed || t.dec.rule != ruleUnmatched || c.pol.Observe || !l.isLookupProbe(c, t, d) {
		return false
	}
	if shortAddrErr(addrlenErr(socklen(n.args[2])), raw, socklen(n.args[2])) != nil {
		return false
	}
	// liveNet leaves a destination nothing admits under its own refusal, so the blocks are asked here, under the name that
	// a TCP connect to the address is decided by.
	host, _ := l.namedAs(c, d.ap, protoTCP)
	if _, blocked := c.liveInetAsked(d.ap, host); blocked {
		return false
	}
	tier := c.pol.Rules.Tier
	rootTier := tier == backend.TierCgroup || tier == backend.TierBPFLSM
	if rootTier && l.grantProbe == nil {
		return false // the run's connect4/6 would refuse the relayed connect
	}
	if !l.valid(n) {
		return true // E31: the notification must still be live immediately before the duplicate is used
	}
	if l.sourceRouted(c, t) {
		return false
	}
	made := false // written by the relay's goroutine, read only once its result is in
	res, out := l.relay(n, t, func(dup int) resp {
		if err := l.shutBothWays(dup); err != nil {
			l.log.Debug("supervisor: a lookup probe's socket is not one that can be shut", "err", err)
			return respErrno(refusalErrno)
		}
		if rootTier {
			// Only now, on a socket that can send nothing: the credit also admits a datagram the agent addresses to
			// this place on this socket, which then fails with EPIPE and leaves the connect below refused.
			id, err := l.k.SocketID(dup)
			var revoke Revoke
			if err == nil {
				revoke, err = l.grantProbe(n.done, id.cookie, spelledAs(d)) // a cookie of 0 is refused there
			}
			if err != nil {
				l.log.Debug("supervisor: no kernel grant for a lookup probe", "err", err)
				return respErrno(refusalErrno)
			}
			defer l.withdraw(revoke)
		}
		made = true
		return respResult(0, l.k.ConnectRaw(dup, raw))
	})
	probe := verdictOf{rule: ruleLookupProbe, allowed: true}
	switch out {
	case relayDone:
		if !made {
			l.refuseNet(n, d, t.proto, t.dec)
			return true
		}
		l.respond(n, res)
		dec, v := l.kernelDecided(n, d, t.proto, res, probe)
		l.emitNet(n, c, d, t.proto, dec, v, l.answeredMarks(n))
	case relayOrphaned:
		l.emitNet(n, c, d, t.proto, probe, netVerdict(d, probe), netMarks{resultUnknown: true})
	case relayLimited:
		l.refuseNet(n, d, t.proto, refuse(ruleRelayLimit))
	}
	return true
}

// spelledAs is an IP destination in its sockaddr's own family, which chooses the kernel program that decides it: d.ap has
// lost the IPv4-mapped form of an AF_INET6 address (parseSockaddr).
func spelledAs(d dest) netip.AddrPort {
	if d.family == unix.AF_INET6 {
		return netip.AddrPortFrom(netip.AddrFrom16(d.ap.Addr().As16()), d.ap.Port())
	}
	return d.ap
}

// isLookupProbe reports whether a connect has a lookup probe's shape: a plain UDP socket of an IP domain, each read
// from the socket itself (one that could not be read is no probe), to a concrete address on a probe's port: one that is
// no service's, or one an entry of net.allow or net.ask names for TCP at this address. A program that means to talk UDP
// there gets the connect and EPIPE at its first send.
func (l *Loop) isLookupProbe(c *compiled, t *target, d dest) bool {
	if !d.isInet() || d.ap.Addr().Unmap().IsUnspecified() || t.sockType != unix.SOCK_DGRAM || t.sockProto != unix.IPPROTO_UDP {
		return false
	}
	if !slices.Contains(lookupProbePorts, d.ap.Port()) && !l.namedFor(c, d.ap, protoTCP) {
		return false
	}
	dom, err := l.k.SockDomain(t.dup)
	return err == nil && (dom == unix.AF_INET || dom == unix.AF_INET6)
}

// errProbeSocket is a socket shutBothWays leaves alone or could not make safe: one in use, one with data queued, or one
// that kept another filter.
var errProbeSocket = errors.New("the socket is in use, has data queued, or did not take the shutdown or the filter")

// shutBothWays shuts an unused UDP socket for sending and for receiving. nil means no datagram leaves it and none is
// delivered to it from now on, whatever address it is connected to later, through any duplicate and from any thread. An
// ICMP error is no datagram of UDP's and still reaches it.
//
// The shutdown flag alone does not give the first: the kernel reads it only where it allocates a datagram's first buffer.
// Data corked before the shutdown (UDP_CORK, MSG_MORE) can still grow and leave, and an IPv4 connect moves it to the
// connected address. So the queue must be empty after the shutdown. It then stays empty: corking and shutdown take the
// same socket lock, and every buffer of a corked datagram is charged to the count SendQueue reads.
//
// The two checks before the shutdown keep it from a socket the agent uses: a bound or connected one has a local port,
// which connect's AF_UNSPEC reset clears again. getpeername cannot say so, since it answers ENOTCONN for a socket
// connected to port 0.
//
// Receiving is shut by a filter the kernel holds locked (DropReceived), since shutdown(SHUT_RD) stops no datagram. It
// comes last: until the connect a socket with no local port has nothing to hear on.
func (l *Loop) shutBothWays(fd int) error {
	if port, err := l.k.LocalPort(fd); err != nil || port != 0 {
		return errors.Join(errProbeSocket, err)
	}
	if queued, err := l.k.SendQueue(fd); err != nil || queued != 0 {
		return errors.Join(errProbeSocket, err)
	}
	if err := l.k.ShutSend(fd); err != nil && !errors.Is(err, unix.ENOTCONN) {
		return errors.Join(errProbeSocket, err) // ENOTCONN is the answer for an unconnected socket, whose flag is set
	}
	if queued, err := l.k.SendQueue(fd); err != nil || queued != 0 {
		return errors.Join(errProbeSocket, err)
	}
	if err := l.k.DropReceived(fd); err != nil {
		return errors.Join(errProbeSocket, err)
	}
	return nil
}
