// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/fifo"
	"github.com/attention-span-ai/tego/internal/platform/sockdiag"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// net.own_servers (ADR 0206): the agent runs TCP servers of its own on this computer, on any port, and connects to them
// and to nothing else that listens here. This loop makes every TCP bind of the run itself, so it knows the run's sockets
// by their cookies, and asks the kernel who listens before a connect no entry admits.
//
// Two sockets listen on one port only where both carry SO_REUSEPORT. No TCP socket of the run ever does while the key is
// on (ownOption, ownBind), so the kernel's own check at bind and at listen keeps a program outside the run off a port the
// run listens on, and the run off a port such a program listens on, in either order.

const (
	// ownBacklog is the shortest queue a server of the run gets. A connect that finds the queue full waits in the kernel
	// for its next try a second later, which connectOwn cannot allow; the kernel cuts this to net.core.somaxconn.
	ownBacklog = 4096
	// ownConnectTry is how long one connect to a server of the run may stay unanswered: well below the second after which
	// the kernel sends the request again, to whoever listens there by then.
	ownConnectTry = 100 * time.Millisecond
	// ownConnectWait is how long a blocking connect goes on trying a server that takes no connection.
	ownConnectWait = 10 * time.Second
	// ownPoll is how often a connection that is being made is looked at.
	ownPoll = time.Millisecond
	// ownFarTries is how many looks the server's end of a new connection gets to appear.
	ownFarTries = 20
)

var (
	loopback4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	loopback6 = netip.IPv6Loopback()
	// unspecAddr dissolves a socket's connection (connect(2), AF_UNSPEC).
	unspecAddr = make([]byte, unix.SizeofSockaddrInet4)
)

// ownSockets are the TCP sockets this loop bound for the run, by cookie. A cookie is never used again, so a closed
// socket's is simply never met; past the bound the oldest is dropped, and its server is then no longer reached.
type ownSockets struct {
	mu       sync.Mutex
	byCookie *fifo.Map[uint64, ownSocket]
	turn     sync.Mutex // held for each bind and listen (inTurn)
}

type ownSocket struct {
	// both says the program asked for all addresses of IPv4 and IPv6 and was bound to 127.0.0.1 (ownBind).
	both bool
}

func (o *ownSockets) add(cookie uint64, s ownSocket) {
	if cookie == 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.byCookie == nil {
		o.byCookie = fifo.New[uint64, ownSocket](maxListenerBindings)
	}
	o.byCookie.Put(cookie, s)
}

func (o *ownSockets) get(cookie uint64) (ownSocket, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s, ok := o.byCookie.Get(cookie)
	return s, ok
}

func (o *ownSockets) forget(cookie uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.byCookie != nil {
		o.byCookie.Delete(cookie)
	}
}

func (o *ownSockets) clear() {
	o.mu.Lock()
	o.byCookie = nil
	o.mu.Unlock()
}

// ownTCP is the kernel seam for a TCP socket net.own_servers speaks of: one of IPv4 or IPv6 in this process's network
// namespace, the only one the kernel's answers are about. Anything that cannot be read is no such socket.
func (l *Loop) ownTCP(c *compiled, t *target) (ownKernel, bool) {
	k, ok := l.k.(ownKernel)
	if !ok || !c.ownServers || t.sockType != unix.SOCK_STREAM || t.sockProto != unix.IPPROTO_TCP ||
		!l.socketDomainIs(t, unix.AF_INET) && !l.socketDomainIs(t, unix.AF_INET6) {
		return nil, false
	}
	same, err := k.SameNetwork(t.dup)
	return k, err == nil && same
}

// ownPlan is a bind of the run's as this loop makes it.
type ownPlan struct {
	raw  []byte // the address to bind, the program's own bytes where it named a loopback address
	sock ownSocket
	// admits says net.own_servers admits the bind; without it only the contract's entries can.
	admits bool
}

// ownBind plans a TCP bind under net.own_servers, and reports false for a socket the key says nothing about. A bind to
// all addresses is made on this computer's own: 127.0.0.1, which an IPv6 socket that takes both families spells
// ::ffff:127.0.0.1, or ::1 for one that takes IPv6 alone. A thread that changes IPV6_V6ONLY meanwhile gets the kernel's
// EINVAL, or ::1.
func (l *Loop) ownBind(c *compiled, t *target, d dest, raw []byte) (ownPlan, bool) {
	k, ok := l.ownTCP(c, t)
	// The option can only be on a socket that was made outside the run.
	if !ok || k.SetSockopt(t.dup, unix.SOL_SOCKET, unix.SO_REUSEPORT, 0) != nil {
		return ownPlan{}, false
	}
	p := ownPlan{raw: raw, admits: agent.OwnServerBind(d.ap.Addr())}
	if !p.admits || !d.ap.Addr().IsUnspecified() {
		return p, true
	}
	at := loopback4
	if d.ap.Addr().Is6() {
		if only, err := k.Sockopt(t.dup, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY); err == nil && only != 0 {
			at = loopback6
		} else {
			p.sock.both = true
		}
	}
	p.raw = relaySockaddr(netip.AddrPortFrom(at, d.ap.Port()), d.family)
	return p, true
}

// bindOwn makes a bind the key admits, with the rights of the program that asked. This process may hold more, and the key
// names no port: it gives nobody one below 1024 they could not bind themselves.
func (l *Loop) bindOwn(n *notif, fd int, sa []byte) error {
	k, ok := l.k.(ownKernel)
	creds, err := l.k.Creds(n.pid)
	if !ok || err != nil {
		l.log.Debug("supervisor: the task's credentials could not be read", "tid", n.pid, "err", err)
		return unix.EACCES
	}
	if !l.valid(n) { // R2: they are the task's only while it waits
		return unix.EINTR
	}
	return k.BindAs(fd, creds, sa)
}

// rememberOwn keeps the socket this loop has just bound as one of the run's, and returns the address it has: the port
// the kernel picked, and the loopback address where the program asked for all of them.
func (l *Loop) rememberOwn(fd int, s ownSocket) string {
	k, ok := l.k.(ownKernel)
	if !ok {
		return ""
	}
	cookie, err := k.SocketCookie(fd)
	if err != nil {
		return "" // its listen is refused
	}
	l.own.add(cookie, s)
	raw, err := k.SocketNameRaw(fd)
	if err != nil {
		return ""
	}
	d := parseSockaddr(raw)
	if !d.isInet() || !d.ok || !d.ap.Addr().IsLoopback() || d.ap.Port() == 0 {
		return "" // a thread undid the bind meanwhile; the record takes no such address (record.NetPayload.Bound)
	}
	return d.String()
}

// ownListens reports whether net.own_servers admits a listen on t, whose name the kernel gives as d: a socket this loop
// bound, on a loopback address and a port. A thread that has the port taken back meanwhile, by a connect that fails,
// still listens on that address: a bind to a named address keeps it (SOCK_BINDADDR_LOCK).
func (l *Loop) ownListens(c *compiled, t *target, d dest) bool {
	k, ok := l.ownTCP(c, t)
	if !ok || !d.ap.Addr().IsLoopback() || d.ap.Port() == 0 || c.builtinNet(d, protoTCP) != "" {
		return false
	}
	cookie, err := k.SocketCookie(t.dup)
	if err != nil {
		return false
	}
	_, ok = l.own.get(cookie)
	return ok
}

// inTurn runs f, which makes a bind or a listen of the run. Under net.own_servers they are made one after the other: a thread
// of the agent could else bind the socket to another port between the look at its port and the listen.
func (l *Loop) inTurn(c *compiled, f func() error) error {
	if c.ownServers {
		l.own.turn.Lock()
		defer l.own.turn.Unlock()
	}
	return f()
}

// listenOwn makes a listen net.own_servers admits, on the socket the kernel names at. The workers of one server may all make
// its socket listen: the first is looked at, and those after it only set the queue.
//
// The answer is EADDRINUSE, at which a program tries another port, where the port already leads to another server:
//   - A program outside the run listens on it at the loopback address of the other family, or that cannot be read. A client
//     that asks for localhost tries both addresses, and would take the run's server for the other one.
//   - A connect to it is not refused though nobody listens yet. The address translation of a packet filter sends the port
//     elsewhere then (a node port of Kubernetes, a container's published port, a REDIRECT rule), and would send the
//     agent's own connects there. Nothing of the agent is sent to find that out.
func (l *Loop) listenOwn(fd, backlog int, at netip.AddrPort) error {
	k, ok := l.k.(ownKernel)
	if !ok {
		return unix.EACCES
	}
	if state, err := k.TCPState(fd); err != nil || state != sockdiag.StateListen {
		other := loopback6
		if at.Addr().Is6() {
			other = loopback4
		}
		who, _ := l.listensAt(k, netip.AddrPortFrom(other, at.Port()))
		if who == listenerOutside || who == listenerUnknown || !errors.Is(k.Leads(at, ownConnectTry), unix.ECONNREFUSED) {
			return unix.EADDRINUSE
		}
	}
	if err := k.ListenRaw(fd, ownQueue(backlog)); err != nil {
		return err
	}
	// A thread of the agent can have a port the kernel picked taken back (ownListens) and bind the socket to another one
	// after the questions.
	if raw, err := k.SocketNameRaw(fd); err != nil || parseSockaddr(raw).ap != at {
		l.disconnect(k, fd)
		return unix.EADDRINUSE
	}
	return nil
}

// entryListens comes before a listen that an entry of net.listen admits, on the socket the kernel names at. The entry admits
// it wherever the port leads. Where that is another server (listenOwn), the socket is no longer one of the run's, so
// net.own_servers admits no connect to its port.
func (l *Loop) entryListens(c *compiled, t *target, at netip.AddrPort) {
	k, ok := l.ownTCP(c, t)
	if !ok || at.Port() == 0 {
		return
	}
	if state, err := k.TCPState(t.dup); err == nil && state == sockdiag.StateListen {
		return
	}
	var here []netip.Addr // the loopback addresses that lead to the socket
	switch a := at.Addr(); {
	case a.IsLoopback():
		here = []netip.Addr{a}
	case a.IsUnspecified():
		here = []netip.Addr{loopback4}
		if a.Is6() {
			here = append(here, loopback6)
			if only, err := k.Sockopt(t.dup, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY); err == nil && only != 0 {
				here = here[1:]
			}
		}
	}
	for _, a := range here {
		err := k.Leads(netip.AddrPortFrom(a, at.Port()), ownConnectTry)
		if errors.Is(err, unix.ECONNREFUSED) || a == loopback6 && len(here) > 1 && noAddress(err) {
			continue
		}
		if cookie, err := k.SocketCookie(t.dup); err == nil {
			l.own.forget(cookie)
		}
		return
	}
}

// noAddress reports whether err is the kernel's answer for an address this computer does not have, as ::1 where IPv6 is
// switched off. A socket on all addresses can be there all the same.
func noAddress(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENETUNREACH)
}

// ownQueue is the backlog of a server of the run (ownBacklog); a negative one is already the longest there is.
func ownQueue(backlog int) int {
	if backlog < 0 {
		return backlog
	}
	return max(backlog, ownBacklog)
}

// listener is who takes a new connection to a loopback port.
type listener int

const (
	listenerUnknown listener = iota // the kernel did not say
	listenerNone
	listenerOwn
	listenerOutside
	listenerCut // a connection that was made did not end at the run's server, and was cut (reached)
)

// listensAt asks the kernel who takes a new connection to at.
func (l *Loop) listensAt(k ownKernel, at netip.AddrPort) (listener, ownSocket) {
	s, err := k.TCPSocket(at, netip.AddrPortFrom(at.Addr(), 0))
	switch {
	case errors.Is(err, sockdiag.ErrNoSocket):
		return listenerNone, ownSocket{}
	case err != nil || s.State != sockdiag.StateListen:
		l.log.Debug("supervisor: who listens on a port could not be read", "port", at.Port(), "state", s.State, "err", err)
		return listenerUnknown, ownSocket{}
	}
	if own, ok := l.own.get(s.Cookie); ok {
		return listenerOwn, own
	}
	return listenerOutside, ownSocket{}
}

// ownServerAt is listensAt for the address a program asked for, with the one the connect is made to. A server that asked
// for all addresses of both families was bound to 127.0.0.1, so a connect to ::1 that nothing else takes goes there.
func (l *Loop) ownServerAt(k ownKernel, fd int, asked netip.AddrPort) (listener, netip.AddrPort) {
	who, _ := l.listensAt(k, asked)
	if who != listenerNone || asked.Addr() != loopback6 {
		return who, asked
	}
	at := netip.AddrPortFrom(loopback4, asked.Port())
	if own, s := l.listensAt(k, at); own == listenerOwn && s.both {
		if only, err := k.Sockopt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY); err == nil && only == 0 {
			return own, at
		}
	}
	return who, asked
}

// relayOwnServer decides a TCP connect to this computer that no entry names under net.own_servers, and reports whether it
// answered. It is asked last, after the contract's entries, its live blocks and a person who is to be asked. payload is
// what a Fast Open send carries, nil for a connect. False leaves the connect to the refusal it has without the key; where
// a program outside the run listens, t says so for the line.
func (l *Loop) relayOwnServer(n *notif, c *compiled, r *reader, t *target, d dest, addrErr error, payload *sendArgs) bool {
	if t.dec.allowed || t.dec.rule != ruleUnmatched || addrErr != nil || !d.isInet() || !d.ok || d.ap.Port() == 0 ||
		!agent.OwnServerBind(d.ap.Addr()) {
		return false
	}
	k, ok := l.ownTCP(c, t)
	if !ok || !ownRoute(k, t.dup) || l.sourceRouted(c, t) {
		return false
	}
	if l.refuseLiveInet(n, d, t.proto, "") {
		return true
	}
	dec, g := l.gateNet(c, r, d, t.proto, verdictOf{rule: ruleOwnServers, allowed: true}, gate.Allow)
	if g != nil && g.Verdict != gate.Allow {
		// Nobody is asked: an approval is made on the address alone, and who listens there can change while they decide.
		dec.allowed, dec.rule, dec.kernelReason, dec.unsupported = false, g.Rule, record.ReasonNetGate, g.Verdict == gate.Ask
		l.refuseNet(n, d, t.proto, dec)
		return true
	}
	if !l.valid(n) {
		return true
	}
	at := d.ap
	if at.Addr().IsUnspecified() {
		// The kernel takes this for a connect to the loopback address (tcp_v4_connect, tcp_v6_connect).
		at = netip.AddrPortFrom(loopback4, at.Port())
		if d.ap.Addr().Is6() {
			at = netip.AddrPortFrom(loopback6, at.Port())
		}
	}
	who := listenerUnknown // written by the relay's goroutine, read only once its result is in
	res, out := l.relay(n, t, func(dup int) resp {
		var res resp
		res, who = l.connectOwn(n, k, dup, at, d.family)
		if who == listenerOwn && res.errno == 0 && payload != nil {
			sent, err := l.k.SendToRaw(dup, payload.payload, payload.flags&^unix.MSG_FASTOPEN, nil)
			res = respResult(sent, err)
		}
		return res
	})
	switch out {
	case relayDone:
		if who != listenerOwn && who != listenerNone {
			t.dec.met = map[listener]string{listenerOutside: record.WhatOutsidePort, listenerCut: record.WhatCut}[who]
			l.refuseNet(n, d, t.proto, t.dec)
			return true
		}
		pipe := -1
		if payload != nil {
			pipe = l.pipeSignal(n, t, res, payload.flags)
		}
		l.respond(n, res)
		l.raisePipe(n, pipe)
		marks := l.answeredMarks(n)
		if res.errno != -int32(unix.EINPROGRESS) {
			marks.errno = unix.Errno(-res.errno)
		}
		l.emitNet(n, c, d, t.proto, dec, record.VerdictAllow, marks)
	case relayOrphaned:
		l.emitNet(n, c, d, t.proto, dec, record.VerdictAllow, netMarks{resultUnknown: true})
	case relayLimited:
		l.refuseNet(n, d, t.proto, refuse(ruleRelayLimit))
	}
	return true
}

// sendOwnServer is relayOwnServer for a send that connects as well (MSG_FASTOPEN): the connect is decided and made first,
// and the bytes follow on the connected socket. Any other send on a socket without a peer reaches nobody and keeps the
// refusal it has.
func (l *Loop) sendOwnServer(n *notif, c *compiled, r *reader, t *target, d dest, control bool, flags uint64, prepare func() (sendArgs, bool)) bool {
	if !c.ownServers || t.dec.rule != ruleUnmatched || !fastOpen(flags) || control || zeroCopy(int(int32(flags))) {
		return false
	}
	args, ready := prepare()
	if !ready {
		return true // R19
	}
	return args.sendErr == nil && l.relayOwnServer(n, c, r, t, d, args.addrErr, &args)
}

// ownRoute reports whether a connect of fd to a loopback address goes to the loopback device, now: not one bound to
// another device, which sends it out there, and not one the kernel would only make at the first write
// (TCP_FASTOPEN_CONNECT), whoever listens by then. The run can set neither while the key is on (ownOption).
func ownRoute(k ownKernel, fd int) bool {
	dev, err := k.Sockopt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX)
	if err != nil || dev != 0 && dev != loopbackDevice {
		return false
	}
	later, err := k.Sockopt(fd, unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT)
	return err == nil && later == 0
}

// loopbackDevice is the interface index of lo in every network namespace.
const loopbackDevice = 1

// connectOwn connects fd to the server of the run at asked and returns the answer the program gets. Nothing is sent where
// nobody listens (the answer is the kernel's own, ECONNREFUSED) or where the listener is not the run's.
//
// The kernel is asked directly before the connect, and again once the connection is there: a server that ended in between
// and whose port a program outside the run took is then found, and the connection is cut before the program's call
// returns. No request is left behind that the kernel would send again later, to whoever listens there by then: one that
// is not answered in ownConnectTry is taken back, and a blocking connect starts over with the question.
func (l *Loop) connectOwn(n *notif, k ownKernel, fd int, asked netip.AddrPort, family uint16) (resp, listener) {
	end := time.Now().Add(ownConnectWait)
	for {
		who, at := l.ownServerAt(k, fd, asked)
		if who == listenerNone {
			return respResult(0, unix.ECONNREFUSED), who
		}
		if who != listenerOwn {
			return resp{}, who
		}
		stop := l.takeBackLater(k, fd)
		err := l.k.ConnectRaw(fd, relaySockaddr(at, family)) // the address asked about, never the program's bytes
		if stop() {                                          // the program waits in a blocking connect
			// A pause of the run waits for this answer, and has less time than ownConnectWait.
			if l.draining.Load() || time.Now().After(end) || !l.pauseOwn(n) {
				return respResult(0, unix.ETIMEDOUT), who
			}
			continue
		}
		if err == unix.EINPROGRESS || err == unix.EINTR { //nolint:errorlint // a raw errno
			for wait := time.Now().Add(ownConnectTry); l.requested(k, fd); {
				if time.Now().After(wait) || !l.pauseOwn(n) {
					l.disconnect(k, fd)
					return respResult(0, unix.ETIMEDOUT), who // connect(2): the server may be too busy to accept
				}
			}
		} else if err != nil {
			return respResult(0, err), who
		}
		return respResult(0, err), l.reached(n, k, fd, at)
	}
}

// takeBackLater dissolves the connection request fd has open if the connect that made it is still waiting after
// ownConnectTry. It rests on no option of the socket, which a thread of the agent could change. The returned stop ends
// the watch and reports whether a request was taken back; fd is not touched after it.
func (l *Loop) takeBackLater(k ownKernel, fd int) (stop func() bool) {
	var mu sync.Mutex
	over, taken := false, false
	var again *time.Timer
	mu.Lock()
	defer mu.Unlock()
	again = time.AfterFunc(ownConnectTry, func() {
		mu.Lock()
		defer mu.Unlock()
		if over {
			return
		}
		if l.requested(k, fd) {
			l.disconnect(k, fd)
			taken = true
		}
		again.Reset(ownConnectTry) // the connect may be waiting for another request, or start one yet
	})
	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		over = true
		again.Stop()
		return taken
	}
}

// reached says whose server fd is connected to after a connect to at: listenerOwn, or listenerCut once the connection was
// cut. A socket with no connection is left alone: its connect was refused or reset.
//
// The far end has to be a socket of this computer. A packet filter's address translation can send a connection to a
// loopback port to a container or another machine, and then no socket here has the far end. A program on the kernel's
// connect hook (the service translation of Cilium and Calico) can put another address in place of at, and then fd is
// connected and has no connection to at. getpeername(2) would not tell: the same program can put at back into its answer.
func (l *Loop) reached(n *notif, k ownKernel, fd int, at netip.AddrPort) listener {
	for try := 0; ; try++ {
		local, state, err := l.connection(k, fd, at)
		if err == nil && state == 0 {
			if now, err := k.TCPState(fd); err == nil && now == sockdiag.StateClose {
				return listenerOwn
			}
			l.disconnect(k, fd)
			return listenerCut
		}
		if err == nil {
			if far, err := k.TCPSocket(at, local); err == nil && far.State != sockdiag.StateListen {
				break
			}
		}
		if try == ownFarTries || !l.pauseOwn(n) {
			l.disconnect(k, fd)
			return listenerCut
		}
	}
	if who, _ := l.listensAt(k, at); who == listenerOutside || who == listenerUnknown {
		l.disconnect(k, fd)
		return listenerCut
	}
	return listenerOwn
}

// connection is the state of the connection fd has to at, with fd's own end: 0 when it has none, not even a request that
// is still to be answered.
func (l *Loop) connection(k ownKernel, fd int, at netip.AddrPort) (local netip.AddrPort, state uint8, err error) {
	raw, err := k.SocketNameRaw(fd)
	if err != nil {
		return local, 0, err
	}
	d := parseSockaddr(raw)
	if !d.isInet() || !d.ok || d.ap.Port() == 0 {
		return local, 0, nil
	}
	s, err := k.TCPSocket(d.ap, at)
	if errors.Is(err, sockdiag.ErrNoSocket) {
		return local, 0, nil
	}
	if err != nil {
		return local, 0, err
	}
	cookie, err := k.SocketCookie(fd)
	if err != nil || cookie != s.Cookie || s.State == sockdiag.StateListen {
		return local, 0, err
	}
	return d.ap, s.State, nil
}

// requested reports whether fd has a connection request open, to whatever address, or may have: an error counts as one.
func (l *Loop) requested(k ownKernel, fd int) bool {
	state, err := k.TCPState(fd)
	return err != nil || state == sockdiag.StateSynSent || state == sockdiag.StateSynRecv
}

// disconnect dissolves fd's connection, request or listen and reads away the error that leaves on the socket.
func (l *Loop) disconnect(k ownKernel, fd int) {
	if err := l.k.ConnectRaw(fd, unspecAddr); err != nil {
		l.log.Debug("supervisor: a connection to a server of the run could not be dissolved", "err", err)
	}
	if _, err := k.Sockopt(fd, unix.SOL_SOCKET, unix.SO_ERROR); err != nil {
		l.log.Debug("supervisor: the error of a dissolved connection could not be read", "err", err)
	}
}

// pauseOwn waits for ownPoll and reports whether the program still waits for its answer.
func (l *Loop) pauseOwn(n *notif) bool {
	t := time.NewTimer(ownPoll)
	defer t.Stop()
	select {
	case <-n.done:
		return false
	case <-t.C:
	}
	live, err := l.k.IDValid(n.id)
	return err == nil && live
}

// ownOption answers a setsockopt(2) the filter notifies for net.own_servers alone (ownServersTest), and reports whether
// it did. The filter cannot tell a TCP socket from another, so any other socket gets its option set here, as the task
// would set it. On a TCP socket:
//
//   - SO_REUSEPORT is answered as set and is switched off. Servers ask for it that never share a port (Python's
//     http.server in some releases) and stop at an error; two that do share one get the kernel's EADDRINUSE at the second
//     bind.
//   - TCP_FASTOPEN_CONNECT is refused with EOPNOTSUPP, the answer of a kernel that does no Fast Open.
//   - SO_BINDTODEVICE and SO_BINDTOIFINDEX are refused with EPERM: ownRoute.
func (l *Loop) ownOption(n *notif, level, option int32) bool {
	c := l.table.Load()
	k, ok := l.k.(ownKernel)
	device := option == unix.SO_BINDTODEVICE || option == unix.SO_BINDTOIFINDEX
	if !ok || !c.ownServers ||
		!(level == unix.SOL_SOCKET && (option == unix.SO_REUSEPORT || device)) &&
			!(level == unix.SOL_TCP && option == unix.TCP_FASTOPEN_CONNECT) {
		return false
	}
	name := record.SocketOption(level, option, nil, false)
	value, err := l.optionValue(n)
	if n.gone {
		return true
	}
	t, why, ok := l.resolveSocket(n, c, int(int32(n.args[0])))
	if !ok {
		if !n.gone {
			l.log.Debug("supervisor: a socket whose option is set could not be read", "why", why)
			l.refuseOption(n, unix.EPERM, name)
		}
		return true
	}
	defer func() { l.closeDup(t.dup) }()
	tcp := t.sockType == unix.SOCK_STREAM && l.ipSocket(&t)
	switch {
	case err != nil:
		l.respond(n, respResult(0, err))
	case !tcp:
		l.setOptionAs(n, k, t.dup, int(level), int(option), value, name)
	case option == unix.SO_REUSEPORT && level == unix.SOL_SOCKET:
		if len(value) < 4 { // an int is read (sock_setsockopt)
			l.respond(n, respResult(0, unix.EINVAL))
		} else if l.valid(n) {
			l.respond(n, respResult(0, k.SetSockopt(t.dup, unix.SOL_SOCKET, unix.SO_REUSEPORT, 0)))
		}
	case device:
		l.refuseOption(n, unix.EPERM, name)
	default:
		l.refuseOption(n, unix.EOPNOTSUPP, name)
	}
	return true
}

// optionMax is as many bytes as any option ownOption sets takes: a device's name (IFNAMSIZ).
const optionMax = 16

// optionValue reads the value of a setsockopt, and the kernel's own error for one it would not take.
//
// An error of a read leaves the option unset: the kernel copies the value before it looks at the socket.
func (l *Loop) optionValue(n *notif) ([]byte, error) {
	size := int64(int32(n.args[4]))
	if size < 0 {
		return nil, unix.EINVAL
	}
	if size == 0 {
		return nil, nil
	}
	r := l.newReader(n)
	buf := r.blob(n.args[3], size, optionMax)
	if !r.ok() || int64(len(buf)) < min(size, optionMax) {
		return nil, unix.EFAULT
	}
	return buf, nil
}

// setOptionAs sets an option on fd as the task itself would.
func (l *Loop) setOptionAs(n *notif, k ownKernel, fd, level, option int, value []byte, name string) {
	task, err := l.k.TaskOf(n.pid)
	if err == nil {
		defer l.closeTask(task)
	}
	if !l.valid(n) { // R2: what was read of the task holds only while it waits
		return
	}
	if err != nil {
		l.log.Debug("supervisor: the task's credentials could not be read", "tid", n.pid, "err", err)
		l.refuseOption(n, unix.EPERM, name)
		return
	}
	l.respond(n, respResult(0, k.SetSockoptAs(fd, task, level, option, value)))
}
