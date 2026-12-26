// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"net/netip"
	"path"
	"unsafe"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"golang.org/x/sys/unix"
)

type listenKernel interface {
	SocketNameRaw(fd int) ([]byte, error)
	ListenRaw(fd, backlog int) error
}

func (sysKernel) SocketNameRaw(fd int) ([]byte, error) {
	var raw [sockaddrMax]byte
	length := uint32(len(raw))
	_, _, errno := unix.Syscall(unix.SYS_GETSOCKNAME, uintptr(fd), uintptr(unsafe.Pointer(&raw[0])), uintptr(unsafe.Pointer(&length)))
	if errno != 0 {
		return nil, errno
	}
	if length > uint32(len(raw)) {
		return nil, unix.EOVERFLOW
	}
	return raw[:length], nil
}

func (sysKernel) ListenRaw(fd, backlog int) error { return unix.Listen(fd, backlog) }

// boundAtEntry is the name of the net.listen entry whose path holds the file the socket fd is bound to, or "".
// getsockname keeps the name the program bound, a relative one or one through a symlink (/var/run for /run), where an
// entry holds the whole path the compile found. So the two are compared by the file: the task's own lookup of the entry's
// path has to reach, at that path, the file the kernel says this socket is bound to (R11a, runSockets.boundAt). It does
// not depend on where the program's working directory is now. A bind makes its last name itself, never through a link, so
// only an entry with the same last name can hold it.
func (l *Loop) boundAtEntry(n *notif, rules []agent.ListenRule, fd int, d dest) string {
	id, err := l.k.SocketID(fd)
	if err != nil {
		return ""
	}
	for _, r := range rules {
		if r.Proto != agent.ProtoUnix || r.Abstract || path.Base(r.UnixPath) != path.Base(d.unixPath) {
			continue
		}
		place, err := l.unixTarget(n, unixQuery{tid: n.pid, path: r.UnixPath, joined: r.UnixPath})
		if n.gone {
			return ""
		}
		if err == nil && place.at == r.UnixPath && l.runSockets.boundAt(l.k, id, place.file) {
			return r.RuleName()
		}
	}
	return ""
}

// handleListen covers implicit autobind as well as sockets explicitly bound
// earlier. A fixed-port grant never authorizes an unbound port-zero socket.
// The operation runs on the duplicated socket, never a later fd-number lookup.
//
// Under a net: section with no listener policy a TCP listen is refused whatever
// port the socket shows. Landlock withholds BIND_TCP there,
// but listen() on an unbound socket takes its port through the kernel's autobind,
// which never reaches security_socket_bind, so this is the only refusal. It is not
// keyed on port zero: a connect a sibling has in flight gives the socket a port its
// failure takes back, and between getsockname and ListenRaw that socket autobinds
// all the same. A unix listen stays on the duplicate in that state too, because
// the filter cannot tell it from a TCP one: continued, it is a descriptor number a
// sibling's dup2 points at a TCP socket.
func handleListen(l *Loop, n *notif) {
	if c := l.table.Load(); c.pol.Observe {
		l.watchedListen(n, c)
		return
	}
	if l.listenHandoffReady() {
		l.beginListenHandover(n)
	}
	c := l.table.Load()
	t, why, ok := l.resolveSocket(n, c, int(int32(n.args[0])))
	if !ok {
		if !n.gone {
			l.finishListenerOp(n, c, dest{}, protoRaw, refuse(why), nil, false, "listen")
		}
		return
	}
	defer func() { l.closeDup(t.dup) }()
	k, ok := l.k.(listenKernel)
	if !ok {
		l.finishListenerOp(n, c, dest{}, protoRaw, refuse(ruleArgsUnreadable), nil, false, "listen")
		return
	}
	if !l.valid(n) {
		return
	}
	raw, err := k.SocketNameRaw(t.dup)
	if !l.valid(n) {
		return
	}
	d := parseSockaddr(raw)
	proto := protoOf(t.sockType, t.sockProto, d)
	dec := refuse(ruleUnmatched)
	if err == nil && d.ok {
		if d.isInet() {
			if rule, allowed := agent.MatchBind(c.pol.Rules.Listen, d.ap, proto); allowed {
				switch {
				case c.pol.Rules.Listen != nil:
					dec = verdictOf{allowed: true, rule: rule.RuleName()}
				case proto != protoTCP:
					dec = verdictOf{allowed: true, rule: ruleUnmatched} // a UDP listen is the kernel's EOPNOTSUPP
				}
			}
			if !dec.allowed {
				if cookies, ok := l.k.(listenerCookieKernel); ok {
					if cookie, err := cookies.SocketCookie(t.dup); err == nil {
						if rule, matched := l.listenerBindings.match(cookie, d.ap, proto); matched {
							original, active := agent.MatchBind(c.pol.Rules.Listen, netip.AddrPortFrom(d.ap.Addr(), 0), proto)
							if active && original.RuleName() == rule {
								dec = verdictOf{allowed: true, rule: rule}
							}
						}
					}
				}
			}
			if !dec.allowed && l.ownListens(c, &t, d) {
				dec = verdictOf{allowed: true, rule: ruleOwnServers}
			}
		} else if d.isUnix() {
			if l.listenHandoffReady() {
				// getsockname retains the original relative or symlinked
				// spelling. Only the kernel can verify the actual bound
				// socket's dentry after chdir, rename, or descriptor races.
				l.saveListenNaming(n, d, "", false)
				if l.valid(n) {
					l.respond(n, respContinue())
				}
				return
			}
			if c.pol.Rules.Listen == nil {
				dec = verdictOf{allowed: true, rule: ruleUnmatched}
			}
			for _, rule := range c.pol.Rules.Listen {
				if rule.Proto != agent.ProtoUnix {
					continue
				}
				if rule.Abstract && len(d.abstract) > 0 && rule.UnixPath == string(d.abstract) || !rule.Abstract && d.unixPath != "" && rule.UnixPath == d.unixPath {
					dec = verdictOf{allowed: true, rule: rule.RuleName()}
					break
				}
			}
			if !dec.allowed && d.unixPath != "" {
				if rule := l.boundAtEntry(n, c.pol.Rules.Listen, t.dup, d); rule != "" {
					dec = verdictOf{allowed: true, rule: rule}
				}
				if n.gone {
					return
				}
			}
		}
	}
	if !dec.allowed {
		l.dropDup(&t)
		l.finishListenerOp(n, c, d, proto, dec, nil, false, "listen")
		return
	}
	if !l.valid(n) {
		return
	}
	backlog := int(int32(n.args[1]))
	err = l.inTurn(c, func() error {
		if dec.rule == ruleOwnServers {
			return l.listenOwn(t.dup, backlog, d.ap)
		}
		l.entryListens(c, &t, d.ap)
		return k.ListenRaw(t.dup, backlog)
	})
	l.dropDup(&t)
	if c.pol.Rules.Listen == nil && dec.rule != ruleOwnServers {
		l.respond(n, respResult(0, err)) // no line: no rule decided this, as when the kernel took it (R11c)
		return
	}
	l.finishListenerOp(n, c, d, proto, dec, err, false, "listen")
}
