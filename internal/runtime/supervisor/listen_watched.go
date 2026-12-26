// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// watchedListener answers a bind or a listen of an observe run (R30) and records it: what a program listens on is what
// a contract learned from the run has to name. The kernel does the call, on the program's own socket and with its own
// rights. Nothing is made on a duplicate, so the line is best-effort and says nothing of the result. Its rule is the
// net.listen entry the contract would have matched, or unmatched.
//
// Only an address such an entry can name has a line: an IP address, a Unix path or an abstract name. The C library binds a
// netlink socket for every name it looks up, and that is no listener. unread says why an address could not be read, "" when
// it was: such a call has a line without an address, as a connect has.
func (l *Loop) watchedListener(n *notif, c *compiled, d dest, op, unread string) {
	named := d.isInet() || d.isUnix() && (d.unixPath != "" || len(d.abstract) > 0)
	if !c.recording() || unread == "" && !named {
		l.respond(n, respContinue())
		return
	}
	proto, rule := protoRaw, ruleUnmatched // raw: a socket that cannot be copied
	switch {
	case unread != "":
		d, rule = dest{}, unread
	case d.isUnix():
		proto = protoUnix
	default:
		if t, _, ok := l.resolveSocket(n, c, int(int32(n.args[0]))); ok {
			proto = protoOf(t.sockType, t.sockProto, d)
			l.closeDup(t.dup)
		}
		if n.gone {
			return
		}
	}
	if m := listenRule(c.pol.Rules.Listen, d, proto); m != "" {
		rule = m
	}
	l.respond(n, respContinue())
	ev := action(l.event(n, record.KindNet, record.SourceSupervisor), rule, record.VerdictObserved, "")
	l.emitFor(n, ev, bindPayload{NetPayload: record.NetPayload{Proto: proto, Dst: d.String(), Op: op}, BestEffort: true})
}

// watchedListen is watchedListener for listen(2), which names no address: the line has the one the socket has, port 0 on a
// socket nothing bound, where the kernel picks the port now. A Unix socket has its line from its bind.
func (l *Loop) watchedListen(n *notif, c *compiled) {
	d := dest{}
	if k, ok := l.k.(listenKernel); ok {
		if dup, err := l.duplicate(n, int(int32(n.args[0]))); err == nil {
			if raw, err := k.SocketNameRaw(dup); err == nil {
				d = parseSockaddr(raw)
			}
			l.closeDup(dup)
		}
	}
	if n.gone {
		return
	}
	if !d.isInet() {
		l.respond(n, respContinue())
		return
	}
	l.watchedListener(n, c, d, "listen", "")
}

// listenRule is the name of the net.listen entry that covers d, or "".
func listenRule(rules []agent.ListenRule, d dest, proto string) string {
	if d.isInet() {
		if m, ok := agent.MatchBind(rules, d.ap, proto); ok && rules != nil {
			return m.RuleName()
		}
		return ""
	}
	for _, r := range rules {
		if r.Proto == agent.ProtoUnix && (r.Abstract && len(d.abstract) > 0 && r.UnixPath == string(d.abstract) ||
			!r.Abstract && d.unixPath != "" && r.UnixPath == d.unixPath) {
			return r.RuleName()
		}
	}
	return ""
}
