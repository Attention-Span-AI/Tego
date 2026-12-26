// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// listener is one address a program of the run bound or listened on.
type listener struct {
	proto string
	ap    netip.AddrPort
}

// heard is what the record says of a listener: how many lines, and whether one shows a program listening there.
type heard struct {
	n    int
	open bool
}

// maxPorts is how many fixed ports of one address, and how many Unix sockets of one folder, the proposal lists. A service
// has a few; a program with more picks a new one each time, and the next run would use others.
const maxPorts = 16

// isListenerOp is whether a net line of op says what the run's program offers, not where it connects.
func isListenerOp(op string) bool { return op == "bind" || op == "listen" || op == "accept" }

// addListener takes a bind or listen line. A bind that found its port in use counts: the program wants that port, and
// the next run may find it free.
func (l *Learner) addListener(e *record.Event, p *record.NetPayload) {
	l.heardListeners = true
	switch {
	case notDone(e):
		l.refused++
		return
	case p.SyscallErrno != 0 && p.SyscallErrno != int(syscall.EADDRINUSE):
		l.failed++
		return
	case p.SyscallErrno != 0 && p.Op == "listen":
		return // nothing listened, and the bind's line says which port the program wants
	}
	if sock, ok := strings.CutPrefix(p.Dst, "unix:/"); ok && p.SyscallErrno == 0 {
		// The bind makes the socket's file, which needs its folder in fs.write as any other file does.
		file := path.Clean("/" + sock)
		l.dir(path.Dir(file), 1)
		l.touch(file)
	}
	k := netKey{p.Proto, p.Dst}
	m := l.binds
	if p.Op == "listen" {
		m = l.listens
	}
	if _, ok := m[k]; !ok && len(m) >= maxDistinct {
		l.truncated = true
		return
	}
	m[k]++
}

// listenerOf is k as net.listen names it, false for anything but a TCP or UDP address.
func listenerOf(k netKey) (listener, bool) {
	ap, err := netip.ParseAddrPort(k.dst)
	if err != nil || !agent.IsIPProtocol(k.proto) {
		return listener{}, false
	}
	return listener{k.proto, netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())}, true
}

// anyPort is k with port 0.
func (k listener) anyPort() listener {
	return listener{k.proto, netip.AddrPortFrom(k.ap.Addr(), 0)}
}

// ipListeners joins the listen lines to the binds before them. A socket bound to port 0 listens on the port the system
// picked, which the next run does not get: it stays the port 0 the program asked for, and picked holds the other. A
// listen on a socket no bind line shows is one the run was handed, or, on port 0, one nothing bound.
func (l *Learner) ipListeners() (asked map[listener]*heard, picked map[listener]bool) {
	asked, picked = map[listener]*heard{}, map[listener]bool{}
	add := func(k listener, n int) *heard {
		if asked[k] == nil {
			asked[k] = &heard{}
		}
		asked[k].n += n
		return asked[k]
	}
	for k, n := range l.binds {
		if b, ok := listenerOf(k); ok {
			add(b, n)
		}
	}
	for k, n := range l.listens {
		at, ok := listenerOf(k)
		if !ok {
			continue
		}
		switch free := asked[at.anyPort()]; {
		case asked[at] != nil:
			asked[at].open = true
		case free != nil:
			free.open, picked[at] = true, true
		default:
			add(at, n).open = true
		}
	}
	return asked, picked
}

// ownOnPickedPort is whether k is a server of the run itself on a port the system picked for it (ipListeners' picked). A
// server on every address is reached at a loopback one.
func ownOnPickedPort(picked map[listener]bool, k netKey) bool {
	at, ok := listenerOf(k)
	if !ok || picked[at] {
		return ok
	}
	for _, every := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		if at.ap.Addr().IsLoopback() && picked[listener{at.proto, netip.AddrPortFrom(every, at.ap.Port())}] {
			return true
		}
	}
	return false
}

// proposeListen decides net.listen. Without the list a run opens no TCP port and binds UDP and Unix sockets as it likes;
// with it, nothing the list leaves out (spec/policy/SEMANTICS.md, listener declarations). So it is written for a run
// that bound a TCP port, and then holds everything the run bound.
func (l *Learner) proposeListen(p *Proposal) {
	p.PortsUnknown = !l.showsListeners()
	asked, _ := l.ipListeners()
	fixed := map[listener][]uint16{} // by protocol and address, with port 0
	var keys []listener
	for k := range asked {
		keys = append(keys, k)
		if k.ap.Port() != 0 {
			fixed[k.anyPort()] = append(fixed[k.anyPort()], k.ap.Port())
		}
	}
	slices.SortFunc(keys, func(a, b listener) int {
		return cmp.Or(cmp.Compare(protoRank(a.proto), protoRank(b.proto)), a.ap.Compare(b.ap))
	})
	var items []Item
	tcp, told := false, map[listener]bool{}
	for _, k := range keys {
		of := k.anyPort()
		if ports := fixed[of]; k.ap.Port() != 0 && len(ports) > maxPorts {
			if !told[of] {
				told[of] = true
				n := 0
				for _, port := range ports {
					n += asked[listener{k.proto, netip.AddrPortFrom(k.ap.Addr(), port)}].n
				}
				p.Left = append(p.Left, Excluded{Section: "listen", Count: n,
					What: fmt.Sprintf("%s %s, %d different ports from %d to %d", k.proto, k.ap.Addr(), len(ports), slices.Min(ports), slices.Max(ports)),
					Why:  "a program that opens so many picks new ones each time, and net.listen names one port at a time: add the ones that have to work"})
			}
			continue
		}
		tcp = tcp || k.proto == "tcp"
		items = append(items, Item{Value: k.proto + "://" + k.ap.String(), Count: asked[k].n, Note: listenNote(k, asked[k].open)})
	}
	if !tcp {
		return // nothing here needs the list, and writing it would refuse what the run may do without it
	}
	p.Listen = slices.Concat(items, l.unixListeners(p))
}

// listenNote is what a reviewer should know of one TCP or UDP entry.
func listenNote(k listener, open bool) string {
	var notes []string
	if k.ap.Port() == 0 {
		notes = append(notes, "any free port, which the system picks")
	}
	if k.ap.Addr().IsUnspecified() {
		notes = append(notes, "on every address of this machine, so other machines reach it where the network lets them")
	}
	if k.proto == "tcp" && !open {
		notes = append(notes, "the record does not show a program listening there: the port was in use, or a client chose the address it connects from")
	}
	return strings.Join(notes, "; ")
}

// unixListeners are the Unix sockets the run bound, for a contract that has the list.
func (l *Learner) unixListeners(p *Proposal) []Item {
	folders := map[string][]string{}
	for k := range l.binds {
		if k.proto == "unix" {
			d := path.Dir(strings.TrimPrefix(k.dst, "unix:"))
			folders[d] = append(folders[d], k.dst)
		}
	}
	var items []Item
	for _, d := range slices.Sorted(maps.Keys(folders)) {
		socks := folders[d]
		slices.Sort(socks)
		n := 0
		for _, s := range socks {
			n += l.binds[netKey{"unix", s}]
		}
		if len(socks) > maxPorts {
			p.Left = append(p.Left, Excluded{Section: "listen", Count: n, What: fmt.Sprintf("%d different Unix sockets in %s", len(socks), d),
				Why: "a program that makes so many gives them new names each time, and net.listen names one at a time"})
			continue
		}
		for _, s := range socks {
			n := l.binds[netKey{"unix", s}]
			entry, _, left := l.classifyUnix(s)
			if left == nil {
				if _, err := agent.ParseListenEndpoint(entry); err != nil { // bound by a short relative name
					left = &Excluded{What: entry, Why: "tego would not accept it, and beside a net.listen list the run cannot make it: " + err.Error()}
				}
			}
			if left != nil {
				left.Section, left.Count = "listen", n
				p.Left = append(p.Left, *left)
				continue
			}
			items = append(items, Item{Value: entry, Count: n})
		}
	}
	return items
}

// showsListeners is whether the record would hold a line for a program that listened. A watched run's does from record
// revision 43 on, and an enforced run's does unless its rules left the network open.
func (l *Learner) showsListeners() bool {
	switch {
	case l.heardListeners:
		return true
	case l.start.Tier == string(backend.TierObserve):
		return l.start.RecordMinor >= record.MinorAskResolverPath
	}
	return !l.openNet
}
