// SPDX-License-Identifier: AGPL-3.0-only

package peer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sockdiag"
)

// TCPSocketCgroup is the loopback half of the peer check, for the dashboard's TCP listener: the id of
// the cgroup a TCP client socket was made in. A unix socket's peer is identified by SO_PEERCRED (Identify); a TCP
// peer has no such credential, so the kernel's socket-diagnostics netlink family (sock_diag(7)) is asked for the
// client's own socket by its exact tuple: a SOCK_DIAG_BY_FAMILY request that names the 4-tuple and omits NLM_F_DUMP
// is one lookup in the established hash (inet_diag_find_one_icsk), and its answer carries INET_DIAG_CGROUP_ID, the id
// of the cgroup v2 directory the socket was made in (sk_cgrp_data, set when the socket is made, from the making
// task's cgroup, and never moved after). That id is the inode number of the cgroup's directory under the cgroup2
// mount, which a caller compares with the directories of the runs it knows (internal/control/web governed.go).
//
// The socket's cgroup, not its holder's: a scan of a run's processes' /proc/<pid>/fd would miss every non-dumpable
// process (prctl PR_SET_DUMPABLE 0, which hardened agent CLIs set), since /proc hides its descriptors from its own
// uid; the cgroup a socket was made in is the kernel's record and no process can hide it. A process that left its
// run's cgroup before making the socket is outside this check, as it is outside every cgroup-based one
// (docs/adr/0123-dashboard-threat-model.md).
//
// It needs no privilege for a socket in this network namespace, which is where a loopback client's is. Anything it
// cannot read or match is an error: a caller that refuses on the error fails closed. A miss on a kernel that has no
// TCP socket diagnostics loaded is ErrNoTCPDiag, not ErrNoSocket, so the refusal names what the machine lacks.
func TCPSocketCgroup(client, server netip.AddrPort) (uint64, error) {
	info, err := TCPSocketInfo(client, server)
	return info.CgroupID, err
}

// SocketInfo is what one sock_diag lookup tells of a TCP socket: the id of the cgroup it was made in (see
// TCPSocketCgroup) and its inode, the number a process's /proc/<pid>/fd link "socket:[<inode>]" names it by.
type SocketInfo struct {
	CgroupID uint64
	Inode    uint64
}

// TCPSocketInfo is TCPSocketCgroup for a caller that also needs the socket's inode, from the same one exact lookup: the
// MCP relay places a peer by the inode (which process holds it) and proves the run by the cgroup. The inode is the
// kernel's own record of the socket, so it replaces a read of every row of /proc/net/tcp, whose cost grows with every
// socket on the host. The inode is 0 for a socket no process holds any more (an orphan closed by its process and
// lingering in a closing state): a caller treats that as a peer it cannot place. Errors are TCPSocketCgroup's.
func TCPSocketInfo(client, server netip.AddrPort) (SocketInfo, error) {
	info, err := tcpSocketInfo(client, server)
	if errors.Is(err, ErrNoSocket) && sockdiag.TCPMissing() {
		return SocketInfo{}, ErrNoTCPDiag
	}
	return info, err
}

// tcpSocketInfo is TCPSocketInfo's lookup: the v4 family, then the v4-mapped v6 one, or the v6 family.
func tcpSocketInfo(client, server netip.AddrPort) (SocketInfo, error) {
	client, server = unmapAP(client), unmapAP(server)
	if client.Addr().Is4() && server.Addr().Is4() {
		info, err := sockDiagInfo(unix.AF_INET, client, server)
		if err == nil {
			return info, nil
		}
		// A dual-stack client socket carries a v4 connection in AF_INET6, with v4-mapped addresses.
		if info, err6 := sockDiagInfo(unix.AF_INET6, mapAP(client), mapAP(server)); err6 == nil {
			return info, nil
		}
		return SocketInfo{}, err
	}
	return sockDiagInfo(unix.AF_INET6, client, server)
}

// ErrNoSocket is a lookup the kernel answered with no socket for the tuple (the client closed it already).
var ErrNoSocket = errors.New("sock_diag: no socket for the tuple")

// ErrNoTCPDiag is a kernel that answers no TCP socket lookup at all: inet_diag or tcp_diag (CONFIG_INET_DIAG,
// CONFIG_INET_TCP_DIAG) is a module that is not loaded and could not be loaded on demand, on a host that forbids module
// loading or in a guest with no modprobe (test/vm/root-suites.sh's guests, which load them by name). sock_diag answers
// that lookup ENOENT, as it answers a tuple no socket has, so sockdiag.TCPMissing tells the two apart.
var ErrNoTCPDiag = errors.New("sock_diag: the kernel answers no TCP socket lookup (the inet_diag and tcp_diag modules are not loaded)")

// ErrNoCgroupID is an answer without INET_DIAG_CGROUP_ID: a kernel built without CONFIG_SOCK_CGROUP_DATA, or older
// than the attribute (Linux 5.10).
var ErrNoCgroupID = errors.New("sock_diag: the kernel's answer names no cgroup")

// Sizes of the structures in linux/inet_diag.h (platform/sockdiag holds them), and what only this reader needs of the
// answer's attributes.
const (
	diagHdrLen       = sockdiag.HdrLen
	diagMsgLen       = sockdiag.MsgLen
	diagTupleLen     = sockdiag.TupleLen
	diagErrorType    = sockdiag.ErrorType
	diagAttrCgroupID = 21 // INET_DIAG_CGROUP_ID (linux/inet_diag.h, Linux 5.10)
	diagMaxAttrs     = 64 // attributes read before an answer is refused as malformed
)

// sockDiagInfo is one exact lookup in one address family.
func sockDiagInfo(family uint8, client, server netip.AddrPort) (SocketInfo, error) {
	reply, err := sockdiag.Exchange(sockdiag.Request(family, client, server))
	if err != nil {
		return SocketInfo{}, err
	}
	return parseDiagInfo(reply, family, client, server)
}

// parseDiagInfo reads the kernel's answer: an inet_diag_msg for the socket with its attributes, or an NLMSG_ERROR
// whose errno is ENOENT for a tuple no socket has. The reply's own tuple is checked against the question, so an
// answer about any other socket is never taken for this connection's.
// The socket's inode is the last word of the inet_diag_msg.
func parseDiagInfo(msg []byte, family uint8, client, server netip.AddrPort) (SocketInfo, error) {
	ne := binary.NativeEndian
	if len(msg) < diagHdrLen {
		return SocketInfo{}, fmt.Errorf("sock_diag: short reply of %d bytes", len(msg))
	}
	total := int(ne.Uint32(msg[0:]))
	if total < diagHdrLen || total > len(msg) {
		return SocketInfo{}, fmt.Errorf("sock_diag: reply length %d of %d bytes", total, len(msg))
	}
	msg = msg[:total]
	switch typ := ne.Uint16(msg[4:]); typ {
	case diagErrorType:
		if len(msg) < diagHdrLen+4 {
			return SocketInfo{}, errors.New("sock_diag: short error reply")
		}
		errno := unix.Errno(-int32(ne.Uint32(msg[diagHdrLen:])))
		if errno == unix.ENOENT {
			return SocketInfo{}, ErrNoSocket
		}
		return SocketInfo{}, fmt.Errorf("sock_diag: %w", errno)
	case unix.SOCK_DIAG_BY_FAMILY:
	default:
		return SocketInfo{}, fmt.Errorf("sock_diag: reply of type %d", typ)
	}
	body := msg[diagHdrLen:]
	if len(body) < diagMsgLen || body[0] != family {
		return SocketInfo{}, errors.New("sock_diag: reply is not an inet_diag_msg of the family asked")
	}
	want := make([]byte, diagTupleLen)
	sockdiag.PutTuple(want, family, client, server)
	for i := range diagTupleLen {
		if body[4+i] != want[i] {
			return SocketInfo{}, errors.New("sock_diag: reply names another socket")
		}
	}
	// struct inet_diag_msg ends with idiag_inode, after expires, rqueue, wqueue and uid (4 bytes each).
	inode := uint64(ne.Uint32(body[diagMsgLen-4:]))
	attrs := body[diagMsgLen:]
	for range diagMaxAttrs {
		if len(attrs) < 4 {
			return SocketInfo{}, ErrNoCgroupID
		}
		l, t := int(ne.Uint16(attrs[0:])), ne.Uint16(attrs[2:]) // struct rtattr: len (header included), type
		if l < 4 || l > len(attrs) {
			return SocketInfo{}, fmt.Errorf("sock_diag: attribute length %d of %d bytes", l, len(attrs))
		}
		if t == diagAttrCgroupID {
			if l != 4+8 {
				return SocketInfo{}, fmt.Errorf("sock_diag: cgroup id of %d bytes", l-4)
			}
			id := ne.Uint64(attrs[4:])
			if id == 0 {
				return SocketInfo{}, errors.New("sock_diag: cgroup id 0")
			}
			return SocketInfo{CgroupID: id, Inode: inode}, nil
		}
		step := (l + 3) &^ 3 // RTA_ALIGN
		if step >= len(attrs) {
			return SocketInfo{}, ErrNoCgroupID
		}
		attrs = attrs[step:]
	}
	return SocketInfo{}, errors.New("sock_diag: too many attributes")
}

func unmapAP(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func mapAP(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16(ap.Addr().As16()), ap.Port())
}
