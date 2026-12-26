// SPDX-License-Identifier: AGPL-3.0-only

package sockdiag

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// Sizes of the structures in linux/inet_diag.h and linux/netlink.h; golang.org/x/sys defines the constants but not
// these structures.
const (
	HdrLen    = 16                 // struct nlmsghdr
	SockIDLen = 48                 // struct inet_diag_sockid: sport, dport, src[4], dst[4], if, cookie[2]
	ReqV2Len  = 8 + SockIDLen      // struct inet_diag_req_v2: family, protocol, ext, pad, states, id
	MsgLen    = 4 + SockIDLen + 20 // struct inet_diag_msg: ..., id, expires, rqueue, wqueue, uid, inode
	TupleLen  = 36                 // sport, dport, src[4], dst[4]: the part of the id a reply echoes
	ErrorType = 2                  // NLMSG_ERROR
	ReplyMax  = 8 << 10            // one answer: the message and its few attributes
)

// ErrUnsupported is a kernel whose socket(2) refuses the NETLINK_SOCK_DIAG protocol: it has no sock_diag at all.
var ErrUnsupported = errors.New("sock_diag: the kernel has no socket diagnostics")

// Exchange sends one sock_diag request on a socket of its own and returns the first datagram of the answer. The kernel
// answers an exact lookup inside the send that asks it; the receive timeout is for one that does not.
func Exchange(req []byte) ([]byte, error) {
	fd, err := sys.Own(unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG))
	if err != nil {
		if errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EAFNOSUPPORT) {
			return nil, fmt.Errorf("%w: socket: %w", ErrUnsupported, err)
		}
		return nil, fmt.Errorf("sock_diag: socket: %w", err)
	}
	defer func() { _ = fd.Close() }() // a receive-only netlink socket: closing it loses nothing
	var reply []byte
	err = fd.Borrow(func(n int) error {
		if err := unix.SetsockoptTimeval(n, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
			return fmt.Errorf("sock_diag: timeout: %w", err)
		}
		if err := unix.Sendto(n, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return fmt.Errorf("sock_diag: send: %w", err)
		}
		buf := make([]byte, ReplyMax)
		got, _, err := unix.Recvfrom(n, buf, 0)
		if err != nil {
			return fmt.Errorf("sock_diag: receive: %w", err)
		}
		reply = buf[:got]
		return nil
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// Request is an nlmsghdr and an inet_diag_req_v2 naming one TCP socket by its tuple, in any state, with no cookie
// (INET_DIAG_NOCOOKIE): src is the socket's own end, dst the far end. Ports and addresses are in network order; the
// header is in host order.
func Request(family uint8, src, dst netip.AddrPort) []byte {
	req := make([]byte, HdrLen+ReqV2Len)
	ne := binary.NativeEndian
	ne.PutUint32(req[0:], uint32(len(req)))
	ne.PutUint16(req[4:], unix.SOCK_DIAG_BY_FAMILY)
	ne.PutUint16(req[6:], unix.NLM_F_REQUEST)
	ne.PutUint32(req[8:], 1) // sequence
	body := req[HdrLen:]
	body[0], body[1] = family, unix.IPPROTO_TCP
	ne.PutUint32(body[4:], 0xffffffff) // every TCP state
	PutTuple(body[8:], family, src, dst)
	ne.PutUint64(body[8+40:], 0xffffffffffffffff) // the cookie: INET_DIAG_NOCOOKIE
	return req
}

// PutTuple writes the tuple part of an inet_diag_sockid: the socket's own end as source, the far end as destination, an
// AF_INET address in the first four bytes of its sixteen.
func PutTuple(id []byte, family uint8, src, dst netip.AddrPort) {
	binary.BigEndian.PutUint16(id[0:], src.Port())
	binary.BigEndian.PutUint16(id[2:], dst.Port())
	if family == unix.AF_INET {
		s, d := src.Addr().As4(), dst.Addr().As4()
		copy(id[4:], s[:])
		copy(id[20:], d[:])
		return
	}
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(id[4:], s[:])
	copy(id[20:], d[:])
}

// TCPMissing reports whether the kernel has no TCP socket diagnostics: asked for a dump of the TCP sockets in no state,
// which lists nothing, a kernel with inet_diag and tcp_diag answers NLMSG_DONE, and one without them ENOENT, the answer
// its exact lookup gave. Any other answer, or none, is not taken for a missing module: the miss stays a miss.
func TCPMissing() bool {
	any4 := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	req := Request(unix.AF_INET, any4, any4)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[HdrLen+4:], 0) // no state: the dump lists no socket
	reply, err := Exchange(req)
	return err == nil && ProbeAnsweredENOENT(reply)
}

// ProbeAnsweredENOENT reads TCPMissing's answer: true for an NLMSG_ERROR, or an NLMSG_DONE whose status is set, carrying
// ENOENT.
func ProbeAnsweredENOENT(msg []byte) bool {
	ne := binary.NativeEndian
	if len(msg) < HdrLen+4 || int(ne.Uint32(msg[0:])) < HdrLen+4 || int(ne.Uint32(msg[0:])) > len(msg) {
		return false
	}
	switch ne.Uint16(msg[4:]) {
	case ErrorType, unix.NLMSG_DONE:
		return unix.Errno(-int32(ne.Uint32(msg[HdrLen:]))) == unix.ENOENT
	}
	return false
}
