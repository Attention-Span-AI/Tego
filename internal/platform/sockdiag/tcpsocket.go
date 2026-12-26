// SPDX-License-Identifier: AGPL-3.0-only

package sockdiag

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Socket is what one lookup tells of a TCP socket.
type Socket struct {
	State  uint8  // linux/tcp_states.h, StateListen for one that listens
	Cookie uint64 // SO_COOKIE, which no other socket of this boot has
}

// The states of linux/tcp_states.h a caller of TCPSocket tells apart.
const (
	StateSynSent = 2
	StateSynRecv = 3
	StateClose   = 7
	StateListen  = 10
)

// ErrNoSocket is the kernel's answer that no TCP socket has the tuple.
var ErrNoSocket = errors.New("sock_diag: no socket for the tuple")

// loopbackIndex is the interface index of the loopback device, the same in every network namespace (LOOPBACK_IFINDEX).
const loopbackIndex = 1

// answered says the kernel's TCP diagnostics have answered this process once: a module does not go away again.
var answered atomic.Bool

// TCPSocket asks for the TCP socket of this network namespace whose own end is src and whose far end is dst, or, where no
// connection has that tuple, for the socket that listens on src. It is the lookup the kernel makes for a segment that
// arrives on the loopback device, so with port 0 in dst it names the socket a new connection to src would reach.
// ErrUnsupported is a kernel without TCP diagnostics, whose answer for every tuple is that no socket has it.
func TCPSocket(src, dst netip.AddrPort) (Socket, error) {
	src, dst = unmapped(src), unmapped(dst)
	family := uint8(unix.AF_INET6)
	if src.Addr().Is4() && dst.Addr().Is4() {
		family = unix.AF_INET
	}
	req := Request(family, src, dst)
	binary.NativeEndian.PutUint32(req[HdrLen+8+TupleLen:], loopbackIndex) // a listener bound to the device answers too
	reply, err := Exchange(req)
	if err != nil {
		return Socket{}, err
	}
	s, err := parseSocket(reply, src.Port())
	switch {
	case err == nil:
		answered.Store(true)
	case errors.Is(err, ErrNoSocket) && !answered.Load():
		if TCPMissing() {
			return Socket{}, fmt.Errorf("%w: no TCP lookup", ErrUnsupported)
		}
		answered.Store(true)
	}
	return s, err
}

// parseSocket reads the kernel's answer. The address in it is the socket's own, which for a listener is the one it was
// bound to (0.0.0.0, or an IPv6 one that takes IPv4 too), so only the port is compared with the question.
func parseSocket(msg []byte, port uint16) (Socket, error) {
	ne := binary.NativeEndian
	if len(msg) < HdrLen || int(ne.Uint32(msg)) < HdrLen || int(ne.Uint32(msg)) > len(msg) {
		return Socket{}, fmt.Errorf("sock_diag: malformed reply of %d bytes", len(msg))
	}
	msg = msg[:ne.Uint32(msg)]
	body := msg[HdrLen:]
	switch typ := ne.Uint16(msg[4:]); typ {
	case ErrorType:
		if len(body) < 4 {
			return Socket{}, errors.New("sock_diag: short error reply")
		}
		if errno := unix.Errno(-int32(ne.Uint32(body))); errno != unix.ENOENT {
			return Socket{}, fmt.Errorf("sock_diag: %w", errno)
		}
		return Socket{}, ErrNoSocket
	case unix.SOCK_DIAG_BY_FAMILY:
	default:
		return Socket{}, fmt.Errorf("sock_diag: reply of type %d", typ)
	}
	if len(body) < MsgLen || binary.BigEndian.Uint16(body[4:]) != port {
		return Socket{}, errors.New("sock_diag: reply names another socket")
	}
	cookie := body[4+TupleLen+4:] // after the interface index, its low word first
	return Socket{State: body[1], Cookie: uint64(ne.Uint32(cookie)) | uint64(ne.Uint32(cookie[4:]))<<32}, nil
}

func unmapped(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
}
