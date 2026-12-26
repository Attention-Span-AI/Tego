// SPDX-License-Identifier: AGPL-3.0-only

package sockdiag

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func cookieOf(t *testing.T, c syscall.Conn) (cookie uint64) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if cerr := raw.Control(func(fd uintptr) {
		cookie, err = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
	}); cerr != nil || err != nil {
		t.Fatal(cerr, err)
	}
	return cookie
}

// listenTCP listens on a plain TCP socket. Go makes an MPTCP one by default, whose cookie is not that of the TCP socket
// inside it, which is the one the kernel names.
func listenTCP(t *testing.T, network, address string) *net.TCPListener {
	t.Helper()
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(context.Background(), network, address)
	if err != nil {
		t.Fatalf("no listener on %s: %v", address, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.(*net.TCPListener)
}

// TestTCPSocketNamesTheListener: with port 0 as the far end the answer is the socket a new connection would reach, by its
// cookie, whatever address it was bound to, and that no socket would is an answer of its own.
func TestTCPSocketNamesTheListener(t *testing.T) {
	for _, tc := range []struct{ network, bound, asked string }{
		{"tcp4", "127.0.0.1:0", "127.0.0.1"},
		{"tcp4", "0.0.0.0:0", "127.0.0.1"},
		{"tcp4", "0.0.0.0:0", "127.0.0.9"},
		{"tcp", "[::]:0", "127.0.0.1"},
		{"tcp", "[::]:0", "::ffff:127.0.0.1"},
		{"tcp6", "[::1]:0", "::1"},
	} {
		t.Run(tc.bound+" asked for "+tc.asked, func(t *testing.T) {
			ln := listenTCP(t, tc.network, tc.bound)
			at := netip.AddrPortFrom(netip.MustParseAddr(tc.asked), uint16(ln.Addr().(*net.TCPAddr).Port))
			anyone := netip.AddrPortFrom(at.Addr(), 0)
			got, err := TCPSocket(at, anyone)
			if want := (Socket{State: StateListen, Cookie: cookieOf(t, ln)}); err != nil || got != want {
				t.Errorf("the listener is %+v (%v), want %+v", got, err, want)
			}
			if err := ln.Close(); err != nil {
				t.Fatal(err)
			}
			if got, err := TCPSocket(at, anyone); !errors.Is(err, ErrNoSocket) {
				t.Errorf("with the listener closed: %+v (%v), want no socket", got, err)
			}
		})
	}
}

// TestTCPSocketNamesAConnection: a connection is found by either end, and the end that is asked for is the one answered.
func TestTCPSocketNamesAConnection(t *testing.T) {
	ln := listenTCP(t, "tcp4", "127.0.0.1:0")
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	near, far := client.LocalAddr().(*net.TCPAddr).AddrPort(), client.RemoteAddr().(*net.TCPAddr).AddrPort()
	mine, err := TCPSocket(near, far)
	if err != nil || mine.Cookie != cookieOf(t, client.(*net.TCPConn)) || mine.State == StateListen {
		t.Errorf("the client's end is %+v (%v)", mine, err)
	}
	theirs, err := TCPSocket(far, near)
	if err != nil || theirs.State == StateListen || theirs.Cookie == mine.Cookie || theirs.Cookie == cookieOf(t, ln) {
		t.Errorf("the server's end is %+v (%v), want the accepted connection", theirs, err)
	}
}

// TestParseSocket: an answer that is short, about another port or an error is never taken for a socket.
func TestParseSocket(t *testing.T) {
	ne := binary.NativeEndian
	reply := func(typ uint16, body []byte) []byte {
		m := append(make([]byte, HdrLen), body...)
		ne.PutUint32(m, uint32(len(m)))
		ne.PutUint16(m[4:], typ)
		return m
	}
	body := make([]byte, MsgLen)
	body[0], body[1] = unix.AF_INET6, StateListen
	binary.BigEndian.PutUint16(body[4:], 3000)
	ne.PutUint32(body[4+TupleLen+4:], 7)
	ne.PutUint32(body[4+TupleLen+8:], 1)
	errno := func(e unix.Errno) []byte { return ne.AppendUint32(nil, uint32(-int32(e))) }
	for _, tc := range []struct {
		name string
		msg  []byte
		want Socket
		err  error // nil with an empty want: any error
	}{
		{"a listener", reply(unix.SOCK_DIAG_BY_FAMILY, body), Socket{State: StateListen, Cookie: 1<<32 | 7}, nil},
		{"no socket", reply(ErrorType, errno(unix.ENOENT)), Socket{}, ErrNoSocket},
		{"another error", reply(ErrorType, errno(unix.EPERM)), Socket{}, unix.EPERM},
		{"a short error", reply(ErrorType, nil), Socket{}, nil},
		{"another port", reply(unix.SOCK_DIAG_BY_FAMILY, make([]byte, MsgLen)), Socket{}, nil},
		{"a short message", reply(unix.SOCK_DIAG_BY_FAMILY, body[:MsgLen-1]), Socket{}, nil},
		{"another type", reply(unix.NLMSG_DONE, body), Socket{}, nil},
		{"nothing", nil, Socket{}, nil},
		{"a length past the datagram", func() []byte { m := reply(unix.SOCK_DIAG_BY_FAMILY, body); ne.PutUint32(m, 4096); return m }(), Socket{}, nil},
	} {
		got, err := parseSocket(tc.msg, 3000)
		if got != tc.want || (err == nil) != (tc.want != Socket{}) || tc.err != nil && !errors.Is(err, tc.err) {
			t.Errorf("%s: %+v (%v), want %+v (%v)", tc.name, got, err, tc.want, tc.err)
		}
	}
}
