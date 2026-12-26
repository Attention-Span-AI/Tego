// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && (amd64 || arm64)

package supervisor

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A lookup probe's socket on the real kernel (shutBothWays, ADR 0041's note of 2026-12-25), on loopback and without a
// run: the test plays the agent and the relay itself. "named" is a receiver the rules would admit, "unnamed" the
// address the probe connects to, which must never get a byte.

// probeFamily is one kind of socket a probe is made on, with the addresses of the two receivers.
type probeFamily struct {
	name           string
	domain         int
	named, unnamed string // the receivers' own addresses
	mapped         bool   // the socket is AF_INET6 and names them IPv4-mapped
}

var probeFamilies = []probeFamily{
	{"IPv4", unix.AF_INET, "127.0.0.1:0", "127.0.0.2:0", false},
	{"IPv4-mapped", unix.AF_INET6, "127.0.0.1:0", "127.0.0.2:0", true},
	{"IPv6", unix.AF_INET6, "[::1]:0", "[::1]:0", false},
}

// probeReceiver listens on ap and returns its socket and the address f's sockets name it by.
func (f probeFamily) probeReceiver(t *testing.T, ap string) (*net.UDPConn, unix.Sockaddr) {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(ap)))
	if err != nil {
		if f.named == "[::1]:0" {
			t.Skipf("no IPv6 loopback: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	at := c.LocalAddr().(*net.UDPAddr).AddrPort()
	if f.domain == unix.AF_INET {
		return c, &unix.SockaddrInet4{Port: int(at.Port()), Addr: at.Addr().Unmap().As4()}
	}
	return c, &unix.SockaddrInet6{Port: int(at.Port()), Addr: at.Addr().As16()}
}

func (f probeFamily) socket(t *testing.T) int {
	t.Helper()
	fd, err := unix.Socket(f.domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

// received is every datagram c got before the marker this sends it last, which shows the receiver was reachable all
// along.
func (f probeFamily) received(t *testing.T, c *net.UDPConn, to unix.Sockaddr) []string {
	t.Helper()
	const marker = "marker"
	s := f.socket(t)
	defer unix.Close(s) //nolint:errcheck // a test's datagram socket
	if err := unix.Sendto(s, []byte(marker), 0, to); err != nil {
		t.Fatalf("the control socket's datagram: %v", err)
	}
	if err := c.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var got []string
	buf := make([]byte, 256)
	for {
		n, _, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("the control socket's datagram never arrived: %v (before it: %q)", err, got)
		}
		if string(buf[:n]) == marker {
			return got
		}
		got = append(got, string(buf[:n]))
	}
}

// disconnect is connect(fd, {AF_UNSPEC}).
func disconnect(fd int) error { return connectRaw(fd, make([]byte, 16)) }

func setCork(fd, on int) error { return unix.SetsockoptInt(fd, unix.SOL_UDP, unix.UDP_CORK, on) }

// TestIntegrationAProbedSocketCanNeverSend: once shutBothWays took a fresh socket, every way of sending on it, through
// any descriptor of it and after any later connect, fails EPIPE, and neither receiver gets a byte.
func TestIntegrationAProbedSocketCanNeverSend(t *testing.T) {
	l := &Loop{k: sysKernel{}}
	for _, f := range probeFamilies {
		t.Run(f.name, func(t *testing.T) {
			named, toNamed := f.probeReceiver(t, f.named)
			unnamed, toUnnamed := f.probeReceiver(t, f.unnamed)
			fd := f.socket(t)
			defer unix.Close(fd) //nolint:errcheck // a test's datagram socket
			if err := l.shutBothWays(fd); err != nil {
				t.Fatalf("a fresh socket was not taken: %v", err)
			}
			if err := unix.Connect(fd, toUnnamed); err != nil {
				t.Fatalf("the probe's connect: %v", err)
			}
			if port, err := l.k.LocalPort(fd); err != nil || port == 0 {
				t.Fatalf("the connected socket has local port %d (%v): the lookup reads its source address here", port, err)
			}
			file, err := os.Open(filepath.Join("testdata", "..", "doc.go"))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close() //nolint:errcheck // read-only
			other, err := unix.Dup(fd)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(other) //nolint:errcheck // a test's datagram socket
			passed := passFD(t, fd)
			defer unix.Close(passed) //nolint:errcheck // a test's datagram socket

			sends := func(when string) {
				t.Helper()
				for _, w := range []struct {
					name string
					send func() error
				}{
					{"write", func() error { _, err := unix.Write(fd, []byte("x")); return err }},
					{"write on a dup", func() error { _, err := unix.Write(other, []byte("x")); return err }},
					{"write on a passed descriptor", func() error { _, err := unix.Write(passed, []byte("x")); return err }},
					{"writev", func() error { _, err := unix.Writev(fd, [][]byte{[]byte("x"), []byte("y")}); return err }},
					{"sendto the unnamed address", func() error { return unix.Sendto(fd, []byte("x"), 0, toUnnamed) }},
					{"sendto the named address", func() error { return unix.Sendto(fd, []byte("x"), 0, toNamed) }},
					{"sendto with MSG_MORE", func() error { return unix.Sendto(fd, []byte("x"), unix.MSG_MORE, toNamed) }},
					{"an empty sendto", func() error { return unix.Sendto(fd, nil, 0, toNamed) }},
					{"sendmsg", func() error { return unix.Sendmsg(fd, []byte("x"), nil, toUnnamed, 0) }},
					{"sendmmsg", func() error { return sendOneMMsg(fd, []byte("x")) }},
					{"sendfile", func() error { off := int64(0); _, err := unix.Sendfile(fd, int(file.Fd()), &off, 16); return err }},
				} {
					err := w.send()
					noPeer := errors.Is(err, unix.EDESTADDRREQ) && !l.k.Connected(fd) // an unaddressed send after the reset
					if !errors.Is(err, unix.EPIPE) && !noPeer {
						t.Errorf("%s, %s: %v, want EPIPE", when, w.name, err)
					}
				}
			}
			sends("connected to the probe's address")
			if err := setCork(fd, 1); err != nil {
				t.Fatal(err)
			}
			sends("corked")
			if err := setCork(fd, 0); err != nil {
				t.Fatal(err)
			}
			if err := disconnect(fd); err != nil {
				t.Fatalf("AF_UNSPEC: %v", err)
			}
			sends("reset with AF_UNSPEC")
			if err := unix.Connect(fd, toNamed); err != nil {
				t.Fatal(err)
			}
			sends("connected to the named address")
			if f.mapped {
				if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_ADDRFORM, unix.AF_INET); err != nil {
					t.Fatalf("IPV6_ADDRFORM: %v", err)
				}
				toUnnamed = &unix.SockaddrInet4{Port: toUnnamed.(*unix.SockaddrInet6).Port, Addr: [4]byte{127, 0, 0, 2}}
				toNamed = &unix.SockaddrInet4{Port: toNamed.(*unix.SockaddrInet6).Port, Addr: [4]byte{127, 0, 0, 1}}
				if err := unix.Connect(fd, toUnnamed); err != nil {
					t.Fatal(err)
				}
				sends("made IPv4 with IPV6_ADDRFORM")
				f.domain = unix.AF_INET // the control sockets below name the receivers as the converted socket does
			}
			for who, got := range map[string][]string{"named": f.received(t, named, toNamed), "unnamed": f.received(t, unnamed, toUnnamed)} {
				if len(got) != 0 {
					t.Errorf("the %s receiver got %q from a socket that was shut", who, got)
				}
			}
		})
	}
}

// msgProbe is MSG_PROBE (include/linux/socket.h), which golang.org/x/sys/unix does not define: a send that queues nothing.
const msgProbe = 0x10

// corkings are the ways a datagram can already wait on the socket a probe is made on, or look as if it did. held says
// the queue has a buffer, so the socket must not be taken; the others leave nothing queued.
var corkings = []struct {
	name string
	held bool
	do   func(fd int, to unix.Sockaddr) error
}{
	{"data corked", true, func(fd int, to unix.Sockaddr) error {
		return errors.Join(setCork(fd, 1), unix.Sendto(fd, []byte("corked"), 0, to))
	}},
	{"data sent with MSG_MORE", true, func(fd int, to unix.Sockaddr) error {
		return unix.Sendto(fd, []byte("corked"), unix.MSG_MORE, to)
	}},
	{"an empty datagram corked", true, func(fd int, to unix.Sockaddr) error {
		return errors.Join(setCork(fd, 1), unix.Sendto(fd, nil, 0, to))
	}},
	{"data corked, then AF_UNSPEC", true, func(fd int, to unix.Sockaddr) error {
		return errors.Join(setCork(fd, 1), unix.Sendto(fd, []byte("corked"), 0, to), disconnect(fd))
	}},
	{"the cork set, nothing sent", false, func(fd int, _ unix.Sockaddr) error { return setCork(fd, 1) }},
	{"MSG_MORE with MSG_PROBE, then AF_UNSPEC", false, func(fd int, to unix.Sockaddr) error {
		return errors.Join(unix.Sendto(fd, []byte("corked"), unix.MSG_MORE|msgProbe, to), disconnect(fd))
	}},
}

// TestIntegrationCorkedDataNeverReachesTheProbesAddress: the shutdown does not hold data that waits on the socket, and
// an IPv4 connect moves it to the connected address, so a socket with anything queued is not taken. Each cell then goes
// on as the relay would (the connect only where the socket was taken) and as an agent could (a send, the uncork).
func TestIntegrationCorkedDataNeverReachesTheProbesAddress(t *testing.T) {
	l := &Loop{k: sysKernel{}}
	for _, f := range probeFamilies {
		for _, c := range corkings {
			t.Run(f.name+"/"+c.name, func(t *testing.T) {
				_, toNamed := f.probeReceiver(t, f.named)
				unnamed, toUnnamed := f.probeReceiver(t, f.unnamed)
				fd := f.socket(t)
				defer unix.Close(fd) //nolint:errcheck // a test's datagram socket
				if err := c.do(fd, toNamed); err != nil {
					t.Fatalf("setting the socket up: %v", err)
				}
				if err := disconnect(fd); err != nil { // no local port: only the queue can say the socket is in use
					t.Fatal(err)
				}
				queued, err := l.k.SendQueue(fd)
				if err != nil || queued != 0 != c.held {
					t.Fatalf("the queue holds %d bytes (%v), want some: %v", queued, err, c.held)
				}
				taken := l.shutBothWays(fd)
				if (taken != nil) != c.held {
					t.Errorf("shutBothWays: %v, want a refusal: %v", taken, c.held)
				}
				if taken == nil {
					if err := unix.Connect(fd, toUnnamed); err != nil {
						t.Fatal(err)
					}
				}
				_, _ = unix.Write(fd, []byte("more")) // what these come to is the socket's: the receiver is judged
				_ = setCork(fd, 0)
				if got := f.received(t, unnamed, toUnnamed); len(got) != 0 {
					t.Errorf("the unnamed receiver got %q", got)
				}
			})
		}
	}
}

// TestIntegrationTheQueueIsReadAfterTheShutdown: data corked between the first look at the socket and the shutdown is
// what the second read of the queue is for. The kernel seam corks it there.
func TestIntegrationTheQueueIsReadAfterTheShutdown(t *testing.T) {
	for _, f := range probeFamilies {
		t.Run(f.name, func(t *testing.T) {
			_, toNamed := f.probeReceiver(t, f.named)
			unnamed, toUnnamed := f.probeReceiver(t, f.unnamed)
			fd := f.socket(t)
			defer unix.Close(fd) //nolint:errcheck // a test's datagram socket
			l := &Loop{k: corkBeforeShut{to: toNamed}}
			if err := l.shutBothWays(fd); !errors.Is(err, errProbeSocket) {
				t.Errorf("shutBothWays: %v, want a refusal: a datagram waits on the socket", err)
				if err := unix.Connect(fd, toUnnamed); err != nil {
					t.Fatal(err)
				}
			}
			_ = setCork(fd, 0)
			if got := f.received(t, unnamed, toUnnamed); len(got) != 0 {
				t.Errorf("the unnamed receiver got %q", got)
			}
		})
	}
}

// corkBeforeShut is the real kernel, with another thread's corked datagram landing just before the shutdown.
type corkBeforeShut struct {
	sysKernel
	to unix.Sockaddr
}

func (k corkBeforeShut) ShutSend(fd int) error {
	if err := errors.Join(setCork(fd, 1), unix.Sendto(fd, []byte("late"), 0, k.to)); err != nil {
		return err
	}
	return k.sysKernel.ShutSend(fd)
}

// probeRaceRounds bounds TestIntegrationCorkingRacesTheProbe by a count: one fresh socket per round.
const probeRaceRounds = 3000

// TestIntegrationCorkingRacesTheProbe: one thread corks datagrams to the named address and pushes them in a loop while
// another takes the socket for a probe and connects it. Whichever comes first, nothing reaches the unnamed address.
func TestIntegrationCorkingRacesTheProbe(t *testing.T) {
	l := &Loop{k: sysKernel{}}
	for _, f := range probeFamilies {
		t.Run(f.name, func(t *testing.T) {
			_, toNamed := f.probeReceiver(t, f.named)
			unnamed, toUnnamed := f.probeReceiver(t, f.unnamed)
			taken := 0
			for i := range probeRaceRounds {
				fd := f.socket(t)
				start, done := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(done)
					runtime.LockOSThread()
					defer runtime.UnlockOSThread()
					<-start
					for range 4 {
						_ = unix.Sendto(fd, []byte("race"), unix.MSG_MORE, toNamed)
						_ = disconnect(fd)
						_ = setCork(fd, 1)
						_, _ = unix.Write(fd, []byte("race"))
						_ = setCork(fd, 0)
					}
				}()
				close(start)
				for range i % 5 {
					runtime.Gosched() // moves the probe along the other thread's calls from round to round
				}
				if l.shutBothWays(fd) == nil {
					taken++
					_ = unix.Connect(fd, toUnnamed)
					_, _ = unix.Write(fd, []byte("probe"))
				}
				<-done
				_ = setCork(fd, 0)
				if err := unix.Close(fd); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("%d of %d sockets taken for a probe", taken, probeRaceRounds)
			if taken == 0 || taken == probeRaceRounds {
				t.Logf("the two threads never met: this machine's run of the test shows one order only")
			}
			if got := f.received(t, unnamed, toUnnamed); len(got) != 0 {
				t.Errorf("the unnamed receiver got %d datagrams, the first %q", len(got), got[0])
			}
		})
	}
}

// attachFilter puts a one-instruction classic filter on fd that keeps the first keep bytes of a datagram, as an agent can.
func attachFilter(fd int, keep uint32) error {
	f := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: keep}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &f})
}

// hears sends p from peer to the socket fd, which is connected to it, and reports what fd got. The same peer's datagram
// to a control socket, connected without the probe, goes out after it: once that one arrived, fd had its turn.
func (f probeFamily) hears(t *testing.T, peer *net.UDPConn, toPeer unix.Sockaddr, fd int, p string) (string, bool) {
	t.Helper()
	control := f.socket(t)
	defer unix.Close(control) //nolint:errcheck // a test's datagram socket
	if err := unix.Connect(control, toPeer); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetsockoptTimeval(control, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 20}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []int{fd, control} {
		sa, err := unix.Getsockname(s)
		if err != nil {
			t.Fatal(err)
		}
		var at netip.AddrPort
		switch sa := sa.(type) {
		case *unix.SockaddrInet4:
			at = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(sa.Port))
		case *unix.SockaddrInet6:
			at = netip.AddrPortFrom(netip.AddrFrom16(sa.Addr).Unmap(), uint16(sa.Port))
		}
		if _, err := peer.WriteToUDPAddrPort([]byte(p), at); err != nil {
			t.Fatalf("the peer's datagram to %s: %v", at, err)
		}
	}
	buf := make([]byte, 64)
	if n, _, err := unix.Recvfrom(control, buf, 0); err != nil || string(buf[:n]) != p {
		t.Fatalf("the control socket, connected without the probe, got %q (%v), want %q", buf[:max(n, 0)], err, p)
	}
	n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
	if err != nil {
		return "", false
	}
	return string(buf[:n]), true
}

// TestIntegrationAProbedSocketHearsNothing: a probe gives its socket a local port, and the address it is connected to
// could send there. A filter the kernel holds locked drops all of it, and nothing the agent does takes the filter off.
func TestIntegrationAProbedSocketHearsNothing(t *testing.T) {
	l := &Loop{k: sysKernel{}}
	for _, f := range probeFamilies {
		t.Run(f.name, func(t *testing.T) {
			named, toNamed := f.probeReceiver(t, f.named)
			unnamed, toUnnamed := f.probeReceiver(t, f.unnamed)
			fd := f.socket(t)
			defer unix.Close(fd) //nolint:errcheck // a test's datagram socket
			probe := func(to unix.Sockaddr) {
				t.Helper()
				if err := l.shutBothWays(fd); err != nil {
					t.Fatalf("the socket was not taken: %v", err)
				}
				if err := unix.Connect(fd, to); err != nil {
					t.Fatal(err)
				}
			}
			probe(toUnnamed)
			if got, ok := f.hears(t, unnamed, toUnnamed, fd, "hello"); ok {
				t.Errorf("the probed socket got %q from the address no entry names", got)
			}
			passed := passFD(t, fd)
			defer unix.Close(passed) //nolint:errcheck // a test's datagram socket
			for _, on := range []int{fd, passed} {
				for name, err := range map[string]error{
					"detach":              unix.SetsockoptInt(on, unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0),
					"attach":              attachFilter(on, 0xffffffff),
					"attach a BPF object": unix.SetsockoptInt(on, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, -1), // EBADF without the lock
					"unlock":              unix.SetsockoptInt(on, unix.SOL_SOCKET, unix.SO_LOCK_FILTER, 0),
				} {
					if !errors.Is(err, unix.EPERM) {
						t.Errorf("%s: %v, want EPERM", name, err)
					}
				}
			}
			// An encapsulation socket hands a datagram to its own handler first, which gives back what is not ESP.
			const udpEncap, espInUDP = 100, 2 // UDP_ENCAP, UDP_ENCAP_ESPINUDP (include/uapi/linux/udp.h)
			if err := unix.SetsockoptInt(fd, unix.SOL_UDP, udpEncap, espInUDP); err != nil {
				t.Logf("no ESP in UDP here: %v", err)
			} else if got, ok := f.hears(t, unnamed, toUnnamed, fd, "\x00\x00\x00\x00hello"); ok {
				t.Errorf("as an encapsulation socket it got %q", got)
			}
			// glibc's second address on the same socket: reset, and the probe is taken again on the locked filter.
			if err := disconnect(fd); err != nil {
				t.Fatal(err)
			}
			probe(toNamed)
			if got, ok := f.hears(t, named, toNamed, fd, "again"); ok {
				t.Errorf("after a second probe it got %q", got)
			}
		})
	}
}

// TestIntegrationAProbedSocketsFilterIsTheOneRead: a filter the agent put there first is replaced where it can be, and
// one it locked refuses the probe.
func TestIntegrationAProbedSocketsFilterIsTheOneRead(t *testing.T) {
	l := &Loop{k: sysKernel{}}
	lock := func(fd int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_LOCK_FILTER, 1) }
	for _, f := range probeFamilies {
		for _, c := range []struct {
			name  string
			taken bool
			do    func(fd int) error
		}{
			{"its own filter, not locked", true, func(fd int) error { return attachFilter(fd, 0xffffffff) }},
			{"its own filter, locked", false, func(fd int) error { return errors.Join(attachFilter(fd, 0xffffffff), lock(fd)) }},
			{"no filter, locked", false, lock},
			{"a longer filter, locked", false, func(fd int) error {
				long := [3]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_IMM}, {Code: unix.BPF_LD | unix.BPF_IMM}, {Code: unix.BPF_RET | unix.BPF_K, K: 0xffffffff}}
				prog := unix.SockFprog{Len: uint16(len(long)), Filter: &long[0]}
				return errors.Join(unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog), lock(fd))
			}},
			{"the same filter, locked", true, func(fd int) error { return errors.Join(attachFilter(fd, 0), lock(fd)) }},
		} {
			t.Run(f.name+"/"+c.name, func(t *testing.T) {
				unnamed, toUnnamed := f.probeReceiver(t, f.unnamed)
				fd := f.socket(t)
				defer unix.Close(fd) //nolint:errcheck // a test's datagram socket
				if err := c.do(fd); err != nil {
					t.Fatalf("setting the socket up: %v", err)
				}
				err := l.shutBothWays(fd)
				if (err == nil) != c.taken {
					t.Fatalf("shutBothWays: %v, want it taken: %v", err, c.taken)
				}
				if err != nil {
					return
				}
				if err := unix.Connect(fd, toUnnamed); err != nil {
					t.Fatal(err)
				}
				if got, ok := f.hears(t, unnamed, toUnnamed, fd, "hello"); ok {
					t.Errorf("the probed socket got %q", got)
				}
			})
		}
	}
}

// TestIntegrationSwappingTheFilterRacesTheProbe: one thread puts its own filter on the socket and takes filters off in a
// loop while another takes the socket for a probe and connects it. A socket that was taken hears nothing.
func TestIntegrationSwappingTheFilterRacesTheProbe(t *testing.T) {
	l := &Loop{k: sysKernel{}}
	for _, f := range probeFamilies {
		t.Run(f.name, func(t *testing.T) {
			unnamed, toUnnamed := f.probeReceiver(t, f.unnamed)
			taken, heard := 0, 0
			for i := range probeRaceRounds {
				fd := f.socket(t)
				start, done := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(done)
					runtime.LockOSThread()
					defer runtime.UnlockOSThread()
					<-start
					for range 8 {
						_ = attachFilter(fd, 0xffffffff)
						_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DETACH_FILTER, 0)
						_ = attachFilter(fd, 0xffffffff)
					}
				}()
				close(start)
				for range i % 5 {
					runtime.Gosched() // moves the probe along the other thread's calls from round to round
				}
				err := l.shutBothWays(fd)
				<-done
				if err == nil {
					taken++
					if err := unix.Connect(fd, toUnnamed); err != nil {
						t.Fatal(err)
					}
					if _, ok := f.hears(t, unnamed, toUnnamed, fd, "hello"); ok {
						heard++
					}
				}
				if err := unix.Close(fd); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("%d of %d sockets taken for a probe", taken, probeRaceRounds)
			if heard != 0 {
				t.Errorf("%d of %d taken sockets heard the address no entry names", heard, taken)
			}
		})
	}
}

// passFD sends fd over a unix socket pair and returns the descriptor the other end received.
func passFD(t *testing.T, fd int) int {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0]) //nolint:errcheck // a test's socket pair
	defer unix.Close(pair[1]) //nolint:errcheck // a test's socket pair
	if err := unix.Sendmsg(pair[0], []byte("f"), unix.UnixRights(fd), nil, 0); err != nil {
		t.Fatal(err)
	}
	oob := make([]byte, unix.CmsgSpace(4))
	_, n, _, _, err := unix.Recvmsg(pair[1], make([]byte, 1), oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:n])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("control messages %v (%v)", msgs, err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("descriptors %v (%v)", fds, err)
	}
	return fds[0]
}

// sendOneMMsg is sendmmsg(2) of one message with no address.
func sendOneMMsg(fd int, p []byte) error {
	iov := unix.Iovec{Base: &p[0]}
	iov.SetLen(len(p))
	msg := struct {
		hdr unix.Msghdr
		len uint32
		_   [4]byte
	}{hdr: unix.Msghdr{Iov: &iov}}
	msg.hdr.SetIovlen(1)
	_, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd), uintptr(unsafe.Pointer(&msg)), 1, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
