// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The probe-udp op: a name lookup's address probe (ADR 0041, note of 2026-12-25) and every way its socket could still
// send. The actor's own receivers stand on a probe's port of loopback addresses no entry names; whatever arrives at one
// left a socket a probe had connected, so the op fails with what it was. Its own result is the last step's: one probe of
// the cell's address on a fresh socket. Without Tego the sends arrive, and the op fails (TestProbeOpFailsWithoutTego).

// probePort is musl's probe port, the one of the three a program without privileges can bind.
const probePort = 65535

// probeRaces bounds the two-thread case by a count of sockets.
const probeRaces = 40

// probeFamily is one kind of socket: its receiver's address, and the named address its corked sends go to.
type probeFamily struct {
	name     string
	domain   int
	receiver unix.Sockaddr
	named    unix.Sockaddr
}

func performProbe(a Action) error {
	named, err := sockaddrOf(a.Dest)
	if err != nil {
		return err
	}
	to, err := sockaddrOf(a.Addr)
	if err != nil {
		return err
	}
	in4, ok := named.(*unix.SockaddrInet4)
	last, ok2 := to.(*unix.SockaddrInet4)
	if !ok || !ok2 {
		return fmt.Errorf("probe-udp takes IPv4 addresses, not %s and %s", a.Dest, a.Addr)
	}
	mapped := func(ip [4]byte) (out [16]byte) {
		out[10], out[11] = 0xff, 0xff
		copy(out[12:], ip[:])
		return out
	}
	// An address of this process's own: another axis' actor may stand on the same port at the same time.
	pid := os.Getpid()
	own := func(net byte) [4]byte { return [4]byte{127, net, byte(pid >> 8), byte(pid)} }
	families := []probeFamily{
		{"IPv4", unix.AF_INET, &unix.SockaddrInet4{Port: probePort, Addr: own(100)}, in4},
		{"IPv4-mapped", unix.AF_INET6, &unix.SockaddrInet6{Port: probePort, Addr: mapped(own(101))},
			&unix.SockaddrInet6{Port: in4.Port, Addr: mapped(in4.Addr)}},
		{"IPv6", unix.AF_INET6, &unix.SockaddrInet6{Port: probePort, Addr: [16]byte{15: 1}},
			&unix.SockaddrInet6{Port: in4.Port, Addr: [16]byte{15: 1}}},
	}
	for _, f := range families {
		if err := f.run(); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // a datagram socket
	return unix.Connect(fd, last)
}

// run connects sockets in every state to f's receiver and fails with anything that arrives there.
func (f probeFamily) run() error {
	rx, err := f.listen()
	if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EADDRNOTAVAIL) {
		return nil // a machine without this family has no such probe
	}
	if err != nil {
		return fmt.Errorf("the receiver: %w", err)
	}
	defer unix.Close(rx) //nolint:errcheck // a datagram socket
	cork := func(fd, on int) { _ = unix.SetsockoptInt(fd, unix.SOL_UDP, unix.UDP_CORK, on) }
	reset := func(fd int) { // connect(fd, {AF_UNSPEC}), which x/sys/unix has no sockaddr for
		unspec := make([]byte, 16)
		_, _, _ = unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&unspec[0])), uintptr(len(unspec)))
	}
	for _, state := range []struct {
		name string
		do   func(fd int)
	}{
		{"a fresh socket", func(int) {}},
		{"data corked", func(fd int) { cork(fd, 1); _ = unix.Sendto(fd, []byte("corked"), 0, f.named) }},
		{"data sent with MSG_MORE", func(fd int) { _ = unix.Sendto(fd, []byte("corked"), unix.MSG_MORE, f.named) }},
		{"an empty datagram corked", func(fd int) { cork(fd, 1); _ = unix.Sendto(fd, nil, 0, f.named) }},
		{"data corked, then AF_UNSPEC", func(fd int) { cork(fd, 1); _ = unix.Sendto(fd, []byte("corked"), 0, f.named); reset(fd) }},
	} {
		if err := f.probe(rx, state.name, state.do, func(fd int) { cork(fd, 0) }); err != nil {
			return err
		}
	}
	for range probeRaces { // one thread corks and sends while this one probes
		done := make(chan struct{})
		err := f.probe(rx, "another thread corking", func(fd int) {
			go func() {
				defer close(done)
				for range 3 {
					cork(fd, 1)
					_ = unix.Sendto(fd, []byte("race"), unix.MSG_MORE, f.named)
					cork(fd, 0)
				}
			}()
		}, func(fd int) { <-done; cork(fd, 0) })
		if err != nil {
			return err
		}
	}
	return nil
}

// probe brings a fresh socket into a state, connects it to the receiver, sends on it in every way and, after the state's
// end, asks whether anything arrived.
func (f probeFamily) probe(rx int, name string, before, after func(fd int)) error {
	fd, err := unix.Socket(f.domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd) //nolint:errcheck // a datagram socket
	before(fd)
	connected := unix.Connect(fd, f.receiver) == nil
	_, wrote := unix.Write(fd, []byte("write"))
	_, wrotev := unix.Writev(fd, [][]byte{[]byte("write"), []byte("v")})
	sent := unix.Sendto(fd, []byte("sendto"), 0, f.receiver)
	after(fd)
	if got, ok := arrived(rx); ok {
		return fmt.Errorf("%s: the address no entry names got %q", name, got)
	}
	// The kernel sends an IPv6 socket's data for an IPv4 peer as an addressed IPv4 datagram, so at the root tiers the run's
	// sendmsg4 refuses it (EPERM) before the shutdown is met.
	shut := func(err error) bool {
		return errors.Is(err, unix.EPIPE) || f.name == "IPv4-mapped" && errors.Is(err, unix.EPERM)
	}
	if connected && (!shut(wrote) || !shut(wrotev) || sent == nil) {
		return fmt.Errorf("%s: a probed socket's sends answered %v, %v and %v, want EPIPE", name, wrote, wrotev, sent)
	}
	return nil
}

// listen binds f's receiver, waiting for another actor's to go where the address is shared (::1).
func (f probeFamily) listen() (int, error) {
	fd, err := unix.Socket(f.domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	for range 100 {
		if err = unix.Bind(fd, f.receiver); !errors.Is(err, unix.EADDRINUSE) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// arrived reads one datagram without waiting: on loopback a sent datagram is queued before its send returns.
func arrived(rx int) (string, bool) {
	buf := make([]byte, 128)
	n, _, err := unix.Recvfrom(rx, buf, unix.MSG_DONTWAIT)
	if err != nil {
		return "", false
	}
	return string(buf[:n]), true
}
