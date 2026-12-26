// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"net/netip"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sockdiag"
	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// ownKernel is what net.own_servers needs of the kernel besides the calls every run makes. A kernel seam without it
// leaves the key without effect: what it would admit stays refused.
type ownKernel interface {
	bindKernel
	listenKernel
	listenerCookieKernel
	// TCPSocket is sockdiag.TCPSocket: the socket a segment from dst to src would reach.
	TCPSocket(src, dst netip.AddrPort) (sockdiag.Socket, error)
	// SameNetwork reports whether a socket is of this process's network namespace, the one TCPSocket asks about.
	SameNetwork(fd int) (bool, error)
	Sockopt(fd, level, option int) (int, error)
	SetSockopt(fd, level, option, value int) error
	// TCPState is the state of a TCP socket, a number of linux/tcp_states.h.
	TCPState(fd int) (uint8, error)
	// Leads connects a socket of this process to at and says what became of it: ECONNREFUSED where nobody listens, nil for a
	// connection, ETIMEDOUT for no answer in wait, or the kernel's other errno.
	Leads(at netip.AddrPort, wait time.Duration) error
	// BindAs is BindRaw on a thread holding creds.
	BindAs(fd int, creds sys.TaskCreds, sa []byte) error
	// SetSockoptAs sets an option with the bytes a task gave for it, on a thread holding the task's credentials.
	SetSockoptAs(fd int, task taskView, level, option int, value []byte) error
}

func (sysKernel) TCPSocket(src, dst netip.AddrPort) (sockdiag.Socket, error) {
	return sockdiag.TCPSocket(src, dst)
}

// SameNetwork compares the namespaces' cookies (SO_NETNS_COOKIE, Linux 5.14); an older kernel answers ENOPROTOOPT.
func (sysKernel) SameNetwork(fd int) (bool, error) {
	theirs, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return false, err
	}
	own, err := sys.Own(unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0))
	if err != nil {
		return false, err
	}
	defer func() { _ = own.Close() }() // an unused socket: closing it loses nothing
	var ours uint64
	err = own.Borrow(func(n int) (err error) {
		ours, err = unix.GetsockoptUint64(n, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
		return err
	})
	return err == nil && ours == theirs, err
}

func (sysKernel) Sockopt(fd, level, option int) (int, error) {
	return unix.GetsockoptInt(fd, level, option)
}

func (sysKernel) SetSockopt(fd, level, option, value int) error {
	return unix.SetsockoptInt(fd, level, option, value)
}

func (sysKernel) TCPState(fd int) (uint8, error) {
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return 0, err
	}
	return info.State, nil
}

func (k sysKernel) Leads(at netip.AddrPort, wait time.Duration) error {
	family := unix.AF_INET
	if at.Addr().Is6() {
		family = unix.AF_INET6
	}
	own, err := sys.Own(unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0))
	if err != nil {
		return err
	}
	defer func() { _ = own.Close() }() // nothing was sent on it
	return own.Borrow(func(fd int) error {
		err := k.ConnectRaw(fd, relaySockaddr(at, uint16(family)))
		if err != unix.EINPROGRESS { //nolint:errorlint // a raw errno
			return err
		}
		// On the loopback device the answer is there before connect(2) returns, so a busy machine does not delay it.
		fds, end, ready := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}, time.Now().Add(wait), 0
		for err = unix.EINTR; err == unix.EINTR; { //nolint:errorlint // a raw errno
			ready, err = unix.Poll(fds, int(max(0, time.Until(end)).Milliseconds()))
		}
		if err != nil {
			return err
		}
		if ready == 0 {
			return unix.ETIMEDOUT
		}
		failed, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil || failed == 0 {
			return err
		}
		return unix.Errno(failed)
	})
}

func (k sysKernel) BindAs(fd int, creds sys.TaskCreds, sa []byte) error {
	var err error
	if cerr := sys.RunAs(creds, func() { err = k.BindRaw(fd, sa) }); cerr != nil {
		return cerr
	}
	return err
}

func (sysKernel) SetSockoptAs(fd int, task taskView, level, option int, value []byte) error {
	var err error
	if cerr := sys.RunAs(task.creds, func() { err = unix.SetsockoptString(fd, level, option, string(value)) }); cerr != nil {
		return cerr
	}
	return err
}
