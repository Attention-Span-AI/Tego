// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"net/netip"
	"testing"

	"github.com/attention-span-ai/tego/internal/bpf"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"golang.org/x/sys/unix"
)

func TestConnectApprovalKeyIsExactAndTransportScoped(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.4:443")
	base, err := connectApprovalKey(1, 2, 3, dst, agent.ProtoTCP)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		slot, gen uint32
		cookie    uint64
		dst       netip.AddrPort
		proto     string
		invalid   bool
	}{
		{"different slot", 2, 2, 3, dst, agent.ProtoTCP, false},
		{"different generation", 1, 3, 3, dst, agent.ProtoTCP, false},
		{"different socket", 1, 2, 4, dst, agent.ProtoTCP, false},
		{"different address", 1, 2, 3, netip.MustParseAddrPort("192.0.2.5:443"), agent.ProtoTCP, false},
		{"different port", 1, 2, 3, netip.MustParseAddrPort("192.0.2.4:444"), agent.ProtoTCP, false},
		{"mapped address family", 1, 2, 3, netip.MustParseAddrPort("[::ffff:192.0.2.4]:443"), agent.ProtoTCP, false},
		// A UDP approval is keyed by its own transport: a TCP credit never admits a UDP send.
		{"UDP keyed apart from TCP", 1, 2, 3, dst, agent.ProtoUDP, false},
		{"unix cannot use approval", 1, 2, 3, dst, agent.ProtoUnix, true},
		{"undeclared transport cannot use approval", 1, 2, 3, dst, agent.ProtoInet, true},
		{"no socket identity", 1, 2, 0, dst, agent.ProtoTCP, true},
		{"no generation", 1, 0, 3, dst, agent.ProtoTCP, true},
		{"invalid slot", bpf.MaxSlots, 2, 3, dst, agent.ProtoTCP, true},
		{"unspecified address", 1, 2, 3, netip.MustParseAddrPort("0.0.0.0:443"), agent.ProtoTCP, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := connectApprovalKey(tc.slot, tc.gen, tc.cookie, tc.dst, tc.proto)
			if tc.invalid {
				if err == nil {
					t.Fatalf("invalid identity admitted: %+v", got)
				}
				return
			}
			if err != nil || got == base {
				t.Fatalf("identity aliased baseline: %+v %v", got, err)
			}
		})
	}
}

// TestProbeGrantIsKeyedAsTheAddressIsSpelled: a lookup probe's credit is keyed by the family of its sockaddr, whatever
// the socket's domain, because that chooses connect4 or connect6, and it alone may name port 0. No other grant does.
func TestProbeGrantIsKeyedAsTheAddressIsSpelled(t *testing.T) {
	udp4, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(udp4)
	for _, tc := range []struct {
		name   string
		cookie uint64
		dst    string
		family uint8 // 0: no grant
	}{
		{"glibc's port 0", 7, "192.0.2.4:0", unix.AF_INET},
		{"the mapped spelling", 7, "[::ffff:192.0.2.4]:65535", unix.AF_INET6},
		{"IPv6", 7, "[2001:db8::4]:0", unix.AF_INET6},
		{"no socket identity", 0, "192.0.2.4:9", 0},
		{"the unspecified address", 7, "0.0.0.0:9", 0},
		{"the unspecified address, mapped", 7, "[::ffff:0.0.0.0]:9", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, k := creditHandle()
			dst := netip.MustParseAddrPort(tc.dst)
			revoke, err := h.GrantProbe(nil, tc.cookie, dst)
			if tc.family == 0 {
				if err == nil || k.connects.writes != 0 {
					t.Fatalf("a grant was made: %v, %d rows", err, k.connects.writes)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for key := range k.connects.rows {
				if got := key.(bpf.ConnectApprovalKey); got.Family != tc.family || got.Port != dst.Port() || got.Proto != bpf.ProtoUDP || got.Cookie != tc.cookie {
					t.Errorf("the credit's key is %+v, want family %d, port %d and cookie %d", got, tc.family, dst.Port(), tc.cookie)
				}
			}
			if untaken, err := revoke(); err != nil || !untaken || len(k.connects.rows) != 0 {
				t.Errorf("revoke: untaken=%v %v, %d rows left", untaken, err, len(k.connects.rows))
			}
		})
	}
	h, k := creditHandle()
	zero := netip.MustParseAddrPort("192.0.2.4:0")
	if _, err := h.GrantConnect(nil, udp4, zero, agent.ProtoUDP); err == nil {
		t.Error("a person's approval of a connect was granted for port 0")
	}
	if _, err := h.GrantDatagram(nil, 7, unix.AF_INET, zero); err == nil {
		t.Error("a person's approval of a datagram was granted for port 0")
	}
	if k.connects.writes != 0 {
		t.Errorf("%d credits written for port 0", k.connects.writes)
	}
}

func TestSocketApprovalCookieSurvivesDupAndNotReuse(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	first, err := socketCookie(fd)
	if err != nil {
		t.Fatal(err)
	}
	dup, err := unix.Dup(fd)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dup)
	same, err := socketCookie(dup)
	if err != nil || first != same {
		t.Fatalf("duplicate cookie=%d original=%d err=%v", same, first, err)
	}
	other, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(other)
	different, err := socketCookie(other)
	if err != nil || first == different {
		t.Fatalf("independent socket cookie=%d original=%d err=%v", different, first, err)
	}
}
