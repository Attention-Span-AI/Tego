// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestOwnServersArm: a run with net.own_servers hands the options that would let an outside program share a port with a
// server of the run, or a connect leave this computer after its check, to the supervisor, on both architectures and
// whatever the high halves of the registers hold. Every other option, and every run without the key, is left as it was
// (ADR 0206).
func TestOwnServersArm(t *testing.T) {
	const high = uint64(7) << 32
	cases := []struct {
		name          string
		level, option uint64
		want          uint32
	}{
		{"SO_REUSEPORT", unix.SOL_SOCKET, unix.SO_REUSEPORT, retNotify},
		{"SO_REUSEPORT, int truncation", high | unix.SOL_SOCKET, high | unix.SO_REUSEPORT, retNotify},
		{"SO_BINDTODEVICE", unix.SOL_SOCKET, unix.SO_BINDTODEVICE, retNotify},
		{"SO_BINDTOIFINDEX", unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, retNotify},
		{"TCP_FASTOPEN_CONNECT", unix.SOL_TCP, unix.TCP_FASTOPEN_CONNECT, retNotify},
		{"SO_REUSEADDR", unix.SOL_SOCKET, unix.SO_REUSEADDR, retAllow},
		{"SO_KEEPALIVE", unix.SOL_SOCKET, unix.SO_KEEPALIVE, retAllow},
		{"TCP_NODELAY", unix.SOL_TCP, unix.TCP_NODELAY, retAllow},
		{"TCP_FASTOPEN_CONNECT's number at SOL_SOCKET", unix.SOL_SOCKET, unix.TCP_FASTOPEN_CONNECT, retAllow},
		{"SO_REUSEPORT's number at SOL_TCP", unix.SOL_TCP, unix.SO_REUSEPORT, retAllow},
		{"IPV6_V6ONLY", unix.SOL_IPV6, unix.IPV6_V6ONLY, retAllow},
	}
	check := func(t *testing.T, o filterOpts, armed bool) {
		t.Helper()
		for _, arch := range []Arch{ArchX86_64, ArchARM64} {
			tab, err := tableFor(arch)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range cases {
				want := tc.want
				if !armed {
					want = retAllow
				}
				if got := planeVerdict(t, arch, o, tab.Setsockopt, 3, tc.level, tc.option, 0x9000, 4); got != want {
					t.Errorf("%s, %s, armed %v: %#x, want %#x", arch, tc.name, armed, got, want)
				}
			}
			// The arm leaves the syscall number loaded for the arms after it.
			if got := planeVerdict(t, arch, o, tab.Setsockopt, 3, unix.SOL_TCP, unix.TCP_ULP, 0x9000, 4); o.socket.Restricted && got != retNotify {
				t.Errorf("%s, armed %v: TCP_ULP, an arm behind it, answers %#x", arch, armed, got)
			}
		}
	}
	base := preparedFilterOpts(t, "net: {}\n")
	check(t, base, false)
	own := preparedFilterOpts(t, "net: {own_servers: true}\n")
	check(t, own, true)
	base.ownServers = true
	if !base.socket.Restricted || own.socket != base.socket || own.listenControl != base.listenControl || own.listenersAllowed || base.listenersAllowed {
		t.Errorf("the key changed another part of the filter: %+v, want %+v", own, base)
	}
}
