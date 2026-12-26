// SPDX-License-Identifier: AGPL-3.0-only

package sockdiag

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// TestProbeAnsweredENOENT: TCPMissing's empty dump says the kernel has no TCP socket diagnostics only when its answer
// carries ENOENT, as an NLMSG_ERROR or an NLMSG_DONE's status; a plain NLMSG_DONE, a listed socket, another errno or a
// short answer leaves the miss a miss.
func TestProbeAnsweredENOENT(t *testing.T) {
	ne := binary.NativeEndian
	answer := func(typ uint16, status int32) []byte {
		m := make([]byte, HdrLen+4)
		ne.PutUint32(m[0:], uint32(len(m)))
		ne.PutUint16(m[4:], typ)
		ne.PutUint32(m[HdrLen:], uint32(status))
		return m
	}
	for _, tc := range []struct {
		name string
		msg  []byte
		want bool
	}{
		{"error ENOENT", answer(ErrorType, -int32(unix.ENOENT)), true},
		{"done ENOENT", answer(unix.NLMSG_DONE, -int32(unix.ENOENT)), true},
		{"done", answer(unix.NLMSG_DONE, 0), false},
		{"error EPERM", answer(ErrorType, -int32(unix.EPERM)), false},
		{"a socket listed", answer(unix.SOCK_DIAG_BY_FAMILY, -int32(unix.ENOENT)), false},
		{"short", answer(ErrorType, -int32(unix.ENOENT))[:HdrLen+2], false},
		{"a length past the datagram", func() []byte {
			m := answer(ErrorType, -int32(unix.ENOENT))
			ne.PutUint32(m[0:], uint32(len(m)+1))
			return m
		}(), false},
	} {
		if got := ProbeAnsweredENOENT(tc.msg); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestRequestNamesTheTuple: the request is an nlmsghdr and an inet_diag_req_v2 of the stated length, for the family, TCP
// and every state, with the tuple the socket's own end first and no cookie.
func TestRequestNamesTheTuple(t *testing.T) {
	src, dst := netip.MustParseAddrPort("127.0.0.1:4000"), netip.MustParseAddrPort("127.0.0.1:5000")
	req := Request(unix.AF_INET, src, dst)
	if len(req) != HdrLen+ReqV2Len || int(binary.NativeEndian.Uint32(req[0:])) != len(req) {
		t.Fatalf("request of %d bytes says %d", len(req), binary.NativeEndian.Uint32(req[0:]))
	}
	body := req[HdrLen:]
	if body[0] != unix.AF_INET || body[1] != unix.IPPROTO_TCP {
		t.Errorf("family %d protocol %d", body[0], body[1])
	}
	if binary.BigEndian.Uint16(body[8:]) != 4000 || binary.BigEndian.Uint16(body[10:]) != 5000 {
		t.Errorf("ports %d %d, want the socket's own end first", binary.BigEndian.Uint16(body[8:]), binary.BigEndian.Uint16(body[10:]))
	}
	// On this machine the probe answers one way or the other without panicking: a kernel has TCP diagnostics or does not.
	_ = TCPMissing()
}
