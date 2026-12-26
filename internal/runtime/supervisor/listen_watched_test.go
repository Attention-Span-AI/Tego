// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"net/netip"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"golang.org/x/sys/unix"
)

// watchPolicy is the contract of a tego watch with no rules of its own: an open network, everything recorded.
func watchPolicy() *Policy {
	pol := testPolicy(nil, nil, nil)
	pol.Rules.Record = agent.RecordFull
	pol.Observe = true
	return pol
}

// TestWatchRecordsWhatAProgramListensOn: each bind and listen of a watched run has a line that names the protocol and
// the address the program asked for, and the kernel does the call itself.
func TestWatchRecordsWhatAProgramListensOn(t *testing.T) {
	const addr = 0x40000
	declared := []agent.ListenRule{{Raw: "tcp://127.0.0.1:8081", Proto: agent.ProtoTCP, Address: netip.MustParseAddr("127.0.0.1"), Port: 8081}}
	netlink := make([]byte, 12)
	netlink[0] = unix.AF_NETLINK
	for _, tc := range []struct {
		name     string
		listen   bool // a listen(2) on a socket that has raw as its name; else a bind(2) to raw
		sockType int
		raw      []byte
		rules    []agent.ListenRule
		proto    string // "" when the call has no line
		dst      string
		rule     string
	}{
		{"tcp", false, unix.SOCK_STREAM, sockaddrIn4("127.0.0.1", 8081), nil, "tcp", "127.0.0.1:8081", ruleUnmatched},
		{"tcp that the contract declares", false, unix.SOCK_STREAM, sockaddrIn4("127.0.0.1", 8081), declared, "tcp", "127.0.0.1:8081", "net.listen[tcp://127.0.0.1:8081]"},
		{"tcp on every address", false, unix.SOCK_STREAM, sockaddrIn4("0.0.0.0", 0), nil, "tcp", "0.0.0.0:0", ruleUnmatched},
		{"tcp over ipv6", false, unix.SOCK_STREAM, sockaddrIn6("::1", 8080), nil, "tcp", "[::1]:8080", ruleUnmatched},
		{"udp", false, unix.SOCK_DGRAM, sockaddrIn4("127.0.0.1", 5353), nil, "udp", "127.0.0.1:5353", ruleUnmatched},
		{"unix path", false, unix.SOCK_STREAM, sockaddrUn("/work/proj/s.sock"), nil, "unix", "unix:/work/proj/s.sock", ruleUnmatched},
		{"abstract unix", false, unix.SOCK_STREAM, sockaddrUn("@svc"), nil, "unix", "unix:@svc", ruleUnmatched},
		{"the netlink socket of a name lookup", false, unix.SOCK_RAW, netlink, nil, "", "", ""},
		{"listen", true, unix.SOCK_STREAM, sockaddrIn4("127.0.0.1", 34567), nil, "tcp", "127.0.0.1:34567", ruleUnmatched},
		{"listen with no bind", true, unix.SOCK_STREAM, sockaddrIn4("0.0.0.0", 0), nil, "tcp", "0.0.0.0:0", ruleUnmatched},
		{"listen on a unix socket", true, unix.SOCK_STREAM, sockaddrUn("/work/proj/s.sock"), nil, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.sockType = tc.sockType
			f.put(addr, tc.raw)
			pol := watchPolicy()
			pol.Rules.Listen = tc.rules
			l, sink := newTestLoop(t, f, pol)
			b := &bindFake{fakeKernel: f}
			k := &listenerFake{bindFake: b, name: tc.raw, cookie: 77}
			l.k = k
			op := "bind"
			if tc.listen {
				op = "listen"
				handleListen(l, notifFor(connectNR(), 4242, 5, 8))
			} else {
				handleBind(l, notifFor(connectNR(), 4242, 5, addr, uint64(len(tc.raw))))
			}
			wantContinue(t, f)
			if len(b.calls) != 0 || k.listens != 0 {
				t.Errorf("the supervisor made %d binds and %d listens itself, want none: a watched run's are the kernel's", len(b.calls), k.listens)
			}
			if f.fdBalance() != 0 {
				t.Errorf("%d descriptors left open (E28)", f.fdBalance())
			}
			if tc.proto == "" {
				if n := len(sink.all()); n != 0 {
					t.Fatalf("%d lines, want none", n)
				}
				return
			}
			ev := sink.one(t)
			wantObserved(t, ev, record.KindNet, tc.rule)
			var p bindPayload
			if err := ev.DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			if p.Op != op || p.Proto != tc.proto || p.Dst != tc.dst || !p.BestEffort {
				t.Errorf("payload %+v, want a best-effort %s of %s %s", p, op, tc.proto, tc.dst)
			}
		})
	}
}

// TestWatchSaysAnUnreadableBind: a bind whose address Tego cannot read goes on, and its line says why it names none.
func TestWatchSaysAnUnreadableBind(t *testing.T) {
	f := newFake() // nothing mapped: every read faults
	l, sink := newTestLoop(t, f, watchPolicy())
	handleBind(l, notifFor(connectNR(), 4242, 5, 0x9000, 16))
	wantContinue(t, f)
	ev := sink.one(t)
	wantObserved(t, ev, record.KindNet, ruleArgsUnreadable)
	var p bindPayload
	if err := ev.DecodePayload(&p); err != nil || p.Op != "bind" || p.Dst != (dest{}).String() {
		t.Errorf("payload %+v (%v), want a bind with no address", p, err)
	}
}
