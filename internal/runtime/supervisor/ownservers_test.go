// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/platform/sockdiag"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const (
	established = 1 // TCP_ESTABLISHED

	theSocket  = 55  // the cookie of the socket the agent's call is made on
	runsServer = 100 // the cookie of a socket this loop bound for the run
	outsider   = 200 // the cookie of a socket of a program outside the run

	optValue = 0x50000
)

// ownFake is a kernel with TCP sockets to ask about: who listens where, and the connection of the agent's socket.
type ownFake struct {
	*listenerFake
	mu        sync.Mutex
	elsewhere bool  // the agent's socket is of another network namespace
	sameErr   error // SameNetwork's
	diagErr   error // TCPSocket's
	options   map[int]int
	set       []string // the options set, "as task" for one set with the task's credentials
	listeners map[string]uint64
	asked     int               // questions about a listener
	boundAs   []sys.TaskCreds   // the rights each bind under the key was made with
	listening bool              // the agent's socket listens already
	leads     map[string]error  // what a connect to an address gets where nobody listens, for one that is not refused
	led       []string          // the addresses Leads was asked about
	on        func(call string) // called at each bind, listen and look at a port
	held      []int             // how many duplicates are open at each answer

	// The connection the agent's socket has: its own end and its peer, the states of the two ends, 0 for none.
	local, peer netip.AddrPort
	near, far   uint8
	// connect answers a connect to an address, 0 established.
	connect func(f *ownFake, to netip.AddrPort) error
	// dissolved gets a value when a connection or a request is dissolved.
	dissolved chan struct{}
}

var (
	ownLocal = netip.MustParseAddrPort("127.0.0.1:50000")
	turnedTo = netip.MustParseAddrPort("10.42.0.7:5432") // where a program in the kernel sends a connect to a server of the run
)

// takes makes the connection to an address there is.
func (f *ownFake) takes(to netip.AddrPort) { f.is(to, established, established) }

func (f *ownFake) is(to netip.AddrPort, near, far uint8) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.local, f.peer, f.near, f.far = ownLocal, to, near, far
	if to.Addr().Is6() {
		f.local = netip.AddrPortFrom(loopback6, ownLocal.Port())
	}
}

func (f *ownFake) listen(at string, cookie uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cookie == 0 {
		delete(f.listeners, at)
	} else {
		f.listeners[at] = cookie
	}
}

func (f *ownFake) TCPSocket(src, dst netip.AddrPort) (sockdiag.Socket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.diagErr != nil {
		return sockdiag.Socket{}, f.diagErr
	}
	if dst.Port() == 0 {
		f.asked++
	}
	switch {
	case f.near != 0 && src == f.local && dst == f.peer:
		return sockdiag.Socket{State: f.near, Cookie: theSocket}, nil
	case f.far != 0 && src == f.peer && dst == f.local:
		return sockdiag.Socket{State: f.far, Cookie: 999}, nil
	}
	if cookie, ok := f.listeners[src.String()]; ok {
		return sockdiag.Socket{State: sockdiag.StateListen, Cookie: cookie}, nil
	}
	return sockdiag.Socket{}, sockdiag.ErrNoSocket
}

func (f *ownFake) SameNetwork(int) (bool, error) { return !f.elsewhere, f.sameErr }

func (f *ownFake) TCPState(int) (uint8, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.near != 0:
		return f.near, nil
	case f.listening:
		return sockdiag.StateListen, nil
	}
	return sockdiag.StateClose, nil
}

func (f *ownFake) Leads(at netip.AddrPort, _ time.Duration) error {
	f.led = append(f.led, at.String())
	f.does("look")
	if err, ok := f.leads[at.String()]; ok {
		return err
	}
	return unix.ECONNREFUSED
}

func (f *ownFake) ListenRaw(fd, backlog int) error {
	f.does("listen")
	return f.listenerFake.ListenRaw(fd, backlog)
}

func (f *ownFake) BindRaw(fd int, sa []byte) error {
	f.does("bind")
	return f.listenerFake.BindRaw(fd, sa)
}

func (f *ownFake) does(call string) {
	if f.on != nil {
		f.on(call)
	}
}

func (f *ownFake) Send(r *sysResp) error {
	f.mu.Lock()
	f.held = append(f.held, f.fdBalance())
	f.mu.Unlock()
	return f.fakeKernel.Send(r)
}

func (f *ownFake) Sockopt(_, _, option int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.options[option], nil
}

func (f *ownFake) SetSockopt(_, _, option, value int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set = append(f.set, optionSet(option, value))
	return nil
}

func (f *ownFake) BindAs(fd int, creds sys.TaskCreds, sa []byte) error {
	f.mu.Lock()
	f.boundAs = append(f.boundAs, creds)
	f.mu.Unlock()
	return f.BindRaw(fd, sa)
}

func (f *ownFake) SetSockoptAs(_ int, _ taskView, _, option int, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set = append(f.set, optionSet(option, int(value[0]))+" as task")
	return nil
}

func optionSet(option, value int) string {
	name := map[int]string{unix.SO_REUSEPORT: "SO_REUSEPORT", unix.SO_BINDTODEVICE: "SO_BINDTODEVICE"}[option]
	return name + "=" + string(rune('0'+value))
}

func (f *ownFake) SocketNameRaw(int) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.near == 0 {
		return slices.Clone(f.name), nil
	}
	return relaySockaddr(f.local, uint16(sockFamily(f.local))), nil
}

func sockFamily(ap netip.AddrPort) int {
	if ap.Addr().Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// ConnectRaw records the address and answers what the test's connect does; AF_UNSPEC dissolves the connection.
func (f *ownFake) ConnectRaw(fd int, sa []byte) error {
	_ = f.fakeKernel.ConnectRaw(fd, sa) // recorded
	to := parseSockaddr(sa)
	if to.isUnspec() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.near, f.far, f.local, f.peer = 0, 0, netip.AddrPort{}, netip.AddrPort{}
		f.dissolved <- struct{}{}
		return nil
	}
	return f.connect(f, to.ap)
}

func payloadOf[T any](t *testing.T, ev *record.Event) (p T) {
	t.Helper()
	if err := json.Unmarshal(ev.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func ownPolicy() *Policy {
	p := testPolicy(nil, nil, nil)
	p.Rules.Tier, p.Rules.OwnServers = backend.TierLandlock, true
	return p
}

// newOwnLoop is a loop whose kernel has one server of the run and one outside it on each of the addresses the tests use.
func newOwnLoop(t *testing.T, p *Policy, opts Options) (*Loop, *ownFake, *testSink) {
	t.Helper()
	f := newFake()
	f.sockType, f.sockProto, f.sockDomain = unix.SOCK_STREAM, unix.IPPROTO_TCP, unix.AF_INET
	l, sink := newTestLoopOpts(t, f, p, opts)
	k := &ownFake{listenerFake: &listenerFake{bindFake: &bindFake{fakeKernel: f}, name: sockaddrIn4("0.0.0.0", 0), cookie: theSocket},
		options: map[int]int{}, listeners: map[string]uint64{"127.0.0.1:3000": runsServer, "[::1]:3000": runsServer,
			"127.0.0.1:5432": outsider, "[::1]:5432": outsider},
		connect:   func(f *ownFake, to netip.AddrPort) error { f.takes(to); return nil },
		dissolved: make(chan struct{}, 8)}
	l.k = k
	l.own.add(runsServer, ownSocket{})
	return l, k, sink
}

func (f *ownFake) connectsTo() []string {
	f.fakeKernel.mu.Lock()
	defer f.fakeKernel.mu.Unlock()
	var out []string
	for _, sa := range f.connects {
		out = append(out, parseSockaddr(sa).String())
	}
	return out
}

func connectOf(f *ownFake, raw []byte) *notif {
	f.put(0x40000, raw)
	return notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(raw)))
}

// TestOwnServerConnect: who listens on a loopback port decides a connect no entry names. Nothing is sent unless it is the
// run's own server, and the address connected to is the one that was asked about.
func TestOwnServerConnect(t *testing.T) {
	refused := func(what string) func(*testing.T, *record.Event, record.NetPayload) {
		return func(t *testing.T, ev *record.Event, p record.NetPayload) {
			t.Helper()
			if ev.Verdict != record.VerdictRefused || ev.Rule != ruleUnmatched || p.What != what {
				t.Errorf("line %s %s, what %q: want a refusal, unmatched, %q", ev.Verdict, ev.Rule, p.What, what)
			}
		}
	}
	allowed := func(errno unix.Errno) func(*testing.T, *record.Event, record.NetPayload) {
		return func(t *testing.T, ev *record.Event, p record.NetPayload) {
			t.Helper()
			if ev.Verdict != record.VerdictAllow || ev.Rule != agent.OwnServersRule || p.SyscallErrno != int(errno) || p.SyscallRet != -int64(errno) {
				t.Errorf("line %s %s, errno %d: want an allow under own_servers with errno %d", ev.Verdict, ev.Rule, p.SyscallErrno, errno)
			}
		}
	}
	const eacces = unix.EACCES
	run4, run6 := sockaddrIn4("127.0.0.1", 3000), sockaddrIn6("::1", 3000)
	for _, tc := range []struct {
		name     string
		raw      []byte
		setup    func(l *Loop, f *ownFake)
		errno    unix.Errno
		connects []string
		line     func(*testing.T, *record.Event, record.NetPayload)
	}{
		{name: "a server of the run", raw: run4, connects: []string{"127.0.0.1:3000"}, line: allowed(0)},
		{name: "over IPv6", raw: run6, connects: []string{"[::1]:3000"}, line: allowed(0)},
		{name: "a mapped address", raw: sockaddrIn6("::ffff:127.0.0.1", 3000), connects: []string{"127.0.0.1:3000"}, line: allowed(0)},
		{name: "0.0.0.0 is 127.0.0.1", raw: sockaddrIn4("0.0.0.0", 3000), connects: []string{"127.0.0.1:3000"}, line: allowed(0)},
		{name: ":: is ::1", raw: sockaddrIn6("::", 3000), connects: []string{"[::1]:3000"}, line: allowed(0)},
		{name: "nobody listens", raw: sockaddrIn4("127.0.0.1", 4000), errno: unix.ECONNREFUSED, line: allowed(unix.ECONNREFUSED)},
		{name: "a program outside the run", raw: sockaddrIn4("127.0.0.1", 5432), errno: eacces, line: refused(record.WhatOutsidePort)},
		{name: "a program outside the run, by 0.0.0.0", raw: sockaddrIn4("0.0.0.0", 5432), errno: eacces, line: refused(record.WhatOutsidePort)},
		{name: "a program outside the run, over IPv6", raw: sockaddrIn6("::1", 5432), errno: eacces, line: refused(record.WhatOutsidePort)},
		{name: "another address", raw: sockaddrIn4("192.0.2.1", 3000), errno: eacces, line: refused("")},
		{name: "no port", raw: sockaddrIn4("127.0.0.1", 0), errno: eacces, line: refused("")},
		{name: "a kernel without socket diagnostics", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.diagErr = sockdiag.ErrUnsupported }},
		{name: "without the key", raw: run4, errno: eacces, line: refused(""),
			setup: func(l *Loop, _ *ownFake) { l.table.Load().ownServers = false }},
		{name: "a socket of another network namespace", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.elsewhere = true }},
		{name: "a socket whose namespace is not known", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.sameErr = unix.ENOPROTOOPT }},
		{name: "a UDP socket", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.sockType, f.sockProto = unix.SOCK_DGRAM, unix.IPPROTO_UDP }},
		{name: "an MPTCP socket", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.sockProto = unix.IPPROTO_MPTCP }},
		{name: "a socket whose family is not known", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.sockDomainErr = unix.EBADF }},
		{name: "a socket bound to another device", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.options[unix.SO_BINDTOIFINDEX] = 2 }},
		{name: "a socket bound to lo", raw: run4, connects: []string{"127.0.0.1:3000"}, line: allowed(0),
			setup: func(_ *Loop, f *ownFake) { f.options[unix.SO_BINDTOIFINDEX] = 1 }},
		{name: "a socket that connects at the first write", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.options[unix.TCP_FASTOPEN_CONNECT] = 1 }},
		{name: "a socket with a source route", raw: run4, errno: eacces, line: refused(""),
			setup: func(_ *Loop, f *ownFake) { f.sourceRouted = true }},
		{name: "a server that asked for both families is reached by ::1", raw: sockaddrIn6("::1", 3001), connects: []string{"127.0.0.1:3001"}, line: allowed(0),
			setup: func(l *Loop, f *ownFake) { f.listen("127.0.0.1:3001", 101); l.own.add(101, ownSocket{both: true}) }},
		{name: "one that asked for IPv4 is not", raw: sockaddrIn6("::1", 3001), errno: unix.ECONNREFUSED, line: allowed(unix.ECONNREFUSED),
			setup: func(l *Loop, f *ownFake) { f.listen("127.0.0.1:3001", 101); l.own.add(101, ownSocket{}) }},
		{name: "nor by a socket of IPv6 alone", raw: sockaddrIn6("::1", 3001), errno: unix.ECONNREFUSED, line: allowed(unix.ECONNREFUSED),
			setup: func(l *Loop, f *ownFake) {
				f.listen("127.0.0.1:3001", 101)
				l.own.add(101, ownSocket{both: true})
				f.options[unix.IPV6_V6ONLY] = 1
			}},
		{name: "a program outside the run on ::1 stays refused beside such a server", raw: sockaddrIn6("::1", 5432), errno: eacces, line: refused(record.WhatOutsidePort),
			setup: func(l *Loop, f *ownFake) { f.listen("127.0.0.1:5432", 101); l.own.add(101, ownSocket{both: true}) }},
		{name: "the port changes hands before the connect", raw: run4, errno: eacces, line: refused(record.WhatCut),
			connects: []string{"127.0.0.1:3000", "unspec"},
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, to netip.AddrPort) error {
					f.listen("127.0.0.1:3000", outsider)
					f.takes(to)
					return nil
				}
			}},
		{name: "the server ends right after", raw: run4, connects: []string{"127.0.0.1:3000"}, line: allowed(0),
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, to netip.AddrPort) error {
					f.listen("127.0.0.1:3000", 0)
					f.takes(to)
					return nil
				}
			}},
		{name: "the connection does not end on this computer", raw: run4, errno: eacces, line: refused(record.WhatCut),
			connects: []string{"127.0.0.1:3000", "unspec"},
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, to netip.AddrPort) error { f.is(to, established, 0); return nil }
			}},
		{name: "a program in the kernel turns the connect to another address", raw: run4, errno: eacces, line: refused(record.WhatCut),
			connects: []string{"127.0.0.1:3000", "unspec"},
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, _ netip.AddrPort) error { f.takes(turnedTo); return nil }
			}},
		{name: "and an event loop's connect", raw: run4, errno: eacces, line: refused(record.WhatCut),
			connects: []string{"127.0.0.1:3000", "unspec"},
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, _ netip.AddrPort) error { f.takes(turnedTo); return unix.EINPROGRESS }
			}},
		{name: "a turned connect no answer comes to", raw: run4, errno: unix.ETIMEDOUT, line: allowed(unix.ETIMEDOUT),
			connects: []string{"127.0.0.1:3000", "unspec"},
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, _ netip.AddrPort) error {
					f.is(turnedTo, sockdiag.StateSynSent, 0)
					return unix.EINPROGRESS
				}
			}},
		{name: "an event loop's connect that is refused", raw: run4, errno: unix.EINPROGRESS, connects: []string{"127.0.0.1:3000"}, line: allowed(0),
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(*ownFake, netip.AddrPort) error { return unix.EINPROGRESS }
			}},
		{name: "an event loop's connect that is through", raw: run4, errno: unix.EINPROGRESS, connects: []string{"127.0.0.1:3000"}, line: allowed(0),
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, to netip.AddrPort) error { f.takes(to); return unix.EINPROGRESS }
			}},
		{name: "an event loop's connect no answer comes to", raw: run4, errno: unix.ETIMEDOUT, line: allowed(unix.ETIMEDOUT),
			connects: []string{"127.0.0.1:3000", "unspec"},
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, to netip.AddrPort) error {
					f.is(to, sockdiag.StateSynSent, 0)
					return unix.EINPROGRESS
				}
			}},
		{name: "a connect that a signal interrupts leaves no request", raw: run4, errno: unix.ETIMEDOUT, line: allowed(unix.ETIMEDOUT),
			connects: []string{"127.0.0.1:3000", "unspec"},
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, to netip.AddrPort) error {
					f.is(to, sockdiag.StateSynSent, 0)
					return unix.EINTR
				}
			}},
		{name: "a waiting connect is taken back and the listener asked for again", raw: run4, errno: eacces, line: refused(record.WhatOutsidePort),
			connects: []string{"127.0.0.1:3000", "unspec"},
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, to netip.AddrPort) error {
					f.is(to, sockdiag.StateSynSent, 0)
					f.listen("127.0.0.1:3000", outsider) // the run's server gave its port away meanwhile
					<-f.dissolved                        // a blocking connect returns once its request is dissolved
					return unix.ECONNRESET
				}
			}},
		{name: "a connection made before is left alone", raw: run4, errno: unix.EISCONN, connects: []string{"127.0.0.1:3000"}, line: allowed(unix.EISCONN),
			setup: func(_ *Loop, f *ownFake) {
				f.connect = func(f *ownFake, _ netip.AddrPort) error {
					f.takes(netip.MustParseAddrPort("192.0.2.7:443"))
					return unix.EISCONN
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
			if parseSockaddr(tc.raw).family == unix.AF_INET6 {
				f.sockDomain = unix.AF_INET6
			}
			if tc.setup != nil {
				tc.setup(l, f)
			}
			handleConnect(l, connectOf(f, tc.raw))
			resp, ok := f.lastResp()
			if !ok || resp.Error != -int32(tc.errno) || resp.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 {
				t.Errorf("answer %+v, want errno %d", resp, tc.errno)
			}
			if got := f.connectsTo(); !slices.Equal(got, tc.connects) {
				t.Errorf("connects %v, want %v", got, tc.connects)
			}
			ev := sink.one(t)
			p := payloadOf[record.NetPayload](t, ev)
			if want := parseSockaddr(tc.raw).String(); p.Dst != want {
				t.Errorf("the line names %s, want what the program asked for, %s", p.Dst, want)
			}
			tc.line(t, ev, p)
			if f.fdBalance() != 0 {
				t.Errorf("a duplicate leaked: %d", f.fdBalance())
			}
		})
	}
}

// TestOwnServerConnectInAPause: a pause does not wait for a connect that a busy server of the run keeps waiting. Its request
// is taken back once and the program told that nobody answered.
func TestOwnServerConnectInAPause(t *testing.T) {
	l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
	f.connect = func(f *ownFake, to netip.AddrPort) error {
		f.is(to, sockdiag.StateSynSent, 0)
		<-f.dissolved
		return unix.ECONNRESET
	}
	n := connectOf(f, sockaddrIn4("127.0.0.1", 3000))
	l.draining.Store(true)
	handleConnect(l, n)
	resp, _ := f.lastResp()
	if got := f.connectsTo(); resp.Error != -int32(unix.ETIMEDOUT) || !slices.Equal(got, []string{"127.0.0.1:3000", "unspec"}) {
		t.Errorf("answer %+v after %d connects, want ETIMEDOUT after one that was dissolved", resp, len(got))
	}
	sink.one(t)
}

// TestOwnServerConnectYields: what the contract, a live block and a gate say of the port comes first.
func TestOwnServerConnectYields(t *testing.T) {
	block := liveblock.CompileEntries([]liveblock.Entry{{Kind: liveblock.KindNet, Value: "localhost:3000", By: "uid:1 pid:2 cli", At: time.Now()}}, 1, liveblock.Resolved{})
	gated := func(score int) func(*Policy) {
		return func(p *Policy) { p.Rules.Gate = testGate(t, gate.NetTo, "127.0.0.1:3000", score) }
	}
	for _, tc := range []struct {
		name   string
		policy func(*Policy)
		opts   Options
		rule   string
		reason record.Reason
	}{
		{name: "a live block", opts: Options{LiveBlocks: func() *liveblock.Set { return block }}, rule: "live", reason: record.ReasonNetNotAllowed},
		{name: "Tego's own port", policy: func(p *Policy) { p.Rules.Builtins = &agent.BuiltinRefusals{ServePort: 3000} },
			rule: agent.BuiltinTegoSurface, reason: record.ReasonNetNotAllowed},
		{name: "a gate that asks", policy: gated(60), rule: "gate", reason: record.ReasonNetGate},
		{name: "a gate that refuses", policy: gated(90), rule: "gate", reason: record.ReasonNetGate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ownPolicy()
			if tc.policy != nil {
				tc.policy(p)
			}
			l, f, sink := newOwnLoop(t, p, tc.opts)
			handleConnect(l, connectOf(f, sockaddrIn4("127.0.0.1", 3000)))
			resp, _ := f.lastResp()
			ev := sink.one(t)
			if resp.Error != -int32(unix.EACCES) || len(f.connectsTo()) != 0 || ev.Verdict != record.VerdictRefused ||
				ev.Reason != tc.reason || !strings.Contains(ev.Rule, tc.rule) {
				t.Errorf("answer %+v, connects %v, line %s %s %s; want a refusal under %q", resp, f.connectsTo(), ev.Verdict, ev.Rule, ev.Reason, tc.rule)
			}
		})
	}
}

// TestOwnServerBind: a bind this loop makes for a server of the run is one to this computer alone, on a socket that
// shares its port with nobody.
func TestOwnServerBind(t *testing.T) {
	lan := []agent.ListenRule{{Raw: "tcp://192.0.2.1:3000", Proto: agent.ProtoTCP, Address: netip.MustParseAddr("192.0.2.1"), Port: 3000}}
	for _, tc := range []struct {
		name  string
		raw   []byte
		setup func(p *Policy, f *ownFake)
		bound string // the address bound, "" for a refusal
		rule  string
		both  bool
		errno unix.Errno // of a refusal, EACCES when zero
	}{
		{name: "a named port", raw: sockaddrIn4("127.0.0.1", 3000), bound: "127.0.0.1:3000", rule: ruleOwnServers},
		{name: "another loopback address", raw: sockaddrIn4("127.0.0.5", 80), bound: "127.0.0.5:80", rule: ruleOwnServers},
		{name: "::1", raw: sockaddrIn6("::1", 0), bound: "[::1]:0", rule: ruleOwnServers},
		{name: "all IPv4 addresses", raw: sockaddrIn4("0.0.0.0", 0), bound: "127.0.0.1:0", rule: ruleOwnServers},
		{name: "all addresses of both families", raw: sockaddrIn6("::", 3000), bound: "127.0.0.1:3000", rule: ruleOwnServers, both: true},
		{name: "all IPv6 addresses alone", raw: sockaddrIn6("::", 3000), bound: "[::1]:3000", rule: ruleOwnServers,
			setup: func(_ *Policy, f *ownFake) { f.options[unix.IPV6_V6ONLY] = 1 }},
		{name: "all IPv4 addresses on an IPv6 socket", raw: sockaddrIn6("::ffff:0.0.0.0", 3000), bound: "127.0.0.1:3000", rule: ruleOwnServers},
		{name: "the machine's address", raw: sockaddrIn4("192.0.2.1", 3000), rule: ruleUnmatched, errno: unix.EADDRNOTAVAIL},
		{name: "the machine's IPv6 address", raw: sockaddrIn6("2001:db8::1", 3000), rule: ruleUnmatched, errno: unix.EADDRNOTAVAIL},
		{name: "the machine's address without the key", raw: sockaddrIn4("192.0.2.1", 3000), rule: ruleUnmatched,
			setup: func(p *Policy, _ *ownFake) {
				p.Rules.OwnServers = false
				p.Rules.Builtins = &agent.BuiltinRefusals{ServePort: 7433}
			}},
		{name: "the machine's address with an entry", raw: sockaddrIn4("192.0.2.1", 3000), bound: "192.0.2.1:3000", rule: "net.listen[tcp://192.0.2.1:3000]",
			setup: func(p *Policy, _ *ownFake) { p.Rules.Listen = lan }},
		{name: "a port beside that entry", raw: sockaddrIn4("127.0.0.1", 3001), bound: "127.0.0.1:3001", rule: ruleOwnServers,
			setup: func(p *Policy, _ *ownFake) { p.Rules.Listen = lan }},
		{name: "Tego's own port", raw: sockaddrIn4("0.0.0.0", 7433), rule: agent.BuiltinTegoSurface,
			setup: func(p *Policy, _ *ownFake) { p.Rules.Builtins = &agent.BuiltinRefusals{ServePort: 7433} }},
		{name: "another network namespace", raw: sockaddrIn4("127.0.0.1", 3000), rule: ruleUnmatched,
			setup: func(_ *Policy, f *ownFake) { f.elsewhere = true }},
		{name: "a tier that needs root", raw: sockaddrIn4("127.0.0.1", 3000), rule: ruleUnmatched,
			setup: func(p *Policy, _ *ownFake) {
				p.Rules.Tier = backend.TierCgroup
				p.Rules.Builtins = &agent.BuiltinRefusals{ServePort: 7433} // without either the bind is the kernel's
			}},
		{name: "without the key", raw: sockaddrIn4("127.0.0.1", 3000), rule: ruleUnmatched,
			setup: func(p *Policy, _ *ownFake) {
				p.Rules.OwnServers = false
				p.Rules.Builtins = &agent.BuiltinRefusals{ServePort: 7433}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ownPolicy()
			l, f, _ := newOwnLoop(t, p, Options{})
			if tc.setup != nil {
				tc.setup(p, f)
			}
			sink := &testSink{}
			l.table.Store(compile(p))
			l.sink = sink
			if parseSockaddr(tc.raw).family == unix.AF_INET6 {
				f.sockDomain = unix.AF_INET6
			}
			f.name = sockaddrIn4("127.0.0.1", 41000)
			f.taskCreds = sys.TaskCreds{EUID: 1000}
			f.put(0x40000, tc.raw)
			handleBind(l, notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(tc.raw))))
			resp, _ := f.lastResp()
			ev := sink.one(t)
			pay := payloadOf[record.NetPayload](t, ev)
			if ev.Rule != tc.rule || pay.Dst != parseSockaddr(tc.raw).String() {
				t.Errorf("the line names %s under %s, want %s", pay.Dst, ev.Rule, tc.rule)
			}
			own, kept := l.own.get(theSocket)
			if tc.bound == "" {
				want := cmp.Or(tc.errno, unix.EACCES)
				if resp.Error != -int32(want) || len(f.calls) != 0 || kept {
					t.Fatalf("answer %+v, %d binds, remembered %v: want a refusal, %v", resp, len(f.calls), kept, want)
				}
				if ev.Verdict != record.VerdictRefused || pay.SyscallErrno != int(want) {
					t.Errorf("the line says %s with error %d, want %s with %d", ev.Verdict, pay.SyscallErrno, record.VerdictRefused, want)
				}
				return
			}
			if resp.Error != 0 || len(f.calls) != 1 || parseSockaddr(f.calls[0]).String() != tc.bound {
				t.Fatalf("answer %+v, binds %v: want one to %s", resp, f.calls, tc.bound)
			}
			if !slices.Equal(f.set, []string{"SO_REUSEPORT=0"}) {
				t.Errorf("options set %v: the socket may still share its port", f.set)
			}
			if asTask := len(f.boundAs) == 1 && f.boundAs[0].Equal(f.taskCreds); asTask != (tc.rule == ruleOwnServers) {
				t.Errorf("bound with the program's own rights: %v under %s", asTask, tc.rule)
			}
			if !kept || own.both != tc.both {
				t.Errorf("the socket is remembered %v, for both families %v, want %v", kept, own.both, tc.both)
			}
			if wantBound := map[bool]string{true: "127.0.0.1:41000"}[tc.rule == ruleOwnServers]; pay.Bound != wantBound {
				t.Errorf("the line says the socket was bound to %q, want %q", pay.Bound, wantBound)
			}
		})
	}
}

// TestOwnServerOneAfterTheOther: under the key nothing else is bound or made to listen while the loop does one of the two,
// the look at the port included. And when the program is answered, the loop holds no copy of the socket any more: the port
// is free as soon as the program closes it, by the key and by an entry of net.listen.
func TestOwnServerOneAfterTheOther(t *testing.T) {
	const port = 41000
	bind := func(l *Loop, f *ownFake) {
		raw := sockaddrIn4("127.0.0.1", port)
		f.put(0x40000, raw)
		handleBind(l, notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(raw))))
	}
	listen := func(l *Loop, _ *ownFake) { handleListen(l, notifFor(connectNR(), 4242, 5, 5)) }
	for _, tc := range []struct {
		name       string
		key, entry bool
		does       func(l *Loop, f *ownFake)
		calls      []string
		errno      unix.Errno
	}{
		{name: "a bind", key: true, does: bind, calls: []string{"bind"}},
		{name: "a bind by an entry", key: true, entry: true, does: bind, calls: []string{"bind"}},
		{name: "a bind by an entry, without the key", entry: true, does: bind, calls: []string{"bind"}},
		{name: "a listen", key: true, does: listen, calls: []string{"look", "listen"}},
		{name: "a listen by an entry", key: true, entry: true, does: listen, calls: []string{"look", "listen"}},
		{name: "a listen by an entry, without the key", entry: true, does: listen, calls: []string{"listen"}},
		{name: "a listen that is refused", does: listen, errno: unix.EACCES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ownPolicy()
			p.Rules.OwnServers = tc.key
			p.Rules.Builtins = &agent.BuiltinRefusals{ServePort: 7433}
			if tc.entry {
				p.Rules.Listen = []agent.ListenRule{{Raw: "tcp://127.0.0.1:41000", Proto: agent.ProtoTCP, Address: loopback4, Port: port}}
			}
			l, f, _ := newOwnLoop(t, p, Options{})
			l.own.add(theSocket, ownSocket{})
			f.name = sockaddrIn4("127.0.0.1", port)
			var calls []string
			f.on = func(call string) {
				calls = append(calls, call)
				free := l.own.turn.TryLock()
				if free {
					l.own.turn.Unlock()
				}
				if free == tc.key {
					t.Errorf("another call could be made during the %s: %v", call, free)
				}
			}
			tc.does(l, f)
			if resp, _ := f.lastResp(); resp.Error != -int32(tc.errno) || !slices.Equal(calls, tc.calls) {
				t.Errorf("answer %+v after %v, want errno %d after %v", resp, calls, tc.errno, tc.calls)
			}
			if !slices.Equal(f.held, []int{0}) {
				t.Errorf("duplicates open at the answer: %v, want one answer with none", f.held)
			}
		})
	}
}

// TestOwnServerBindThatFails: a bind the kernel refuses makes no server of the run.
func TestOwnServerBindThatFails(t *testing.T) {
	l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
	f.err = unix.EADDRINUSE
	raw := sockaddrIn4("0.0.0.0", 3000)
	f.put(0x40000, raw)
	handleBind(l, notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(raw))))
	resp, _ := f.lastResp()
	p := payloadOf[record.NetPayload](t, sink.one(t))
	if _, kept := l.own.get(theSocket); resp.Error != -int32(unix.EADDRINUSE) || kept || p.SyscallErrno != int(unix.EADDRINUSE) || p.Bound != "" {
		t.Errorf("answer %+v, remembered %v, line %+v", resp, kept, p)
	}
}

// TestOwnServerRequestTakenBack, on the real kernel: a connect that waits on a server with a full queue returns once its
// request is taken back, nothing of it reaches the server later, and the same socket connects when there is room.
func TestOwnServerRequestTakenBack(t *testing.T) {
	l, _, _ := newOwnLoop(t, ownPolicy(), Options{})
	k := sysKernel{}
	l.k = k
	socket := func() int {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	name := func(fd int) netip.AddrPort {
		raw, err := k.SocketNameRaw(fd)
		if err != nil {
			t.Fatal(err)
		}
		return parseSockaddr(raw).ap
	}
	server := socket()
	if err := errors.Join(k.BindRaw(server, sockaddrIn4("127.0.0.1", 0)), k.ListenRaw(server, 0)); err != nil {
		t.Fatal(err)
	}
	at := name(server)
	to := relaySockaddr(at, unix.AF_INET)
	first, second := socket(), socket()
	// A connect that nobody takes back ends by itself after some 15 seconds, not after two minutes.
	if err := unix.SetsockoptInt(second, unix.IPPROTO_TCP, unix.TCP_SYNCNT, 3); err != nil {
		t.Fatal(err)
	}
	if err := k.ConnectRaw(first, to); err != nil { // a queue of 0 holds one connection
		t.Fatal(err)
	}
	stop := l.takeBackLater(k, second)
	if err := k.ConnectRaw(second, to); !stop() || err == nil {
		t.Fatalf("the connect that had to wait: %v, and nothing was taken back", err)
	}
	if _, state, err := l.connection(k, second, at); state != 0 || err != nil {
		t.Errorf("a request is left behind: state %d, %v", state, err)
	}
	accept := func() netip.AddrPort {
		fd, _, err := unix.Accept4(server, unix.SOCK_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unix.Close(fd) }()
		raw, err := unix.Getpeername(fd)
		if err != nil {
			t.Fatal(err)
		}
		return netip.AddrPortFrom(loopback4, uint16(raw.(*unix.SockaddrInet4).Port))
	}
	if got := accept(); got != name(first) {
		t.Errorf("the server's first connection is from %v", got)
	}
	stop = l.takeBackLater(k, second)
	if err := k.ConnectRaw(second, to); stop() || err != nil {
		t.Fatalf("the same socket, once there is room: %v", err)
	}
	if got := accept(); got != name(second) {
		t.Errorf("the next connection is from %v, want the socket's own %v", got, name(second))
	}
}

// TestOwnServerBindWithoutRights: a program whose rights cannot be read gets no server, and one that stopped waiting
// gets no bind at all.
func TestOwnServerBindWithoutRights(t *testing.T) {
	l, f, _ := newOwnLoop(t, ownPolicy(), Options{})
	f.taskErr = unix.ESRCH
	raw := sockaddrIn4("127.0.0.1", 3000)
	f.put(0x40000, raw)
	handleBind(l, notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(raw))))
	resp, _ := f.lastResp()
	if _, kept := l.own.get(theSocket); resp.Error != -int32(unix.EACCES) || len(f.calls) != 0 || kept {
		t.Errorf("answer %+v, %d binds, remembered %v: want EACCES and none", resp, len(f.calls), kept)
	}
}

// TestOwnServerBindUndone: the line says nothing of an address the record would not take, which a thread that dissolves the
// socket's bind before its name is read could otherwise bring about.
func TestOwnServerBindUndone(t *testing.T) {
	for _, name := range [][]byte{sockaddrIn4("127.0.0.1", 0), sockaddrIn4("0.0.0.0", 41000), sockaddrUn("/x"), nil} {
		l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
		f.name = name
		raw := sockaddrIn4("0.0.0.0", 0)
		f.put(0x40000, raw)
		handleBind(l, notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(raw))))
		if p := payloadOf[record.NetPayload](t, sink.one(t)); p.Bound != "" {
			t.Errorf("a socket named %v: the line says %q", name, p.Bound)
		}
	}
}

// TestOwnServerListen: only a socket this loop bound on this computer listens, with a queue that does not fill at once, and
// only where its port does not lead to another server already.
func TestOwnServerListen(t *testing.T) {
	const inUse = unix.EADDRINUSE
	for _, tc := range []struct {
		name  string
		addr  []byte
		setup func(l *Loop, f *ownFake)
		asked int
		queue int // 0 for none
		errno unix.Errno
	}{
		{name: "a program outside the run listens on ::1", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5, errno: inUse,
			setup: func(_ *Loop, f *ownFake) { f.listen("[::1]:41000", outsider) }},
		{name: "a program outside the run listens on 127.0.0.1", addr: sockaddrIn6("::1", 41000), asked: 5, errno: inUse,
			setup: func(_ *Loop, f *ownFake) { f.listen("127.0.0.1:41000", outsider) }},
		{name: "another server of the run listens on ::1", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5, queue: ownBacklog,
			setup: func(_ *Loop, f *ownFake) { f.listen("[::1]:41000", runsServer) }},
		{name: "nobody knows who listens on ::1", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5, errno: inUse,
			setup: func(_ *Loop, f *ownFake) { f.diagErr = sockdiag.ErrUnsupported }},
		{name: "the machine sends the port to a server elsewhere", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5, errno: inUse,
			setup: func(_ *Loop, f *ownFake) { f.leads = map[string]error{"127.0.0.1:41000": nil} }},
		{name: "and to one that does not answer", addr: sockaddrIn6("::1", 41000), asked: 5, errno: inUse,
			setup: func(_ *Loop, f *ownFake) { f.leads = map[string]error{"[::1]:41000": unix.ETIMEDOUT} }},
		{name: "a server that listens already sets its queue", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5, queue: ownBacklog,
			setup: func(_ *Loop, f *ownFake) { f.listening, f.leads = true, map[string]error{"127.0.0.1:41000": nil} }},
		{name: "bound by the loop", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5, queue: ownBacklog},
		{name: "a longer queue is kept", addr: sockaddrIn6("::1", 41000), asked: 9000, queue: 9000},
		{name: "the longest one is kept", addr: sockaddrIn4("127.0.0.1", 41000), asked: -1, queue: -1},
		{name: "not bound by the loop", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5,
			setup: func(l *Loop, _ *ownFake) { l.own.clear() }},
		{name: "never bound", addr: sockaddrIn4("0.0.0.0", 0), asked: 5},
		{name: "on all addresses", addr: sockaddrIn4("0.0.0.0", 41000), asked: 5},
		{name: "no port any more", addr: sockaddrIn4("127.0.0.1", 0), asked: 5},
		{name: "a port of Tego's the kernel picked", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5,
			setup: func(l *Loop, _ *ownFake) {
				l.table.Load().pol.Rules.Builtins = &agent.BuiltinRefusals{ServePort: 41000}
			}},
		{name: "without the key", addr: sockaddrIn4("127.0.0.1", 41000), asked: 5,
			setup: func(l *Loop, _ *ownFake) { l.table.Load().ownServers = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
			l.own.add(theSocket, ownSocket{})
			f.name = tc.addr
			if tc.setup != nil {
				tc.setup(l, f)
			}
			handleListen(l, notifFor(connectNR(), 4242, 5, uint64(uint32(tc.asked))))
			resp, _ := f.lastResp()
			ev := sink.one(t)
			if tc.errno != 0 {
				p := payloadOf[record.NetPayload](t, ev)
				if resp.Error != -int32(tc.errno) || f.listens != 0 || ev.Verdict != record.VerdictAllow || ev.Rule != ruleOwnServers || p.SyscallErrno != int(tc.errno) {
					t.Errorf("answer %+v, listens %d, line %s %s with errno %d: want errno %d", resp, f.listens, ev.Verdict, ev.Rule, p.SyscallErrno, tc.errno)
				}
				return
			}
			if tc.queue == 0 {
				if resp.Error != -int32(unix.EACCES) || f.listens != 0 || ev.Verdict != record.VerdictRefused {
					t.Errorf("answer %+v, listens %d, line %s: want a refusal", resp, f.listens, ev.Verdict)
				}
				return
			}
			if resp.Error != 0 || f.listens != 1 || f.backlog != tc.queue || ev.Rule != ruleOwnServers || ev.Verdict != record.VerdictAllow {
				t.Errorf("answer %+v, %d listens with a queue of %d, line %s %s; want one with %d", resp, f.listens, f.backlog, ev.Verdict, ev.Rule, tc.queue)
			}
		})
	}
}

// TestOwnServerListenByEntry: a listen that an entry of net.listen admits is made wherever its port leads. Where that is
// another server, the socket is none of the run's any more, so no connect reaches the port by net.own_servers.
func TestOwnServerListenByEntry(t *testing.T) {
	const four, six = "127.0.0.1:41000", "[::1]:41000"
	for _, tc := range []struct {
		name  string
		addr  string
		only6 bool
		leads map[string]error
		led   []string
		own   bool
	}{
		{name: "one address", addr: "127.0.0.1", led: []string{four}, own: true},
		{name: "one address that leads elsewhere", addr: "127.0.0.1", leads: map[string]error{four: nil}, led: []string{four}},
		{name: "all addresses", addr: "0.0.0.0", led: []string{four}, own: true},
		{name: "all addresses that lead elsewhere", addr: "0.0.0.0", leads: map[string]error{four: unix.ETIMEDOUT}, led: []string{four}},
		{name: "both families", addr: "::", led: []string{four, six}, own: true},
		{name: "both families, one leads elsewhere", addr: "::", leads: map[string]error{six: nil}, led: []string{four, six}},
		{name: "both families where IPv6 is off", addr: "::", leads: map[string]error{six: unix.ENETUNREACH}, led: []string{four, six}, own: true},
		{name: "IPv6 alone", addr: "::", only6: true, leads: map[string]error{four: nil}, led: []string{six}, own: true},
		{name: "an address of the network", addr: "192.0.2.1", own: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
			at := netip.AddrPortFrom(netip.MustParseAddr(tc.addr), 41000)
			l.table.Load().pol.Rules.Listen = []agent.ListenRule{{Raw: "tcp://" + at.String(), Proto: agent.ProtoTCP, Address: at.Addr(), Port: at.Port()}}
			l.own.add(theSocket, ownSocket{})
			f.name, f.leads = relaySockaddr(at, uint16(sockFamily(at))), tc.leads
			f.sockDomain = sockFamily(at)
			if tc.only6 {
				f.options[unix.IPV6_V6ONLY] = 1
			}
			handleListen(l, notifFor(connectNR(), 4242, 5, 5))
			if resp, _ := f.lastResp(); resp.Error != 0 || f.listens != 1 || f.backlog != 5 {
				t.Errorf("answer %+v, %d listens with a queue of %d: want the listen the entry admits", resp, f.listens, f.backlog)
			}
			sink.one(t)
			if !slices.Equal(f.led, tc.led) {
				t.Errorf("asked where %v leads, want %v", f.led, tc.led)
			}
			if _, own := l.own.get(theSocket); own != tc.own {
				t.Errorf("one of the run's: %v, want %v", own, tc.own)
			}
		})
	}
}

// TestOwnServerListenOnAnotherPort: a thread that has the port taken back after the questions, and binds the socket to
// another one, gets no server there.
func TestOwnServerListenOnAnotherPort(t *testing.T) {
	l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
	l.own.add(theSocket, ownSocket{})
	f.name = sockaddrIn4("127.0.0.1", 41000)
	f.on = func(call string) {
		if call == "listen" {
			f.name = sockaddrIn4("127.0.0.1", 6379)
		}
	}
	handleListen(l, notifFor(connectNR(), 4242, 5, 5))
	resp, _ := f.lastResp()
	if got := f.connectsTo(); resp.Error != -int32(unix.EADDRINUSE) || !slices.Equal(got, []string{"unspec"}) {
		t.Errorf("answer %+v, the listen dissolved by %v; want EADDRINUSE and one dissolved", resp, got)
	}
	sink.one(t)
}

// leadsToAServer is ownFake with a real socket for the connect that asks where the port of the run's socket leads.
type leadsToAServer struct{ *ownFake }

func (leadsToAServer) Leads(at netip.AddrPort, wait time.Duration) error {
	return sysKernel{}.Leads(at, wait)
}

// TestOwnServerOnAPortThatLeadsElsewhere: a server outside the run stands for the place the machine's packet filter sends a
// loopback port to. The run does not get to listen on that port, so no connect of the agent is ever made there under
// net.own_servers, and what the question itself sends is an empty connection.
func TestOwnServerOnAPortThatLeadsElsewhere(t *testing.T) {
	lc := net.ListenConfig{}
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	met := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		b, err := io.ReadAll(c)
		_ = c.Close()
		met <- fmt.Sprintf("%q %v", b, err)
	}()
	at := ln.Addr().(*net.TCPAddr).AddrPort()
	l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
	l.k = leadsToAServer{f}
	l.own.add(theSocket, ownSocket{})
	f.name = relaySockaddr(at, unix.AF_INET)
	handleListen(l, notifFor(connectNR(), 4242, 5, 5))
	if resp, _ := f.lastResp(); resp.Error != -int32(unix.EADDRINUSE) || f.listens != 0 {
		t.Fatalf("answer %+v, listens %d: want EADDRINUSE and none", resp, f.listens)
	}
	sink.one(t)
	if got := <-met; got != `"" <nil>` {
		t.Errorf("the server the port leads to read %s, want nothing", got)
	}
}

// TestLeadsOnTheKernel: the kernel refuses a connect to a socket that is bound and does not listen. A server takes one,
// and one whose queue is full gives no answer.
func TestLeadsOnTheKernel(t *testing.T) {
	k := sysKernel{}
	for _, at := range []netip.Addr{loopback4, loopback6} {
		t.Run(at.String(), func(t *testing.T) {
			family := sockFamily(netip.AddrPortFrom(at, 0))
			fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err == nil {
				defer func() { _ = unix.Close(fd) }()
				err = k.BindRaw(fd, relaySockaddr(netip.AddrPortFrom(at, 0), uint16(family)))
			}
			if err != nil {
				t.Skipf("no %s here: %v", at, err)
			}
			raw, err := k.SocketNameRaw(fd)
			if err != nil {
				t.Fatal(err)
			}
			name := parseSockaddr(raw).ap
			if err := k.Leads(name, ownConnectTry); !errors.Is(err, unix.ECONNREFUSED) {
				t.Errorf("a connect to a bound socket: %v, want a refusal", err)
			}
			if state, err := k.TCPState(fd); state != sockdiag.StateClose || err != nil {
				t.Errorf("the bound socket is in state %d, %v", state, err)
			}
			if err := k.ListenRaw(fd, 0); err != nil {
				t.Fatal(err)
			}
			if state, err := k.TCPState(fd); state != sockdiag.StateListen || err != nil {
				t.Errorf("the listening socket is in state %d, %v", state, err)
			}
			if err := k.Leads(name, ownConnectTry); err != nil {
				t.Errorf("a connect to a server: %v", err)
			}
			if err := k.Leads(name, ownConnectTry); !errors.Is(err, unix.ETIMEDOUT) { // a queue of 0 holds one connection
				t.Errorf("a connect to a server whose queue is full: %v, want no answer", err)
			}
		})
	}
}

// TestOwnServerOptions: the options that would let a TCP socket share its port, leave the loopback device or connect
// later are not set on one, and any other socket gets what it asks for.
func TestOwnServerOptions(t *testing.T) {
	const tfo = unix.TCP_FASTOPEN_CONNECT
	for _, tc := range []struct {
		name          string
		level, option int
		value         []byte
		setup         func(l *Loop, f *ownFake)
		errno         unix.Errno
		set           []string
		refused       bool // a refused line
	}{
		{name: "SO_REUSEPORT", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, value: []byte{1, 0, 0, 0}, set: []string{"SO_REUSEPORT=0"}},
		{name: "SO_REUSEPORT too short", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, value: []byte{1}, errno: unix.EINVAL},
		{name: "SO_REUSEPORT on UDP", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, value: []byte{1, 0, 0, 0}, set: []string{"SO_REUSEPORT=1 as task"},
			setup: func(_ *Loop, f *ownFake) { f.sockType = unix.SOCK_DGRAM }},
		{name: "SO_REUSEPORT on MPTCP", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, value: []byte{1, 0, 0, 0}, set: []string{"SO_REUSEPORT=0"},
			setup: func(_ *Loop, f *ownFake) { f.sockProto = unix.IPPROTO_MPTCP }},
		{name: "a socket of a family not known", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, value: []byte{1, 0, 0, 0}, set: []string{"SO_REUSEPORT=0"},
			setup: func(_ *Loop, f *ownFake) { f.sockDomainErr = unix.EBADF }},
		{name: "SO_BINDTODEVICE", level: unix.SOL_SOCKET, option: unix.SO_BINDTODEVICE, value: []byte("1\x00"), errno: unix.EPERM, refused: true},
		{name: "SO_BINDTOIFINDEX", level: unix.SOL_SOCKET, option: unix.SO_BINDTOIFINDEX, value: []byte{2, 0, 0, 0}, errno: unix.EPERM, refused: true},
		{name: "SO_BINDTODEVICE on UDP", level: unix.SOL_SOCKET, option: unix.SO_BINDTODEVICE, value: []byte{2, 0}, set: []string{"SO_BINDTODEVICE=2 as task"},
			setup: func(_ *Loop, f *ownFake) { f.sockType = unix.SOCK_DGRAM }},
		{name: "TCP_FASTOPEN_CONNECT", level: unix.SOL_TCP, option: tfo, value: []byte{1, 0, 0, 0}, errno: unix.EOPNOTSUPP, refused: true},
		{name: "a value that is not there", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, errno: unix.EFAULT},
		{name: "a socket that cannot be read", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, value: []byte{1, 0, 0, 0}, errno: unix.EPERM, refused: true,
			setup: func(_ *Loop, f *ownFake) { f.dupErr = unix.EBADF }},
		{name: "credentials that cannot be read", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, value: []byte{1, 0, 0, 0}, errno: unix.EPERM, refused: true,
			setup: func(_ *Loop, f *ownFake) { f.sockType, f.taskErr = unix.SOCK_DGRAM, errors.New("gone") }},
		{name: "without the key", level: unix.SOL_SOCKET, option: unix.SO_REUSEPORT, value: []byte{1, 0, 0, 0}, errno: unix.EPERM, refused: true,
			setup: func(l *Loop, _ *ownFake) { l.table.Load().ownServers = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
			if tc.setup != nil {
				tc.setup(l, f)
			}
			size := uint64(4)
			if tc.value != nil {
				f.put(optValue, tc.value)
				size = uint64(len(tc.value))
			}
			handleSetsockopt(l, notifFor(connectNR(), 4242, 5, uint64(tc.level), uint64(tc.option), optValue, size))
			resp, ok := f.lastResp()
			if !ok || resp.Error != -int32(tc.errno) || resp.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 {
				t.Errorf("answer %+v, want errno %d", resp, tc.errno)
			}
			if !slices.Equal(f.set, tc.set) {
				t.Errorf("options set %v, want %v", f.set, tc.set)
			}
			if got := len(sink.all()) == 1; got != tc.refused {
				t.Errorf("%d refused lines, want one: %v", len(sink.all()), tc.refused)
			}
			if f.fdBalance() != 0 {
				t.Errorf("a duplicate leaked: %d", f.fdBalance())
			}
		})
	}
}

// TestOwnServerFastOpen: a send that connects as well is decided as a connect is, and its bytes leave only once the
// connection to the run's server is there.
func TestOwnServerFastOpen(t *testing.T) {
	for _, tc := range []struct {
		name  string
		port  uint16
		flags int
		setup func(f *ownFake)
		errno unix.Errno
		sent  bool
		what  string
	}{
		{name: "a server of the run", port: 3000, flags: unix.MSG_FASTOPEN | unix.MSG_NOSIGNAL, sent: true},
		{name: "nobody listens", port: 4000, flags: unix.MSG_FASTOPEN, errno: unix.ECONNREFUSED},
		{name: "a program outside the run", port: 5432, flags: unix.MSG_FASTOPEN, errno: unix.EACCES, what: record.WhatOutsidePort},
		{name: "a socket that does not wait", port: 3000, flags: unix.MSG_FASTOPEN, errno: unix.EINPROGRESS,
			setup: func(f *ownFake) {
				f.connect = func(f *ownFake, to netip.AddrPort) error { f.takes(to); return unix.EINPROGRESS }
			}},
		{name: "a send that does not connect", port: 3000, errno: unix.EACCES},
		{name: "one the relay cannot make", port: 3000, flags: unix.MSG_FASTOPEN | unix.MSG_ZEROCOPY, errno: unix.EACCES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, f, sink := newOwnLoop(t, ownPolicy(), Options{})
			if tc.setup != nil {
				tc.setup(f)
			}
			raw := sockaddrIn4("127.0.0.1", tc.port)
			f.put(0x40000, raw)
			f.put(optValue, []byte("ping"))
			handleSendTo(l, notifFor(sendToNR(), 4242, 5, optValue, 4, uint64(tc.flags), 0x40000, uint64(len(raw))))
			resp, _ := f.lastResp()
			if resp.Error != -int32(tc.errno) || tc.sent && resp.Val != 4 {
				t.Errorf("answer %+v, want errno %d", resp, tc.errno)
			}
			switch {
			case !tc.sent && len(f.sends) != 0:
				t.Errorf("sent %v", f.sends)
			case tc.sent && (len(f.sends) != 1 || string(f.sends[0].payload) != "ping" || f.sends[0].flags != unix.MSG_NOSIGNAL || len(f.sends[0].addr) != 0):
				t.Errorf("sent %v, want the bytes once, on the connected socket, without MSG_FASTOPEN", f.sends)
			}
			ev := sink.one(t)
			if p := payloadOf[record.NetPayload](t, ev); p.What != tc.what || (ev.Verdict == record.VerdictRefused) != (tc.errno == unix.EACCES) {
				t.Errorf("line %s, what %q; want what %q", ev.Verdict, p.What, tc.what)
			}
		})
	}
}

// TestOwnServersObserved: an observe run answers as it did, whatever the key says.
func TestOwnServersObserved(t *testing.T) {
	p := ownPolicy()
	p.Observe = true
	l, f, _ := newOwnLoop(t, p, Options{})
	if l.table.Load().ownServers {
		t.Fatal("the key acts in an observe run")
	}
	raw := sockaddrIn4("0.0.0.0", 3000)
	f.put(0x40000, raw)
	handleBind(l, notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(raw))))
	if resp, _ := f.lastResp(); resp.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE == 0 || len(f.calls) != 0 {
		t.Errorf("answer %+v with %d binds, want the program's own bind", resp, len(f.calls))
	}
}

// TestOwnSocketsDropTheOldest: past the bound the oldest socket is forgotten, which only refuses.
func TestOwnSocketsDropTheOldest(t *testing.T) {
	var o ownSockets
	o.add(0, ownSocket{})
	for c := range uint64(maxListenerBindings + 1) {
		o.add(c+1, ownSocket{})
	}
	if _, ok := o.get(1); ok {
		t.Error("the oldest is still there")
	}
	if _, ok := o.get(maxListenerBindings + 1); !ok {
		t.Error("the newest is not there")
	}
	if _, ok := o.get(0); ok {
		t.Error("a cookie of 0, which names no socket, is remembered")
	}
}
