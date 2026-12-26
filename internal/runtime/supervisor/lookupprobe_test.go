// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// probeSocket is a fake target whose socket is a fresh UDP one of the given domain, with sa at 0x40000.
func probeSocket(domain int, sa []byte) *fakeKernel {
	f := newFake()
	f.sockType, f.sockProto, f.sockDomain = unix.SOCK_DGRAM, unix.IPPROTO_UDP, domain
	f.shutErr = unix.ENOTCONN // what an unconnected UDP socket answers
	f.put(0x40000, sa)
	return f
}

// probeSteps is the one order in which a probe's socket is touched.
const probeSteps = "port queue shut queue drop connect"

// wantProbeRefused holds a connect to the refusal it has without the probe path: EACCES, unmatched, nothing connected.
func wantProbeRefused(t *testing.T, f *fakeKernel, sink *testSink, rule string) {
	t.Helper()
	got, ok := f.lastResp()
	if !ok || f.respCount() != 1 || got.Error != -int32(unix.EACCES) || got.Flags&unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0 {
		t.Fatalf("response = %+v (%d of them), want one EACCES", got, f.respCount())
	}
	if len(f.connects) != 0 {
		t.Fatalf("the connect was made on the duplicate: %v", f.sockSteps)
	}
	if ev := sink.one(t); ev.Rule != rule || ev.Verdict != record.VerdictRefused {
		t.Errorf("line = %s %s, want refused %s", ev.Verdict, ev.Rule, rule)
	}
	if f.fdBalance() != 0 {
		t.Errorf("%d descriptors left open (E28)", f.fdBalance())
	}
}

// TestLookupProbeIsMadeOnAShutSocket: a lookup's address probe that no entry admits (glibc's port 0, Go's 9, musl's 65535,
// and glibc's on a named service's own port, where an entry names the address for TCP) is made for the agent after its
// socket was shut for sending, and its answer is the kernel's own.
func TestLookupProbeIsMadeOnAShutSocket(t *testing.T) {
	for _, tc := range []struct {
		name    string
		domain  int
		sa      []byte
		shut    error // nil: the kernel answers nil for a socket another thread connected in between
		connect error
		dst     string
	}{
		{"glibc, IPv4", unix.AF_INET, sockaddrIn4("203.0.113.9", 0), unix.ENOTCONN, nil, "203.0.113.9:0"},
		{"Go, IPv4", unix.AF_INET, sockaddrIn4("203.0.113.9", 9), unix.ENOTCONN, nil, "203.0.113.9:9"},
		{"musl, IPv6", unix.AF_INET6, sockaddrIn6("2001:db8::9", 65535), unix.ENOTCONN, nil, "[2001:db8::9]:65535"},
		{"IPv6 with no route", unix.AF_INET6, sockaddrIn6("2001:db8::9", 0), unix.ENOTCONN, unix.ENETUNREACH, "[2001:db8::9]:0"},
		{"IPv4-mapped", unix.AF_INET6, sockaddrIn6("::ffff:203.0.113.9", 0), unix.ENOTCONN, nil, "203.0.113.9:0"},
		{"the shutdown answers nil", unix.AF_INET, sockaddrIn4("203.0.113.9", 9), nil, nil, "203.0.113.9:9"},
		{"the port a host is allowed on", unix.AF_INET, sockaddrIn4("93.184.216.34", 443), unix.ENOTCONN, nil, "93.184.216.34:443"},
		{"the port a host is asked about on", unix.AF_INET6, sockaddrIn6("2001:db8::a", 443), unix.ENOTCONN, unix.ENETUNREACH, "[2001:db8::a]:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := probeSocket(tc.domain, tc.sa)
			f.shutErr, f.connectErr = tc.shut, tc.connect
			pol := testPolicy([]agent.NetRule{namedRule("tcp://api:443", "api", 443, agent.ProtoTCP, "93.184.216.34")}, nil, nil)
			pol.Rules.NetAsk = []agent.NetRule{namedRule("tcp://www:443", "www", 443, agent.ProtoTCP, "2001:db8::a")}
			l, sink := newTestLoop(t, f, pol)
			l.askResolver = staticResolver{set: dns.NewSet(pol.Rules.NetAsk, nil, dns.Options{})}
			l.handle(notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(tc.sa))))

			got, ok := f.lastResp()
			wantErrno, wantVal := int32(0), int64(0)
			if tc.connect != nil {
				wantErrno, wantVal = -int32(tc.connect.(unix.Errno)), -1
			}
			if !ok || f.respCount() != 1 || got.Error != wantErrno || got.Val != wantVal {
				t.Fatalf("response = %+v, want the connect's own {%d, %d}", got, wantErrno, wantVal)
			}
			if steps := strings.Join(f.sockSteps, " "); steps != probeSteps {
				t.Errorf("the socket was touched in the order %q, want %q", steps, probeSteps)
			}
			if len(f.connects) != 1 || !slices.Equal(f.connects[0], tc.sa) {
				t.Errorf("connected to %v, want the bytes the target passed", f.connects)
			}
			ev := sink.one(t)
			var p record.NetPayload
			if err := ev.DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			if ev.Rule != agent.LookupProbeRule || ev.Verdict != record.VerdictAllow || ev.Reason != "" || p.Dst != tc.dst || p.Proto != protoUDP || p.Op != "" {
				t.Errorf("line = %s %s %q %+v, want allow %s to %s", ev.Verdict, ev.Rule, ev.Reason, p, agent.LookupProbeRule, tc.dst)
			}
			if err := ev.Validate(); err != nil {
				t.Errorf("the line does not validate: %v", err)
			}
			if f.fdBalance() != 0 {
				t.Errorf("%d descriptors left open (E28)", f.fdBalance())
			}
		})
	}
}

// TestWhatIsNoLookupProbeStaysRefused: every connect whose shape is not a probe's keeps its refusal, and its socket is
// neither shut nor connected.
func TestWhatIsNoLookupProbeStaysRefused(t *testing.T) {
	v4 := func(port uint16) []byte { return sockaddrIn4("203.0.113.9", port) }
	for _, tc := range []struct {
		name string
		sa   []byte
		len  uint64 // the addrlen, the address's own length when 0
		rule string // ruleUnmatched when empty
		set  func(f *fakeKernel, pol *Policy)
	}{
		{name: "a service's port", sa: v4(443)},
		{name: "a named address on another port", sa: sockaddrIn4("93.184.216.34", 8443)},
		{name: "port 1", sa: v4(1)},
		{name: "the unspecified address", sa: sockaddrIn4("0.0.0.0", 9)},
		{name: "TCP", sa: v4(9), set: func(f *fakeKernel, _ *Policy) { f.sockType, f.sockProto = unix.SOCK_STREAM, unix.IPPROTO_TCP }},
		{name: "a ping socket", sa: v4(0), set: func(f *fakeKernel, _ *Policy) { f.sockProto = unix.IPPROTO_ICMP }},
		{name: "UDP-Lite", sa: v4(9), set: func(f *fakeKernel, _ *Policy) { f.sockProto = unix.IPPROTO_UDPLITE }},
		{name: "a raw UDP socket", sa: v4(9), set: func(f *fakeKernel, _ *Policy) { f.sockType = unix.SOCK_RAW }},
		{name: "a protocol that cannot be read", sa: v4(9), set: func(f *fakeKernel, _ *Policy) { f.sockProtoErr = unix.EBADF }},
		{name: "a domain that cannot be read", sa: v4(9), set: func(f *fakeKernel, _ *Policy) { f.sockDomainErr = unix.EBADF }},
		{name: "a socket of another domain", sa: v4(9), set: func(f *fakeKernel, _ *Policy) { f.sockDomain = unix.AF_VSOCK }},
		{name: "an address length past the kernel's", sa: v4(9), len: sockaddrMax + 1},
		{name: "an address the target could not read whole", sa: v4(9), len: 32},
		{name: "a source route", sa: v4(9), set: func(f *fakeKernel, _ *Policy) { f.sourceRouted = true }},
		{name: "source-route options that cannot be read", sa: v4(9), set: func(f *fakeKernel, _ *Policy) { f.sourceRoutedErr = unix.EIO }},
		// A root tier whose handle grants no probe: the run's connect4/6 would refuse the relay's connect.
		{name: "tier cgroup", sa: v4(9), set: func(_ *fakeKernel, p *Policy) { p.Rules.Tier = backend.TierCgroup }},
		{name: "tier bpflsm", sa: v4(9), set: func(_ *fakeKernel, p *Policy) { p.Rules.Tier = backend.TierBPFLSM }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := probeSocket(unix.AF_INET, tc.sa)
			pol := testPolicy([]agent.NetRule{netRule("api:443", "api", 443, "93.184.216.34")}, nil, nil)
			if tc.set != nil {
				tc.set(f, pol)
			}
			if tc.len == 0 {
				tc.len = uint64(len(tc.sa))
			}
			if tc.rule == "" {
				tc.rule = ruleUnmatched
			}
			l, sink := newTestLoop(t, f, pol)
			l.handle(notifFor(connectNR(), 4242, 5, 0x40000, tc.len))
			if len(f.sockSteps) != 0 {
				t.Errorf("the socket was touched: %v", f.sockSteps)
			}
			wantProbeRefused(t, f, sink, tc.rule)
		})
	}
}

// TestLookupProbeSocketMustBeUnusedAndEmpty: any other answer than an unused socket's, before or after the shutdown,
// refuses the connect as today. The queue read after the shutdown is the one that holds a corked datagram back.
func TestLookupProbeSocketMustBeUnusedAndEmpty(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps string
		set   func(f *fakeKernel)
	}{
		{"a local port", "port", func(f *fakeKernel) { f.localPort = 40000 }},
		{"a local port that cannot be read", "port", func(f *fakeKernel) { f.localPortErr = unix.EBADF }},
		{"data queued", "port queue", func(f *fakeKernel) { f.sendQueues = []int{960} }},
		{"a queue that cannot be read", "port queue", func(f *fakeKernel) { f.sendQueues = []int{-1} }},
		{"a shutdown that did not take", "port queue shut", func(f *fakeKernel) { f.shutErr = unix.EINVAL }},
		{"data corked before the shutdown took", "port queue shut queue", func(f *fakeKernel) { f.sendQueues = []int{0, 960} }},
		{"a queue that cannot be read after it", "port queue shut queue", func(f *fakeKernel) { f.sendQueues = []int{0, -1} }},
		{"a filter that did not take", "port queue shut queue drop", func(f *fakeKernel) { f.dropErr = unix.ENOMEM }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := probeSocket(unix.AF_INET, sockaddrIn4("203.0.113.9", 9))
			tc.set(f)
			l, sink := newTestLoop(t, f, testPolicy(nil, nil, nil))
			l.handle(notifFor(connectNR(), 4242, 5, 0x40000, 16))
			if steps := strings.Join(f.sockSteps, " "); steps != tc.steps {
				t.Errorf("the socket was touched in the order %q, want %q", steps, tc.steps)
			}
			wantProbeRefused(t, f, sink, ruleUnmatched)
		})
	}
}

// TestARootTierGrantsTheProbeOnlyOnAShutSocket: at the root tiers the kernel's one-shot credit is asked for after the
// shutdown and the second look at the queue, names the probe's address as its sockaddr spells it, and is withdrawn once
// the connect returned. No credit, or a kernel that refused the connect all the same, is a refusal.
func TestARootTierGrantsTheProbeOnlyOnAShutSocket(t *testing.T) {
	const kernelRule = "deny[net:203.0.113.0/24]"
	for _, tc := range []struct {
		name    string
		domain  int
		sa      []byte
		set     func(f *fakeKernel)
		grant   error // what the grant answers
		connect error
		steps   string
		dst     string // what the credit names, "" when none is asked for
		errno   unix.Errno
		rule    string
		verdict record.Verdict
	}{
		{name: "IPv4, port 0", domain: unix.AF_INET, sa: sockaddrIn4("203.0.113.9", 0),
			steps: "port queue shut queue drop grant connect withdraw", dst: "203.0.113.9:0", rule: ruleLookupProbe, verdict: record.VerdictAllow},
		{name: "an IPv4 address on an IPv6 socket", domain: unix.AF_INET6, sa: sockaddrIn4("203.0.113.9", 0),
			steps: "port queue shut queue drop grant connect withdraw", dst: "203.0.113.9:0", rule: ruleLookupProbe, verdict: record.VerdictAllow},
		{name: "IPv4-mapped", domain: unix.AF_INET6, sa: sockaddrIn6("::ffff:203.0.113.9", 9),
			steps: "port queue shut queue drop grant connect withdraw", dst: "[::ffff:203.0.113.9]:9", rule: ruleLookupProbe, verdict: record.VerdictAllow},
		{name: "IPv6 with no route", domain: unix.AF_INET6, sa: sockaddrIn6("2001:db8::9", 65535), connect: unix.ENETUNREACH, errno: unix.ENETUNREACH,
			steps: "port queue shut queue drop grant connect withdraw", dst: "[2001:db8::9]:65535", rule: ruleLookupProbe, verdict: record.VerdictAllow},
		{name: "the kernel refuses it all the same", domain: unix.AF_INET, sa: sockaddrIn4("203.0.113.9", 9), connect: unix.EPERM, errno: unix.EPERM,
			steps: "port queue shut queue drop grant connect withdraw", dst: "203.0.113.9:9", rule: kernelRule, verdict: record.VerdictRefused},
		{name: "no credit", domain: unix.AF_INET, sa: sockaddrIn4("203.0.113.9", 9), grant: unix.EBUSY, errno: unix.EACCES,
			steps: "port queue shut queue drop grant", dst: "203.0.113.9:9", rule: ruleUnmatched, verdict: record.VerdictRefused},
		{name: "data corked before the shutdown took", domain: unix.AF_INET, sa: sockaddrIn4("203.0.113.9", 9), errno: unix.EACCES,
			set: func(f *fakeKernel) { f.sendQueues = []int{0, 960} }, steps: "port queue shut queue", rule: ruleUnmatched, verdict: record.VerdictRefused},
		{name: "a socket in use", domain: unix.AF_INET, sa: sockaddrIn4("203.0.113.9", 9), errno: unix.EACCES,
			set: func(f *fakeKernel) { f.localPort = 40000 }, steps: "port", rule: ruleUnmatched, verdict: record.VerdictRefused},
	} {
		for _, tier := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
			t.Run(tc.name+"/"+string(tier), func(t *testing.T) {
				f := probeSocket(tc.domain, tc.sa)
				f.connectErr = tc.connect
				if tc.set != nil {
					tc.set(f)
				}
				pol := testPolicy([]agent.NetRule{netRule("api:443", "api", 443, "93.184.216.34")}, nil, nil)
				pol.Rules.Tier = tier
				l, sink := newTestLoop(t, f, pol)
				step := func(s string) {
					f.mu.Lock()
					defer f.mu.Unlock()
					f.sockSteps = append(f.sockSteps, s)
				}
				l.grantProbe = func(_ <-chan struct{}, cookie uint64, dst netip.AddrPort) (Revoke, error) {
					step("grant")
					if dst.String() != tc.dst || cookie != 77 {
						t.Errorf("the credit names %s and cookie %d, want %q and the socket's own 77", dst, cookie, tc.dst)
					}
					if tc.grant != nil {
						return nil, tc.grant
					}
					return func() (bool, error) { step("withdraw"); return false, nil }, nil
				}
				l.kernelNet = func(netip.AddrPort, string, time.Time) (record.Verdict, string, record.Reason) {
					return record.VerdictRefused, kernelRule, record.ReasonNetNotAllowed
				}
				l.handle(notifFor(connectNR(), 4242, 5, 0x40000, uint64(len(tc.sa))))
				if got, ok := f.lastResp(); !ok || f.respCount() != 1 || got.Error != -int32(tc.errno) {
					t.Errorf("response = %+v, want errno %d", got, tc.errno)
				}
				if steps := strings.Join(f.sockSteps, " "); steps != tc.steps {
					t.Errorf("the order was %q, want %q", steps, tc.steps)
				}
				if ev := sink.one(t); ev.Rule != tc.rule || ev.Verdict != tc.verdict {
					t.Errorf("line = %s %s, want %s %s", ev.Verdict, ev.Rule, tc.verdict, tc.rule)
				}
				if f.fdBalance() != 0 {
					t.Errorf("%d descriptors left open (E28)", f.fdBalance())
				}
			})
		}
	}
}

// TestABlockedAddressIsNotProbed: a live block of the address keeps the connect refused, though liveNet leaves a
// destination nothing admits under its own rule.
func TestABlockedAddressIsNotProbed(t *testing.T) {
	f := probeSocket(unix.AF_INET, sockaddrIn4("203.0.113.9", 9))
	set := liveSet(t, "net", "203.0.113.9")
	l, sink := newTestLoopOpts(t, f, testPolicy(nil, nil, nil), Options{LiveBlocks: func() *liveblock.Set { return set }})
	l.handle(notifFor(connectNR(), 4242, 5, 0x40000, 16))
	if len(f.sockSteps) != 0 {
		t.Errorf("the socket was touched: %v", f.sockSteps)
	}
	wantProbeRefused(t, f, sink, ruleUnmatched)
}

// TestAnObserveRunShutsNoSocket: an observe run enforces nothing, so a probe's connect is continued and recorded as
// before, and the socket keeps its sending side.
func TestAnObserveRunShutsNoSocket(t *testing.T) {
	f := probeSocket(unix.AF_INET, sockaddrIn4("203.0.113.9", 9))
	l, sink := newTestLoop(t, f, observePolicy())
	l.handle(notifFor(connectNR(), 4242, 5, 0x40000, 16))
	wantContinue(t, f)
	if len(f.sockSteps) != 0 {
		t.Errorf("the socket was touched: %v", f.sockSteps)
	}
	wantObserved(t, sink.one(t), record.KindNet, ruleUnmatched)
}

// TestAnAdmittedProbePortIsAnOrdinaryConnect: an entry that names the address and port, or the resolver exception,
// decides first, and that socket keeps its sending side.
func TestAnAdmittedProbePortIsAnOrdinaryConnect(t *testing.T) {
	f := probeSocket(unix.AF_INET, sockaddrIn4("203.0.113.9", 9))
	l, sink := newTestLoop(t, f, testPolicy([]agent.NetRule{netRule("udp://disc:9", "disc", 9, "203.0.113.9")}, nil,
		[]netip.AddrPort{netip.MustParseAddrPort("127.0.0.53:53")}))
	l.handle(notifFor(connectNR(), 4242, 5, 0x40000, 16))
	if steps := strings.Join(f.sockSteps, " "); steps != "connect" {
		t.Errorf("the socket was touched in the order %q, want the connect alone", steps)
	}
	if ev := sink.one(t); ev.Rule != "net[udp://disc:9]" || ev.Verdict != record.VerdictAllow {
		t.Errorf("line = %s %s, want the entry's allow", ev.Verdict, ev.Rule)
	}
}
