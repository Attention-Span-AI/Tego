// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// probeName is the name the stand-in name server knows, and probeAddrs the addresses it answers: two IPv4 ones, so that
// glibc probes both on one socket, and an IPv6 one no machine has a route to but by a default route.
const probeName = "probe.tego.test"

var probeAddrs = []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("2001:db8::9")}

// glibcLookup asks glibc's own getaddrinfo for probeName, with the C library's server list pointed at argv[1]'s port on
// this machine, and writes the addresses in the order it got them. argv[3] is the service's port, "none" for none.
const glibcLookup = `import ctypes, json, socket, struct, sys
port, out, service = int(sys.argv[1]), sys.argv[2], sys.argv[3]
libc = ctypes.CDLL(None, use_errno=True)
def state():
    libc.__res_state.restype = ctypes.c_void_p
    return libc.__res_state()
libc.__res_init()
at = state()
# struct __res_state: int retrans, int retry, unsigned long options, int nscount, struct sockaddr_in nsaddr_list[3]
ctypes.memmove(at + 16, struct.pack("=i", 1), 4)
ctypes.memmove(at + 20, struct.pack("=HH4s8x", socket.AF_INET, socket.htons(port), socket.inet_aton("127.0.0.1")), 16)
try:
    got = [a[4][0] for a in socket.getaddrinfo("` + probeName + `", None if service == "none" else int(service), type=socket.SOCK_STREAM)]
except OSError as e:
    got = ["error: %s" % e]
json.dump(got, open(out, "w"))
`

// standInResolver answers A and AAAA queries for probeName with probeAddrs on a loopback port, and returns the port.
func standInResolver(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if answer := dnsAnswer(buf[:n]); answer != nil {
				_, _ = c.WriteToUDPAddrPort(answer, from)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// dnsAnswer is the reply to one query: probeAddrs of the type asked, none for another type or name.
func dnsAnswer(q []byte) []byte {
	end := 12
	for end < len(q) && q[end] != 0 {
		end += int(q[end]) + 1
	}
	if end+5 > len(q) {
		return nil
	}
	question := q[12 : end+5]
	name := strings.ToLower(string(q[12:end]))
	want := ""
	for _, label := range strings.Split(probeName, ".") {
		want += string(rune(len(label))) + label
	}
	var records []byte
	count := 0
	for _, a := range probeAddrs {
		typ := uint16(1)
		if a.Is6() {
			typ = 28
		}
		if name != want || binary.BigEndian.Uint16(q[end+1:]) != typ {
			continue
		}
		raw := a.AsSlice()
		records = append(records, 0xc0, 12, byte(typ>>8), byte(typ), 0, 1, 0, 0, 0, 60, 0, byte(len(raw)))
		records = append(records, raw...)
		count++
	}
	head := []byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, byte(count), 0, 0, 0, 0}
	return append(append(head, question...), records...)
}

// probeContract is a contract that admits the stand-in name server and, by TCP, one service at each of probeName's
// addresses.
func probeContract(python, resolved string, server int) string {
	return contractFor("lookupprobe", []string{python}, []string{python, resolved}) +
		fmt.Sprintf("net:\n  allow: [\"udp://127.0.0.1:%d\", \"tcp://127.0.0.2:443\", \"tcp://127.0.0.3:443\", \"tcp://[2001:db8::9]:443\"]\n", server)
}

// udpLines is a finished run's net lines on UDP: destination, rule and verdict.
func udpLines(t *testing.T, f *fixture) []string {
	t.Helper()
	var out []string
	for _, e := range events(t, runDirs(t, f.root)[0]) {
		var p record.NetPayload
		if e.Kind == record.KindNet && e.DecodePayload(&p) == nil && p.Proto == "udp" {
			out = append(out, fmt.Sprintf("%s %s %s", p.Dst, e.Rule, e.Verdict))
		}
	}
	return out
}

func pythonPair(t *testing.T) (python, resolved string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("no python3: %v", err)
	}
	if resolved, err = filepath.EvalSymlinks(python); err != nil {
		t.Fatal(err)
	}
	return python, resolved
}

// probeRun runs argv under f's contract at one tier.
type probeRun func(t *testing.T, f *fixture, argv []string)

// probeRunHere is tier landlock, in this process.
func probeRunHere(t *testing.T, f *fixture, argv []string) {
	t.Helper()
	if _, err := Run(context.Background(), f.rt, argv, f.deps(t, nil)); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// probeRunAsRoot is a root tier: the binary bin from a root launcher, the agent dropped to the invoking user.
func probeRunAsRoot(bin, tier string) probeRun {
	return func(t *testing.T, f *fixture, argv []string) {
		t.Helper()
		contract := filepath.Join(f.dir, "agent.yaml")
		text, err := os.ReadFile(contract)
		if err != nil {
			t.Fatal(err)
		}
		pinned := strings.Replace(string(text), "tier: landlock\n", "tier: "+tier+"\n", 1)
		if err := os.WriteFile(contract, []byte(pinned), 0o600); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, contract)
		s := &askReadScene{f: f, bin: bin, env: isolatedEnv(t, f)}
		cmd := s.tego(t, append([]string{"run", contract, "--"}, argv...)...)
		cmd.Dir = f.dir
		if said, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("tego run at tier %s: %v\n%s", tier, err, said)
		}
		anchored(t, runDirs(t, f.root)[0])
	}
}

// TestIntegrationGetaddrinfoSortsAsWithoutTego: glibc's getaddrinfo, asked with no service and with one the contract
// admits over TCP, gets from the kernel under a contract what it gets without one, so it returns the addresses in the
// same order, and no line of the run says that a probe was refused. It sorts two IPv4 addresses on one socket, which it
// resets with AF_UNSPEC between them.
func TestIntegrationGetaddrinfoSortsAsWithoutTego(t *testing.T) {
	checkGetaddrinfoOrder(t, probeRunHere)
}

// TestIntegrationLookupProbeShapes: inside a run at tier landlock a probe's connect is made and its socket sends
// nothing, a connect of any other shape keeps its refusal, and a socket the agent uses keeps its sending side.
func TestIntegrationLookupProbeShapes(t *testing.T) { checkProbeShapes(t, probeRunHere, "EPIPE") }

// TestRootLookupProbe is the two tests above at tier cgroup and, where the machine has it, tier bpflsm: the run's
// connect4/6 refuse an address no row admits, so a probe passes them only by the one-shot grant the supervisor makes for
// it once the socket is shut (Handle.GrantProbe).
func TestRootLookupProbe(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	for _, tier := range []string{"cgroup", "bpflsm"} {
		t.Run(tier, func(t *testing.T) {
			machine := &askReadScene{bin: bin, env: isolatedEnv(t, newFixture(t, contractFor("lookupprobe", []string{"/bin/sh"}, []string{"/bin/sh"})))}
			testutil.RequireTier(t, machine.tego(t, "doctor", "--require", tier), tier) // skips here, not in a subtest
			t.Run("shapes", func(t *testing.T) { checkProbeShapes(t, probeRunAsRoot(bin, tier), "EPERM") })
			t.Run("getaddrinfo", func(t *testing.T) { checkGetaddrinfoOrder(t, probeRunAsRoot(bin, tier)) })
		})
	}
}

func checkGetaddrinfoOrder(t *testing.T, run probeRun) {
	t.Helper()
	for service, port := range map[string]string{"none": "0", "443": "443"} {
		t.Run("service "+service, func(t *testing.T) { checkLookupOrder(t, run, service, port) })
	}
}

// checkLookupOrder is one lookup of probeName for service, whose probes go to port.
func checkLookupOrder(t *testing.T, run probeRun, service, port string) {
	t.Helper()
	python, resolved := pythonPair(t)
	server := standInResolver(t)
	f := newFixture(t, probeContract(python, resolved, server))
	script := filepath.Join(f.dir, "lookup.py")
	if err := os.WriteFile(script, []byte(glibcLookup), 0o644); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, script)
	read := func(name string) []string {
		t.Helper()
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("the lookup wrote nothing: %v", err)
		}
		var got []string
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	free := filepath.Join(t.TempDir(), "free.json")
	if out, err := exec.Command(python, script, fmt.Sprint(server), free, service).CombinedOutput(); err != nil {
		t.Skipf("this C library's server list cannot be pointed at the stand-in (not glibc?): %v\n%s", err, out)
	}
	want := read(free)
	if len(want) < 2 || !slices.Contains(want, "127.0.0.3") {
		t.Skipf("the lookup without Tego got %q: this machine does not ask the stand-in name server", want)
	}
	held := filepath.Join(f.out, "held.json")
	run(t, f, []string{python, script, fmt.Sprint(server), held, service})
	if got := read(held); !slices.Equal(got, want) {
		t.Errorf("under the contract getaddrinfo returned %q, without it %q", got, want)
	}
	lines := udpLines(t, f)
	for _, l := range lines {
		if strings.HasSuffix(l, " refused") {
			t.Errorf("the lookup left a refusal: %s", l)
		}
	}
	for _, a := range probeAddrs[:2] {
		if l := fmt.Sprintf("%s:%s %s allow", a, port, agent.LookupProbeRule); !slices.Contains(lines, l) {
			t.Errorf("no line %q among %q", l, lines)
		}
	}
}

// probeShapes makes one connect of each shape from inside a run and writes what came of it: "ok <errno of a send on it>"
// for one that was made, else the errno's name. argv: the admitted port on 127.0.0.1, the results' file.
const probeShapes = `import ctypes, errno, json, socket, struct, sys
port, out = int(sys.argv[1]), sys.argv[2]
def code(f):
    try:
        f()
        return "sent"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))
def shape(to, kind=socket.SOCK_DGRAM, before=None, family=socket.AF_INET, proto=0):
    s = socket.socket(family, kind, proto)
    if before:
        before(s)
    try:
        s.connect(to)
    except OSError as e:
        r = errno.errorcode.get(e.errno, str(e))
        return r + " " + code(lambda: s.sendto(b"after", ("127.0.0.1", port))) if before else r
    return "ok " + code(lambda: s.send(b"x")) + (" named" if s.getsockname()[1] else " unnamed")
other = "127.0.0.2"
def v4_on_v6():
    # glibc keeps an IPv6 socket for the IPv4 addresses that follow, and connects it to the IPv4 sockaddr itself
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    libc = ctypes.CDLL(None, use_errno=True)
    sa = struct.pack("=HH4s8x", socket.AF_INET, socket.htons(65535), socket.inet_aton(other))
    if libc.connect(s.fileno(), sa, len(sa)) != 0:
        return errno.errorcode.get(ctypes.get_errno())
    return "ok " + code(lambda: s.send(b"x")) + (" named" if s.getsockname()[1] else " unnamed")
def hears():
    # the peer at the probe's address sends to this socket's port once the admitted server was told it
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((other, 65535))
    off = code(lambda: s.setsockopt(socket.SOL_SOCKET, 27, 0)) # SO_DETACH_FILTER
    ask = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ask.settimeout(30)
    ask.sendto(("peer %s:%d" % s.getsockname()).encode(), ("127.0.0.1", port))
    if ask.recv(64) != b"went":
        return "the peer did not send"
    return off + " " + code(lambda: s.recv(64, socket.MSG_DONTWAIT)).replace("sent", "heard")
json.dump({
    "what the probed address sends": hears(),
    "an IPv4 address on an IPv6 socket": v4_on_v6(),
    "port 0": shape((other, 0)), "port 9": shape((other, 9)), "port 65535": shape((other, 65535)),
    "IPv4-mapped": shape(("::ffff:" + other, 65535), family=socket.AF_INET6),
    "the port of a service named for TCP": shape((other, 443)), "a service's port": shape((other, 444)),
    "TCP": shape((other, 9), kind=socket.SOCK_STREAM),
    "a socket that has sent": shape((other, 65535), before=lambda s: s.sendto(b"before", ("127.0.0.1", port))),
    "a connected socket": shape((other, 65535), before=lambda s: s.connect(("127.0.0.1", port))),
}, open(out, "w"))
`

// checkProbeShapes runs probeShapes. v4onv6 is the errno of a send on an IPv6 socket connected to an IPv4 address: the
// kernel sends it as an addressed IPv4 datagram, so at the root tiers sendmsg4 refuses it before the shutdown is met.
func checkProbeShapes(t *testing.T, run probeRun, v4onv6 string) {
	t.Helper()
	python, resolved := pythonPair(t)
	named, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer named.Close() //nolint:errcheck // a test's listener
	// SO_REUSEADDR is not set: a port 65535 someone else holds on this address skips nothing but the receiver's half.
	unnamed, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 65535})
	if err != nil {
		t.Fatal(err)
	}
	defer unnamed.Close() //nolint:errcheck // a test's listener
	control, err := net.DialUDP("udp4", nil, unnamed.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close() //nolint:errcheck // a test's socket
	go answerProbePeers(named, unnamed, control.LocalAddr().String())
	port := named.LocalAddr().(*net.UDPAddr).Port
	f := newFixture(t, probeContract(python, resolved, port))
	script := filepath.Join(f.dir, "shapes.py")
	if err := os.WriteFile(script, []byte(probeShapes), 0o644); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, script)
	out := filepath.Join(f.out, "shapes.json")
	run(t, f, []string{python, script, fmt.Sprint(port), out})
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the agent wrote nothing: %v", err)
	}
	got := map[string]string{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	heard := make([]byte, 64)
	if err := control.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := control.Read(heard); err != nil || string(heard[:n]) != "hello" {
		t.Errorf("the control socket, connected without the probe, got %q (%v)", heard[:n], err)
	}
	for name, want := range map[string]string{
		"what the probed address sends": "EPERM EAGAIN",
		"port 0":                        "ok EPIPE named", "port 9": "ok EPIPE named", "port 65535": "ok EPIPE named",
		"IPv4-mapped": "ok " + v4onv6 + " named", "an IPv4 address on an IPv6 socket": "ok " + v4onv6 + " named",
		"the port of a service named for TCP": "ok EPIPE named", "a service's port": "EACCES", "TCP": "EACCES",
		"a socket that has sent": "EACCES sent", "a connected socket": "EACCES sent",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	buf := make([]byte, 64)
	if n, _, err := unix.Recvfrom(rawFD(t, unnamed), buf, unix.MSG_DONTWAIT); err == nil {
		t.Errorf("the address no entry names got %q", buf[:n])
	}
	lines := udpLines(t, f)
	for l, want := range map[string]int{
		"127.0.0.2:0 " + agent.LookupProbeRule + " allow":     1,
		"127.0.0.2:9 " + agent.LookupProbeRule + " allow":     1,
		"127.0.0.2:65535 " + agent.LookupProbeRule + " allow": 4,
		"127.0.0.2:65535 unmatched refused":                   2,
		"127.0.0.2:443 " + agent.LookupProbeRule + " allow":   1,
		"127.0.0.2:444 unmatched refused":                     1,
	} {
		n := 0
		for _, have := range lines {
			if have == l {
				n++
			}
		}
		if n != want {
			t.Errorf("%d lines %q, want %d; all: %q", n, l, want, lines)
		}
	}
}

// answerProbePeers reads named until it is closed. For each "peer ADDR" it gets there, unnamed says hello to control and
// then to ADDR, and the asker is told so.
func answerProbePeers(named, unnamed *net.UDPConn, control string) {
	buf := make([]byte, 64)
	for {
		n, from, err := named.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		peer, ok := strings.CutPrefix(string(buf[:n]), "peer ")
		if !ok {
			continue
		}
		said := "went"
		for _, to := range []string{control, peer} {
			at, err := netip.ParseAddrPort(to)
			if err == nil {
				_, err = unnamed.WriteToUDPAddrPort([]byte("hello"), at)
			}
			if err != nil {
				said = "failed"
			}
		}
		_, _ = named.WriteToUDPAddrPort([]byte(said), from) // the agent's own deadline ends a wait for a lost answer
	}
}

// rawFD is c's descriptor, for one call that must not wait.
func rawFD(t *testing.T, c *net.UDPConn) int {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	fd := -1
	if err := raw.Control(func(n uintptr) { fd = int(n) }); err != nil {
		t.Fatal(err)
	}
	return fd
}
