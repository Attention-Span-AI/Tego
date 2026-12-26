// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ADR 0176 on the real kernel, at every tier: a host name in net.allow admits the addresses of Tego's earlier lookups
// of the name, for the time the ADR sets, and nothing else the name never returned. The unit tests show it with a fake
// resolver; this runs a governed run whose name is answered by a real DNS server whose answer changes at every lookup
// Tego makes, with a real listener at each address the name can return, and reads what the kernel and the supervisor did
// from the run's own ledger and from what each listener heard.
//
// Nothing leaves the machine: the servers and the listeners are loopback addresses of the 127/8 block, which needs no
// interface of its own. A host name may not admit a loopback address (agent-contract R18) unless it is a localhost name,
// which keeps that class, so the names are under .localhost: Go's resolver asks the server for them like any other name,
// and everything else about an entry, the earlier addresses included, is what any host name's is. The run's resolver is
// a file bind-mounted over /etc/resolv.conf (and a nsswitch.conf that names DNS) in a mount namespace of the launcher's
// own, so a machine's resolver is neither read nor changed. The agent asks the same server for the name itself, by a
// query of its own, which is how a program resolves a name Tego does not see.
//
// Tier landlock runs with the time ADR 0176 sets (five minutes). Tiers cgroup and bpflsm run with
// net.dns.max_stale: 60s, which the ADR lets a contract use to shorten it to the lookup interval plus that, two
// minutes, so the rows of those tiers are seen to drop an address at its time without a longer wait.
func TestHostNameEarlierAddressesOnRealKernel(t *testing.T) {
	hostRowTiers(t, false, hostRowRun)
}

// TestHostNameNewAddressOnRealKernel is the other half of ADR 0176 on the real kernel, at every tier: the agent asks
// for the name and is given an address that none of Tego's lookups had returned, connects at once, and gets there. The
// server is a caching resolver over a pool: the agent's own query moves the answer, and Tego's lookups get the answer
// that stands. At tiers cgroup and bpflsm the kernel's rows must hold the address before the connect is let on.
func TestHostNameNewAddressOnRealKernel(t *testing.T) {
	hostRowTiers(t, true, hostRowNew)
}

// hostRowTiers builds the governed binary and runs row at each tier.
func hostRowTiers(t *testing.T, moves bool, row func(t *testing.T, far *hostRowFar, bin, python, resolvedPython string, tc hostRowTier)) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root/SUDO credentials: a governed run at each tier, with a bind mount over /etc/resolv.conf")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs root/SUDO credentials: a governed run at each tier, with a bind mount over /etc/resolv.conf")
	}
	requireLandlock(t)
	for _, name := range []string{"unshare", "sh", "mount"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("needs %s: %v", name, err)
		}
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	agentReaches(t, filepath.Join(binDir, "tego"))
	bin := filepath.Join(binDir, "tego")
	build := exec.Command("go", "build", "-tags", "tegobpf,tegotesthooks", "-trimpath", "-o", bin, "github.com/attention-span-ai/tego/cmd/tego")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the governed binary: %v %s", err, output)
	}

	far := newHostRowFarSide(t)

	t.Run("tiers", func(t *testing.T) {
		for i, tc := range []hostRowTier{
			{tier: "landlock", resolver: far.resolverIP(0), keep: dns.KeepEarlier},
			{tier: "cgroup", plane: "fmod_ret", resolver: far.resolverIP(1), maxStale: 60 * time.Second},
			{tier: "bpflsm", plane: "lsm", resolver: far.resolverIP(2), maxStale: 60 * time.Second},
		} {
			if tc.maxStale > 0 {
				tc.keep = min(dns.KeepEarlier, agent.DefaultDNSTTL+tc.maxStale)
			}
			tc.name = fmt.Sprintf("rot%d.hostrow.localhost", i)
			tc.pool, tc.never, tc.moves = far.pools[i], far.never[i], moves
			t.Run(tc.tier, func(t *testing.T) {
				t.Parallel()
				if tc.tier == "bpflsm" {
					lsms, err := os.ReadFile("/sys/kernel/security/lsm")
					if err != nil || !strings.Contains(","+strings.TrimSpace(string(lsms))+",", ",bpf,") {
						t.Skip("BPF LSM is not active on this boot (no bpf in lsm=); the default guest boot runs this case")
					}
				}
				row(t, far, bin, python, resolved, tc)
			})
		}
	})
}

// hostRowTier is one column of the row.
type hostRowTier struct {
	tier, plane string
	name        string        // the host name this column's run allows, answered by its own server
	resolver    string        // the address its server listens on, port 53
	pool        []netip.Addr  // what the name rotates through
	never       netip.Addr    // an address with a listener that the name never returns
	maxStale    time.Duration // net.dns.max_stale, 0 for the contract's default
	keep        time.Duration // how long ADR 0176 keeps an address of an earlier answer in this column
	moves       bool          // the agent's own query moves the name's answer, and not each of Tego's lookups
}

// hostRowPort is the port every listener, and every contract's entry, uses.
const hostRowPort = 18443

// hostRowFar is the listeners the name's addresses lead to: one on hostRowPort at each, which says its own address to
// whoever connects and counts the connection.
type hostRowFar struct {
	pools [][]netip.Addr // for each column, what its name rotates through, one address for each of Tego's lookups; more than the lookups of its run
	never []netip.Addr   // for each column, an address that answers too and that no name returns
	mu    sync.Mutex
	heard map[netip.Addr]int
}

// hostRowColumns is how many columns the row has; each has its own addresses, so what a listener heard is one run's.
const hostRowColumns = 3

// resolverIP is the address column i's DNS server listens on, port 53.
func (f *hostRowFar) resolverIP(i int) string { return fmt.Sprintf("127.78.0.%d", 11+i) }

// accepted is how many connections the listener at a has accepted.
func (f *hostRowFar) accepted(a netip.Addr) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heard[a]
}

// newHostRowFarSide starts the listeners and ends them with the test.
func newHostRowFarSide(t *testing.T) *hostRowFar {
	t.Helper()
	f := &hostRowFar{heard: map[netip.Addr]int{}}
	var addrs []netip.Addr
	for c := range hostRowColumns {
		var pool []netip.Addr
		for i := range 24 { // a refused connect has the name looked up as well as the clock
			pool = append(pool, netip.MustParseAddr(fmt.Sprintf("127.77.%d.%d", c, 21+i)))
		}
		f.pools = append(f.pools, pool)
		f.never = append(f.never, netip.MustParseAddr(fmt.Sprintf("127.77.%d.101", c)))
		addrs = append(addrs, f.never[c])
		addrs = append(addrs, pool...)
	}
	for _, a := range addrs {
		l, err := net.Listen("tcp4", net.JoinHostPort(a.String(), strconv.Itoa(hostRowPort)))
		if err != nil {
			t.Fatalf("listen at %v: %v", a, err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				f.mu.Lock()
				f.heard[a]++
				f.mu.Unlock()
				_, _ = c.Write([]byte(a.String() + "\n"))
				_ = c.Close()
			}
		}()
	}
	return f
}

// hostRowAnswer is one lookup of Tego's the server answered.
type hostRowAnswer struct {
	at   time.Time
	addr netip.Addr
}

// hostRowDNS answers one name. Each lookup Tego makes (a query that asks for recursion, as Go's resolver does) gets the
// next address of the pool; a query that does not ask for recursion, which is the agent's own, gets the address Tego's
// latest lookup got, as a resolver's cache would give a program a moment after. With moves it is the agent's query that
// gets the next address, and Tego's lookups after it get the same.
type hostRowDNS struct {
	mu     sync.Mutex
	name   string
	pool   []netip.Addr
	moves  bool
	at     int // with moves, the pool's address that stands
	served []hostRowAnswer
}

func (d *hostRowDNS) lookups() []hostRowAnswer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.served)
}

func (d *hostRowDNS) serve(u *net.UDPConn) {
	for {
		raw := make([]byte, 512)
		n, from, err := u.ReadFromUDP(raw)
		if err != nil {
			return
		}
		var q dnsmessage.Message
		if q.Unpack(raw[:n]) != nil || len(q.Questions) != 1 {
			continue
		}
		question := q.Questions[0]
		q.Response, q.RecursionAvailable = true, true
		if strings.TrimSuffix(question.Name.String(), ".") != d.name {
			q.RCode = dnsmessage.RCodeNameError
		} else if question.Type == dnsmessage.TypeA {
			d.mu.Lock()
			var addr netip.Addr
			switch {
			case d.moves && !q.RecursionDesired:
				d.at = (d.at + 1) % len(d.pool)
				addr = d.pool[d.at]
			case q.RecursionDesired:
				addr = d.pool[len(d.served)%len(d.pool)]
				if d.moves {
					addr = d.pool[d.at]
				}
				d.served = append(d.served, hostRowAnswer{at: time.Now(), addr: addr})
			case len(d.served) > 0:
				addr = d.served[len(d.served)-1].addr
			default:
				addr = d.pool[0]
			}
			d.mu.Unlock()
			q.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
				Body:   &dnsmessage.AResource{A: addr.As4()},
			}}
		}
		out, err := q.Pack()
		if err != nil {
			continue
		}
		_, _ = u.WriteToUDP(out, from)
	}
}

// hostRowActor is the agent. It waits for a command in out/cmd.N and answers in out/res.N: resolve asks the resolver
// for the name by a query of its own and says the address; connect opens a connection to an address on the entry's port
// and says what the listener there called itself, or the error.
const hostRowActor = `import errno, json, os, socket, struct, sys, time
resolver, name, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
def skip(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += n + 1
def resolve():
    query = struct.pack("!HHHHHH", 0x7A01, 0, 1, 0, 0, 0)
    for label in name.split("."):
        query += bytes([len(label)]) + label.encode()
    query += b"\0" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(8)
    s.sendto(query, (resolver, 53))
    data = s.recvfrom(512)[0]
    s.close()
    qd, an = struct.unpack("!HH", data[4:8])
    off = 12
    for _ in range(qd):
        off = skip(data, off) + 4
    for _ in range(an):
        off = skip(data, off)
        typ, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if typ == 1 and rdlen == 4:
            return socket.inet_ntoa(data[off:off + 4])
        off += rdlen
    raise OSError(errno.ENOENT, "no address in the answer")
def connect(addr):
    c = socket.create_connection((addr, port), timeout=8)
    c.settimeout(8)
    line = c.recv(64).decode().strip()
    c.close()
    return line
def reply(n, body):
    with open("out/res.tmp", "w") as f:
        json.dump(body, f)
    os.rename("out/res.tmp", "out/res.%d" % n)
open("out/ready", "w").close()
n = 0
while True:
    path = "out/cmd.%d" % n
    if not os.path.exists(path):
        time.sleep(0.05)
        continue
    cmd = json.load(open(path))
    if cmd["op"] == "quit":
        reply(n, {})
        break
    try:
        if cmd["op"] == "resolve":
            reply(n, {"value": resolve()})
        else:
            reply(n, {"value": connect(cmd["arg"])})
    except OSError as e:
        reply(n, {"err": errno.errorcode.get(e.errno, str(e))})
    n += 1
`

// hostRowAgent is the test's end of the actor's command files.
type hostRowAgent struct {
	t    *testing.T
	out  string
	seq  int
	done <-chan error
	log  string
}

type hostRowReply struct {
	Value string `json:"value"`
	Err   string `json:"err"`
}

func (a *hostRowAgent) do(op, arg string) hostRowReply {
	a.t.Helper()
	body, _ := json.Marshal(map[string]string{"op": op, "arg": arg})
	tmp := filepath.Join(a.out, "cmd.tmp")
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		a.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(a.out, fmt.Sprintf("cmd.%d", a.seq))); err != nil {
		a.t.Fatal(err)
	}
	res := filepath.Join(a.out, fmt.Sprintf("res.%d", a.seq))
	a.seq++
	var r hostRowReply
	testutil.EventuallyErr(a.t, func() error {
		raw, err := os.ReadFile(res)
		if err != nil {
			select {
			case err := <-a.done:
				log, _ := os.ReadFile(a.log)
				a.t.Fatalf("the run ended while a command waited: %v\n%s", err, log)
			default:
			}
			return err
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			a.t.Fatalf("the agent's answer %q: %v", raw, err)
		}
		return nil
	}, fmt.Sprintf("the agent's answer to %s %s", op, arg))
	return r
}

// reaches asks the agent to connect to addr and requires the listener there to have answered with its own address.
func (a *hostRowAgent) reaches(addr netip.Addr) {
	a.t.Helper()
	if r := a.do("connect", addr.String()); r.Err != "" || r.Value != addr.String() {
		a.t.Fatalf("a connect to %v: got %+v, want the listener's own answer", addr, r)
	}
}

// refused asks the agent to connect to addr and requires the connect to be refused (EACCES, the run's refusal).
func (a *hostRowAgent) refused(addr netip.Addr, why string) {
	a.t.Helper()
	if r := a.do("connect", addr.String()); r.Err != "EACCES" {
		a.t.Fatalf("a connect to %v (%s): got %+v, want EACCES", addr, why, r)
	}
}

// hostRowWaitUntil waits for cond until the test's own deadline (the product's lookups come a minute apart, and a busy
// guest may be slower); the failure says what was waited for.
func hostRowWaitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	testutil.Eventually(t, cond, what)
}

// hostRowLive is a governed run whose agent has started and whose name Tego has looked up once at least.
type hostRowLive struct {
	actor *hostRowAgent
	dns   *hostRowDNS
	root  string // the ledger's root
	ctx   context.Context
}

// latest is the address Tego's latest lookup got.
func (l *hostRowLive) latest() netip.Addr {
	got := l.dns.lookups()
	return got[len(got)-1].addr
}

// quit has the agent end and waits for the run.
func (l *hostRowLive) quit(t *testing.T) {
	t.Helper()
	l.actor.do("quit", "")
	select {
	case err := <-l.actor.done:
		if err != nil {
			log, _ := os.ReadFile(l.actor.log)
			t.Fatalf("the run: %v\n%s", err, log)
		}
	case <-l.ctx.Done():
		t.Fatal("the run did not end")
	}
}

// hostRowDecision is one network line of a run's ledger.
type hostRowDecision struct {
	verdict record.Verdict
	rule    string
	reason  record.Reason
	host    string
}

// lines is the run's network lines by destination address, on hostRowPort. It checks that the run was tc's.
func (l *hostRowLive) lines(t *testing.T, tc hostRowTier) map[netip.Addr][]hostRowDecision {
	t.Helper()
	dirs := runDirs(t, l.root)
	if len(dirs) != 1 {
		t.Fatalf("run directories %v", dirs)
	}
	var start record.RunStartPayload
	byDst := map[netip.Addr][]hostRowDecision{}
	for _, ev := range events(t, dirs[0]) {
		switch ev.Kind {
		case record.KindRunStart:
			if err := ev.DecodePayload(&start); err != nil {
				t.Fatal(err)
			}
		case record.KindNet:
			var p record.NetPayload
			if err := ev.DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			if ap, err := netip.ParseAddrPort(p.Dst); err == nil && ap.Port() == hostRowPort {
				byDst[ap.Addr()] = append(byDst[ap.Addr()], hostRowDecision{ev.Verdict, ev.Rule, ev.Reason, p.Host})
			}
		}
	}
	if start.Tier != tc.tier {
		t.Errorf("the run's tier %q, want %q", start.Tier, tc.tier)
	}
	if tc.tier != "landlock" && start.DecisionPlane != tc.plane {
		t.Errorf("the root tier ran on %q, want %q", start.DecisionPlane, tc.plane)
	}
	return byDst
}

// hostRowStart starts tc's name server and its governed run, and ends both with the test.
func hostRowStart(t *testing.T, bin, python, resolvedPython string, tc hostRowTier) *hostRowLive {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(tc.resolver), Port: 53})
	if err != nil {
		t.Fatalf("the test's DNS server cannot listen on %s:53: %v", tc.resolver, err)
	}
	dnsServer := &hostRowDNS{name: tc.name, pool: tc.pool, moves: tc.moves}
	var wg sync.WaitGroup
	wg.Go(func() { dnsServer.serve(server) })
	t.Cleanup(func() { _ = server.Close(); wg.Wait() })

	project, stateDir := t.TempDir(), t.TempDir()
	out := filepath.Join(project, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	agentReaches(t, out)
	agentOwns(t, project, out)
	dnsKey := ""
	if tc.maxStale > 0 {
		dnsKey = fmt.Sprintf("  dns:\n    max_stale: %ds\n", int(tc.maxStale.Seconds()))
	}
	contract := fmt.Sprintf(`version: 0
name: host-row
command: [%q, "./agent.py", %q, %q, %q]
fs:
  write: ["./out/"]
exec:
  allow: [%q, %q]
net:
  allow: ["%s:%d"]
%senv:
  pass: [PATH, HOME]
limits:
  pids: 128
record: summary
`, python, tc.resolver, tc.name, strconv.Itoa(hostRowPort), python, resolvedPython, tc.name, hostRowPort, dnsKey)
	for name, body := range map[string]string{"agent.py": hostRowActor, "agent.yaml": contract} {
		path := filepath.Join(project, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, path)
	}
	root, anchor := filepath.Join(stateDir, "ledger"), filepath.Join(stateDir, "chain.log")
	cfg := filepath.Join(stateDir, "config.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("version: 0\nledger_root: %s\nstop_grace: 1s\n", root)), 0o600); err != nil {
		t.Fatal(err)
	}
	// The run's resolver is the one this column's server is: a file over /etc/resolv.conf, in the launcher's own mount
	// namespace. Tego reads it for the name's first answer and for each lookup after, and for the resolver exception.
	// The two files are in a folder of their own: a root tier refuses a run whose denied state folder is also visible
	// under another name, which a bind mount of a file from it would make.
	mountSources := t.TempDir()
	resolvConf := filepath.Join(mountSources, "resolv.conf")
	if err := os.WriteFile(resolvConf, []byte("nameserver "+tc.resolver+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A guest's nsswitch.conf names no DNS for hosts (its programs need none), and Go's resolver follows it.
	nsswitch := filepath.Join(mountSources, "nsswitch.conf")
	if err := os.WriteFile(nsswitch, []byte("hosts: files dns\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/etc/resolv.conf", "/etc/nsswitch.conf"} {
		if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
			// A mount needs its target. The file is empty, and only the launcher's namespace sees anything mounted over it.
			if err := os.WriteFile(target, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(target) })
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), tc.keep+8*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "unshare", "--mount", "--propagation", "private", "sh", "-c",
		`mount --bind "$1" /etc/resolv.conf && mount --bind "$2" /etc/nsswitch.conf && shift 2 && exec "$@"`, "sh", resolvConf, nsswitch,
		bin, "run", "--tier", tc.tier, filepath.Join(project, "agent.yaml"))
	cmd.Dir = project
	cmd.Env = append(os.Environ(), "TEGO_CONFIG="+cfg, "TEGO_TEST_CHAIN_ANCHOR="+anchor,
		"TEGO_TEST_OWN_LOG_HOME="+filepath.Join(stateDir, "log-home"), "TEGO_TEST_PLANE="+tc.plane,
		"HOME="+out, "PYTHONDONTWRITEBYTECODE=1")
	logPath := filepath.Join(stateDir, "launcher.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := os.ReadFile(logPath)
			t.Logf("tier %s: the launcher's own output:\n%s\nthe server answered Tego's lookups: %+v", tc.tier, log, dnsServer.lookups())
			_ = filepath.WalkDir(filepath.Join(stateDir, "log-home"), func(path string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					own, _ := os.ReadFile(path)
					t.Logf("tier %s: Tego's own log %s:\n%s", tc.tier, path, own)
				}
				return nil
			})
		}
	})

	actor := &hostRowAgent{t: t, out: out, done: done, log: logPath}
	hostRowWaitUntil(t, "the agent to start", func() bool {
		select {
		case err := <-done:
			log, _ := os.ReadFile(logPath)
			t.Fatalf("the run ended before the agent started: %v\n%s", err, log)
		default:
		}
		_, err := os.Stat(filepath.Join(out, "ready"))
		return err == nil
	})
	hostRowWaitUntil(t, "Tego's first lookup of the name to reach the test's server", func() bool {
		return len(dnsServer.lookups()) > 0
	})
	return &hostRowLive{actor: actor, dns: dnsServer, root: root, ctx: ctx}
}

// hostRowNew is one tier of TestHostNameNewAddressOnRealKernel.
func hostRowNew(t *testing.T, far *hostRowFar, bin, python, resolvedPython string, tc hostRowTier) {
	t.Helper()
	run := hostRowStart(t, bin, python, resolvedPython, tc)
	actor := run.actor
	actor.reaches(run.latest())

	const rounds = 3
	var given []netip.Addr
	for range rounds {
		r := actor.do("resolve", "")
		if r.Err != "" {
			t.Fatalf("the agent's own lookup of the name: %+v", r)
		}
		a := netip.MustParseAddr(r.Value)
		if slices.ContainsFunc(run.dns.lookups(), func(l hostRowAnswer) bool { return l.addr == a }) {
			t.Fatalf("one of Tego's lookups returned %v before the agent asked: %v", a, run.dns.lookups())
		}
		began := time.Now()
		actor.reaches(a)
		t.Logf("tier %s: %v, new to Tego, reached; the agent's answer came after %v", tc.tier, a, time.Since(began))
		given = append(given, a)
		// The product's own time: it looks a name up for a refusal once in this long.
		<-time.After(dns.AgainSpacing + 200*time.Millisecond)
	}
	actor.refused(tc.never, "an address the name never returned")
	if got := far.accepted(tc.never); got != 0 {
		t.Errorf("the listener at %v heard %d connections, want none", tc.never, got)
	}
	run.quit(t)

	lines := run.lines(t, tc)
	want := hostRowDecision{verdict: record.VerdictAllow, rule: fmt.Sprintf("net[%s:%d]", tc.name, hostRowPort), host: tc.name}
	for _, a := range given {
		if d := lines[a]; len(d) != 1 || d[0] != want {
			t.Errorf("the lines of %v: %+v, want one, %+v", a, d, want)
		}
		if got := far.accepted(a); got != 1 {
			t.Errorf("the listener at %v heard %d connections, want one", a, got)
		}
	}
	if d := lines[tc.never]; len(d) != 1 || d[0].verdict != record.VerdictRefused || d[0].reason != record.ReasonNetNotAllowed {
		t.Errorf("the lines of the address the name never returned: %+v, want one refusal (net-not-allowed)", d)
	}
}

// hostRowRun is one tier of TestHostNameEarlierAddressesOnRealKernel.
func hostRowRun(t *testing.T, far *hostRowFar, bin, python, resolvedPython string, tc hostRowTier) {
	t.Helper()
	run := hostRowStart(t, bin, python, resolvedPython, tc)
	actor, dnsServer, latest := run.actor, run.dns, run.latest

	// Before any question about time: the name's latest answer is admitted, and an address the name never returns is
	// refused with a listener standing at it, so a refusal is Tego's and not an address with nobody behind it.
	actor.reaches(latest())
	actor.refused(tc.never, "an address the name never returned")

	// Case 1. The agent resolves the name itself, and holds the address it got. Tego's next lookup answers another.
	r := actor.do("resolve", "")
	if r.Err != "" {
		t.Fatalf("the agent's own lookup of the name: %+v", r)
	}
	held := netip.MustParseAddr(r.Value)
	heldAt := slices.IndexFunc(dnsServer.lookups(), func(a hostRowAnswer) bool { return a.addr == held })
	if heldAt < 0 {
		t.Fatalf("the agent got %v, which none of Tego's lookups returned: %v", held, dnsServer.lookups())
	}
	answered := dnsServer.lookups()[heldAt].at
	actor.reaches(held)
	hostRowWaitUntil(t, "Tego's next lookup of the name", func() bool { return len(dnsServer.lookups()) > heldAt+1 })
	hostRowWaitUntil(t, "Tego's table to hold that lookup's answer", func() bool {
		return actor.do("connect", latest().String()).Err == ""
	})
	if latest() == held {
		t.Fatalf("the name's latest answer is still the address the agent holds, %v", held)
	}
	if over := time.Since(answered) - (tc.keep - 20*time.Second); over > 0 {
		t.Fatalf("the harness was %v too slow to judge the earlier address inside its time (%v from its last lookup)", over, tc.keep)
	}
	actor.reaches(held)
	heardBefore := far.accepted(held)

	// Case 2. After its time the same address is refused, and a connect to the latest answer still goes through.
	// 12 seconds: the rows of the root tiers drop it at the worker's next pass, within 5. The wait is the product's own
	// time, not an event the test can wait for.
	expiry := answered.Add(tc.keep + 12*time.Second)
	<-time.After(time.Until(expiry))
	for _, a := range dnsServer.lookups()[heldAt+1:] {
		if a.addr == held {
			t.Fatalf("a lookup answered %v again, so its time did not run out: %v", held, dnsServer.lookups())
		}
	}
	actor.refused(held, "its time was up")
	hostRowWaitUntil(t, "a connect to the latest answer to go through", func() bool {
		return actor.do("connect", latest().String()).Err == ""
	})
	actor.refused(tc.never, "an address the name never returned, again")
	if got := far.accepted(held); got != heardBefore {
		t.Errorf("the listener at %v heard %d more connections after its time was up, want none", held, got-heardBefore)
	}
	if got := far.accepted(tc.never); got != 0 {
		t.Errorf("the listener at %v heard %d connections, want none: the run refused every one", tc.never, got)
	}

	run.quit(t)

	// Case 4. The ledger holds each decision with the rule that made it.
	byDst := run.lines(t, tc)
	wantRule := fmt.Sprintf("net[%s:%d]", tc.name, hostRowPort)
	t.Logf("tier %s: the ledger's lines for the held address %v: %+v", tc.tier, held, byDst[held])
	t.Logf("tier %s: the ledger's lines for the never-returned address %v: %+v", tc.tier, tc.never, byDst[tc.never])
	// The held address: first allowed by its entry (an earlier answer), then refused once its time was up.
	// Three connects at least: the one when the agent had just got it, the one after Tego's lookup had replaced it, and the
	// one after its time. The agent's first connect is a fourth when no lookup came between: Tego looks the name up for the
	// refused connect and for the agent's own question too.
	if d := byDst[held]; len(d) < 3 {
		t.Errorf("%d lines for the held address %v: %+v, want three at least", len(d), held, d)
	} else {
		last := len(d) - 1
		for _, l := range d[:last] {
			if l.verdict != record.VerdictAllow || l.rule != wantRule || l.host != tc.name {
				t.Errorf("a line of the held address %v before its time was up: %+v, want an allow by %s", held, l, wantRule)
			}
		}
		if l := d[last]; l.verdict != record.VerdictRefused || l.reason != record.ReasonNetNotAllowed {
			t.Errorf("the last line of the held address %v: %+v, want a refusal (net-not-allowed)", held, l)
		}
	}
	for _, d := range byDst[tc.never] {
		if d.verdict != record.VerdictRefused || d.reason != record.ReasonNetNotAllowed {
			t.Errorf("a line for the address the name never returned: %+v, want a refusal (net-not-allowed)", d)
		}
	}
	if len(byDst[tc.never]) < 2 {
		t.Errorf("%d lines for the address the name never returned, want one for each of the agent's two connects", len(byDst[tc.never]))
	}
}
