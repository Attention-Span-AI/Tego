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
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// movedName is a host name whose resolver hands every program of the machine one address and the next program that asks
// later another one. It is a localhost name because the addresses behind it are loopback ones, which no other host name
// may admit (agent-contract R18).
const movedName = "moved.localhost"

// movingServer is a caching resolver over a service with a pool: a query of the agent's (class CHAOS, which Tego's own
// lookups never use) moves the answer to the pool's next address, and every ordinary query is answered with the address
// that stands. So the agent always holds an address of which Tego's own last lookup knew nothing.
//
// With once it is the resolver after the end of a TTL instead: the agent's CHAOS query ends it, the next query gets the
// pool's next address, which nobody is given again, and all queries after that the address behind it.
type movingServer struct {
	once bool

	mu      sync.Mutex
	pool    []netip.Addr
	at      int
	ended   bool
	lookups int // ordinary A queries, Tego's own but for one a round with once
}

func (s *movingServer) serve(c *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if out, err := s.answer(buf[:n]); err == nil {
			_, _ = c.WriteToUDPAddrPort(out, from)
		}
	}
}

func (s *movingServer) answer(q []byte) ([]byte, error) {
	var p dnsmessage.Parser
	head, err := p.Start(q)
	if err != nil {
		return nil, err
	}
	question, err := p.Question()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: head.ID, Response: true, RecursionDesired: true, RecursionAvailable: true})
	named := question.Name.String() == movedName+"."
	if !named {
		b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: head.ID, Response: true, RCode: dnsmessage.RCodeNameError})
	}
	err = errors.Join(b.StartQuestions(), b.Question(question), b.StartAnswers())
	if named && question.Type == dnsmessage.TypeA {
		next := (s.at + 1) % len(s.pool)
		addr := s.pool[s.at]
		switch chaos := question.Class == dnsmessage.ClassCHAOS; {
		case chaos && s.once:
			s.ended = true
		case chaos:
			s.at, addr = next, s.pool[next]
		case s.ended:
			s.at, addr, s.ended = (next+1)%len(s.pool), s.pool[next], false
			s.lookups++
		default:
			s.lookups++
		}
		err = errors.Join(err, b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, TTL: 60},
			dnsmessage.AResource{A: addr.As4()}))
	}
	if err != nil {
		return nil, err
	}
	return b.Finish()
}

func (s *movingServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookups
}

// movedAgent asks for movedName, connects to what it was told, and writes for each round the address, the errno of the
// connect (0: made) and the milliseconds it took. argv: the server's port, the service's port, rounds, the seconds
// between two rounds, "block" or "nonblock", the results' file, "once" for a server of that kind: the agent then ends the
// TTL, begins a question to the machine's resolver as the C library does, with a connect to its port 53, and asks.
const movedAgent = `import errno, json, select, socket, struct, sys, time
dns, port, rounds, gap, mode, out = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), sys.argv[5], sys.argv[6]
once = sys.argv[7] == "once"
def ask():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(20)
    s.connect(("127.0.0.1", dns))
    q = b"".join(bytes([len(l)]) + l.encode() for l in "` + movedName + `".split(".")) + b"\0"
    def query(cls):
        s.send(struct.pack(">6H", 7, 0x100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, cls))
        return socket.inet_ntoa(s.recv(1500)[-4:])
    if not once:
        return query(3)
    query(3)
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(("127.0.0.1", 53))
    return query(1)
def connect(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(mode == "block")
    code = s.connect_ex((ip, port))
    if code == errno.EINPROGRESS:
        select.select([], [s], [], 20)
        code = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    return code
got = []
for i in range(rounds):
    if i:
        time.sleep(gap)
    ip = ask()
    began = time.monotonic()
    code = connect(ip)
    got.append([ip, code, (time.monotonic() - began) * 1000])
json.dump(got, open(out, "w"))
`

// movedRound is one round of movedAgent.
type movedRound struct {
	addr  string
	errno int
	ms    float64
}

func (r *movedRound) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &[]any{&r.addr, &r.errno, &r.ms})
}

// movedScene is a run whose contract names movedName on one port, the name's server and a listener at every address of
// its pool. Tego knows the pool's first address as the run starts.
type movedScene struct {
	f      *fixture
	server *movingServer
	dns    int
	port   int
	script string
	python string
}

func newMovedScene(t *testing.T, pool int) *movedScene {
	return newMovedSceneOf(t, pool, "net:\n  allow: [\"udp://127.0.0.1:%d\", \"tcp://%s:%d\"]\n")
}

// newMovedSceneOf is newMovedScene with a net: section of the test's own, a format of the server's port, the name and
// the service's port.
func newMovedSceneOf(t *testing.T, pool int, section string) *movedScene {
	t.Helper()
	python, resolved := pythonPair(t)
	s := &movedScene{server: &movingServer{}, python: python}
	first, err := net.Listen("tcp4", "127.78.4.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.port = first.Addr().(*net.TCPAddr).Port
	listeners := []net.Listener{first}
	for i := 1; i < pool; i++ {
		l, err := net.Listen("tcp4", fmt.Sprintf("127.78.4.%d:%d", i+1, s.port))
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, l)
	}
	for _, l := range listeners {
		s.server.pool = append(s.server.pool, netip.MustParseAddr(l.Addr().(*net.TCPAddr).IP.String()))
		t.Cleanup(func() { _ = l.Close() })
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go s.server.serve(c)
	s.dns = c.LocalAddr().(*net.UDPAddr).Port
	ownResolver(t, c.LocalAddr().String())
	s.f = newFixtureWithMachine(t, contractFor("moved", []string{python}, []string{python, resolved})+
		fmt.Sprintf(section, s.dns, movedName, s.port), func(m *config.Machine) {
		// The run's resolver is one of this test's own; nothing is ever sent to it.
		m.Resolver.Value.Auto, m.Resolver.Value.Servers = false, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")}
	})
	for _, rules := range [][]agent.NetRule{s.f.rt.Net, s.f.rt.NetAsk} {
		for i := range rules {
			if r := &rules[i]; r.Host == movedName {
				// Older than a name may be to be looked up before a question (dns.AheadStill).
				r.IPs, r.ResolvedAt, r.TTL = s.server.pool[:1:1], time.Now().Add(-2*dns.AheadStill), agent.DefaultDNSTTL
			}
		}
	}
	s.script = filepath.Join(s.f.dir, "moved.py")
	if err := os.WriteFile(s.script, []byte(movedAgent), 0o644); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, s.script)
	return s
}

// ownResolver has this process's own lookups, Tego's among them, ask the server at addr until the test ends.
func ownResolver(t *testing.T, addr string) {
	t.Helper()
	was := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp4", addr)
	}}
	t.Cleanup(func() { net.DefaultResolver = was })
}

// run runs movedAgent for rounds, gap seconds apart, and returns what each round came to.
func (s *movedScene) run(t *testing.T, rounds int, gap float64, mode string) []movedRound {
	t.Helper()
	out, kind := filepath.Join(s.f.out, mode+".json"), "moves"
	if s.server.once {
		kind = "once"
	}
	probeRunHere(t, s.f, []string{s.python, s.script, fmt.Sprint(s.dns), fmt.Sprint(s.port), fmt.Sprint(rounds), fmt.Sprint(gap), mode, out, kind})
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the agent wrote nothing: %v", err)
	}
	var got []movedRound
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != rounds {
		t.Fatalf("%d rounds, want %d: %s", len(got), rounds, raw)
	}
	return got
}

// TestIntegrationAnAllowedNamesNewAddressIsReached: the program asks for an allowed name and is given an address Tego's
// own lookups had not returned. Its first connect there is made, from a blocking and from a non-blocking socket, and the
// line names the entry. The rounds are further apart than the time in which a name is looked up for a refusal once.
func TestIntegrationAnAllowedNamesNewAddressIsReached(t *testing.T) {
	for _, mode := range []string{"block", "nonblock"} {
		t.Run(mode, func(t *testing.T) {
			s := newMovedScene(t, 4)
			for i, r := range s.run(t, 3, 2.2, mode) {
				if r.errno != 0 {
					t.Errorf("round %d: the connect to %s, which %s had just answered, failed with errno %d after %.0f ms", i, r.addr, movedName, r.errno, r.ms)
				}
				t.Logf("round %d: %s errno %d, %.1f ms", i, r.addr, r.errno, r.ms)
			}
			var lines []string
			for _, e := range events(t, runDirs(t, s.f.root)[0]) {
				var p record.NetPayload
				if e.Kind == record.KindNet && e.DecodePayload(&p) == nil && p.Proto == "tcp" {
					lines = append(lines, fmt.Sprintf("%s %s %s %s", p.Dst, p.Host, e.Rule, e.Verdict))
				}
			}
			var want []string
			for _, a := range []int{1, 2, 3} {
				want = append(want, fmt.Sprintf("%s:%d %s net[tcp://%s:%d] allow", s.server.pool[a], s.port, movedName, movedName, s.port))
			}
			if !slices.Equal(lines, want) {
				t.Errorf("lines\n%q\nwant\n%q", lines, want)
			}
			t.Logf("Tego looked the name up %d times", s.server.count())
		})
	}
}

// TestIntegrationTegoAsksBeforeTheProgram: the first answer after the end of a TTL is given to one asker alone, so no lookup
// for a refused connect could bring it again. Tego asks as the program is about to, and the program gets the answer that
// lasts. Every round's connect is made.
func TestIntegrationTegoAsksBeforeTheProgram(t *testing.T) {
	const rounds = 3
	s := newMovedScene(t, 2*rounds+1)
	s.server.mu.Lock()
	s.server.once = true
	s.server.mu.Unlock()
	for i, r := range s.run(t, rounds, 2.2, "nonblock") {
		if want := s.server.pool[2*i+2].String(); r.addr != want {
			t.Errorf("round %d: the program was told %s, the address nobody is given again, want %s", i, r.addr, want)
		}
		if r.errno != 0 {
			t.Errorf("round %d: the connect to %s failed with errno %d after %.0f ms", i, r.addr, r.errno, r.ms)
		}
		t.Logf("round %d: %s errno %d, %.1f ms", i, r.addr, r.errno, r.ms)
	}
}

// TestIntegrationAnAskNamesNewAddressIsAskedAbout: the same for a name of net.ask. A person is asked about the address,
// and is not here, so the connect is refused for that and not as one no entry names.
func TestIntegrationAnAskNamesNewAddressIsAskedAbout(t *testing.T) {
	s := newMovedSceneOf(t, 2, "net:\n  allow: [\"udp://127.0.0.1:%d\"]\n  ask: [\"tcp://%s:%d\"]\nask:\n  timeout: 1s\n")
	s.run(t, 1, 0, "nonblock")
	var asked []string
	for _, e := range events(t, runDirs(t, s.f.root)[0]) {
		var p record.NetPayload
		if e.Kind == record.KindNet && e.DecodePayload(&p) == nil && p.Proto == "tcp" {
			asked = append(asked, fmt.Sprintf("%s %s %s %s", p.Dst, e.Rule, e.Verdict, e.Reason))
		}
	}
	want := []string{fmt.Sprintf("%s:%d net[tcp://%s:%d] refused ask-timeout", s.server.pool[1], s.port, movedName, s.port)}
	if !slices.Equal(asked, want) {
		t.Errorf("lines\n%q\nwant\n%q", asked, want)
	}
}
