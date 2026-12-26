// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// lookupProbe sends one query to port 53 of argv[1], the run's resolver, and of argv[2], another server, each from an
// unconnected socket (sendto) and from one that bound itself to an ephemeral port first, as musl's resolver does
// (bound). It writes what each send got: "sent", or the errno's name. With argv[3] "answered" a send to the resolver
// also waits for the server's answer and says "answer".
const lookupProbe = `import errno, json, socket, sys
resolver, stranger, answered, out = sys.argv[1], sys.argv[2], sys.argv[3] == "answered", sys.argv[4]
query = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")
def ask(host, bind, wait):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(20)
    try:
        if bind:
            s.bind(("", 0))
        s.sendto(query, (host, 53))
        if not wait:
            return "sent"
        return "answer" if s.recvfrom(512)[0] == query else "another answer"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))
    finally:
        s.close()
json.dump({"resolver sendto": ask(resolver, False, answered), "resolver bound": ask(resolver, True, answered),
           "stranger sendto": ask(stranger, False, False), "stranger bound": ask(stranger, True, False)}, open(out, "w"))
`

// lookupResolver and lookupStranger are the run's resolver and another server on the same port.
var lookupResolver, lookupStranger = netip.MustParseAddrPort("127.78.1.53:53"), netip.MustParseAddrPort("127.78.1.54:53")

// lookupSections are the contracts that name no address (ADR 0179's table): the decision allows each one's lookups.
var lookupSections = []struct{ name, section string }{
	{"no net section", ""},
	{"allow empty", "net:\n  allow: []\n"},
	{"unix only", "net:\n  allow: [\"unix:@tego-lookup\"]\n"},
}

// echoOn53 answers each datagram at ap with its own bytes and counts them. ok is false where this process may not
// listen on port 53 (it is not root).
func echoOn53(t *testing.T, ap netip.AddrPort) (heard *atomic.Int32, ok bool) {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(ap))
	if errors.Is(err, unix.EACCES) {
		return nil, false
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	heard = new(atomic.Int32)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			heard.Add(1)
			_, _ = c.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return heard, true
}

// lookupScene is the two servers and the probe of one run.
type lookupScene struct {
	resolver, stranger *atomic.Int32 // the datagrams each server got; nil where no server listens
	python, resolved   string
}

func newLookupScene(t *testing.T) *lookupScene {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("no python3: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	s := &lookupScene{python: python, resolved: resolved}
	var ok bool
	if s.resolver, ok = echoOn53(t, lookupResolver); !ok {
		t.Log("not root, so no server listens on port 53: the sends' own results and the record are judged")
		return s
	}
	s.stranger, _ = echoOn53(t, lookupStranger)
	return s
}

// command writes the probe into f's project and returns the agent's command and where the probe writes its results.
func (s *lookupScene) command(t *testing.T, f *fixture) (argv []string, out string) {
	t.Helper()
	script := filepath.Join(f.dir, "lookup.py")
	if err := os.WriteFile(script, []byte(lookupProbe), 0o644); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, script)
	answered := "unanswered"
	if s.resolver != nil {
		answered = "answered"
	}
	out = filepath.Join(f.out, "result.json")
	return []string{s.python, script, lookupResolver.Addr().String(), lookupStranger.Addr().String(), answered, out}, out
}

// judge holds a finished run to the decision: both lookups reached the resolver and are allowed lines, both sends to
// the other server were refused with the errno refusal, are refused lines and delivered nothing.
func (s *lookupScene) judge(t *testing.T, f *fixture, out, refusal string) {
	t.Helper()
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the probe wrote nothing: %v", err)
	}
	got := map[string]string{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	lookup := "sent"
	if s.resolver != nil {
		lookup = "answer"
	}
	for name, want := range map[string]string{"resolver sendto": lookup, "resolver bound": lookup,
		"stranger sendto": refusal, "stranger bound": refusal} {
		if got[name] != want {
			t.Errorf("%s = %s, want %s", name, got[name], want)
		}
	}
	if s.stranger != nil && s.stranger.Load() != 0 {
		t.Errorf("the server the run may not reach got %d datagrams", s.stranger.Load())
	}
	verdicts := map[string][]record.Verdict{}
	for _, e := range events(t, runDirs(t, f.root)[0]) {
		var p record.NetPayload
		if e.Kind == record.KindNet && e.DecodePayload(&p) == nil {
			verdicts[p.Dst] = append(verdicts[p.Dst], e.Verdict)
		}
	}
	for dst, want := range map[string]record.Verdict{
		lookupResolver.String(): record.VerdictAllow, lookupStranger.String(): record.VerdictRefused} {
		if v := verdicts[dst]; len(v) != 2 || v[0] != want || v[1] != want {
			t.Errorf("the record's lines for %s are %v, want two %s", dst, v, want)
		}
	}
}

// TestIntegrationLookupWithNoAddressEntry is ADR 0179's resolver port on the real kernel at tier landlock: a contract
// that names no address looks names up over UDP from an unconnected socket, which the supervisor allows and the run's
// own Landlock domain then has to let through (from ABI 10, Linux 7.2), and another server on port 53 stays refused.
func TestIntegrationLookupWithNoAddressEntry(t *testing.T) {
	for _, tc := range lookupSections {
		t.Run(tc.name, func(t *testing.T) {
			s := newLookupScene(t)
			f := newFixtureWithMachine(t, contractFor("lookup", []string{s.python}, []string{s.python, s.resolved})+tc.section,
				func(m *config.Machine) {
					m.Resolver = config.Setting[config.ResolverMode]{Value: config.ResolverMode{Servers: []netip.AddrPort{lookupResolver}}}
				})
			argv, out := s.command(t, f)
			if _, err := Run(context.Background(), f.rt, argv, f.deps(t, nil)); err != nil {
				t.Fatalf("Run: %v", err)
			}
			s.judge(t, f, out, "EACCES")
		})
	}
}

// TestRootLookupWithNoAddressEntry is the same at the root tiers, from a root launcher through the command line, where
// the run's kernel programs decide the address of each send as well.
func TestRootLookupWithNoAddressEntry(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	bin := tegoBPFBinary(t)
	for _, tier := range []string{"cgroup", "bpflsm"} {
		t.Run(tier, func(t *testing.T) {
			s := newLookupScene(t)
			contract := contractFor("lookup", []string{s.python}, []string{s.python, s.resolved}) + "net:\n  allow: []\n"
			f := newFixture(t, contract)
			env := isolatedEnv(t, f)
			doctor := exec.Command(bin, "doctor", "--require", tier)
			doctor.Dir, doctor.Env = f.dir, env
			requireRootTier(t, doctor, tier)
			cfg := filepath.Join(f.dir, "config.yaml")
			body, err := os.ReadFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg, append(body, "resolver: [\""+lookupResolver.String()+"\"]\n"...), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(f.dir, "agent.yaml")
			if err := os.WriteFile(path, []byte(strings.Replace(contract, "tier: landlock", "tier: "+tier, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			argv, out := s.command(t, f)
			run := exec.Command(bin, append([]string{"run", path, "--"}, argv...)...)
			run.Dir, run.Env = f.dir, env
			if output, err := run.CombinedOutput(); err != nil {
				t.Fatalf("tego run: %v\n%s", err, output)
			}
			s.judge(t, f, out, "EPERM") // the cgroup's program refuses a send, and its errno is EPERM
		})
	}
}
