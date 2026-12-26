// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// netDefaultProbe connects to the address it is given and writes "ok", or the errno's name, to its file.
const netDefaultProbe = `import errno, socket, sys
host, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    socket.create_connection((host, port), timeout=10).close()
    res = "ok"
except OSError as e:
    res = errno.errorcode.get(e.errno, str(e.errno))
open(out, "w").write(res)
`

// netDefaultTier is one tier the test runs at: landlock as this process's own user, cgroup and bpflsm as root with
// the plane the guest rows use.
type netDefaultTier struct{ tier, plane string }

// netDefaultTiers is landlock with the test build, and the root tiers with a tegobpf build when the test is root.
func netDefaultTiers(t *testing.T) (bin string, tiers []netDefaultTier) {
	t.Helper()
	if _, _, ok := agentUID(t); !ok {
		return tegoBinary(t), []netDefaultTier{{tier: "landlock"}}
	}
	dir := t.TempDir()
	bin = filepath.Join(dir, "tego")
	agentReaches(t, bin)
	build := exec.Command("go", "build", "-tags", "tegobpf,tegotesthooks", "-trimpath", "-o", bin, "github.com/attention-span-ai/tego/cmd/tego")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the tegobpf binary: %v %s", err, out)
	}
	tiers = []netDefaultTier{{tier: "landlock"}, {tier: "cgroup", plane: "fmod_ret"}}
	if lsms, err := os.ReadFile("/sys/kernel/security/lsm"); err == nil && strings.Contains(","+strings.TrimSpace(string(lsms))+",", ",bpf,") {
		tiers = append(tiers, netDefaultTier{tier: "bpflsm", plane: "lsm"})
	}
	return bin, tiers
}

// netDefaultRun writes contract and the probe into a project of their own and runs `tego run --tier` on it, the probe
// connecting to addr. It returns what the probe wrote, tego's combined output and the run's events.
func netDefaultRun(t *testing.T, bin string, tc netDefaultTier, contract, addr string) (string, string, []*record.Event) {
	t.Helper()
	project, state := t.TempDir(), t.TempDir()
	out := filepath.Join(project, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	agentReaches(t, out)
	agentOwns(t, project, out)
	for name, body := range map[string]string{"probe.py": netDefaultProbe, "agent.yaml": contract} {
		path := filepath.Join(project, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, path)
	}
	// The machine config is read only from a folder no other user may write (config.Load); t.TempDir's mode follows
	// the umask.
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(state, "ledger")
	cfg := filepath.Join(state, "config.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("version: 0\nledger_root: %s\nstop_grace: 1s\n", root)), 0o600); err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "--tier", tc.tier, filepath.Join(project, "agent.yaml"), "--",
		"python3", "./probe.py", host, port, "./out/res")
	cmd.Dir = project
	cmd.Env = append(os.Environ(), "TEGO_CONFIG="+cfg, "TEGO_TEST_CHAIN_ANCHOR="+filepath.Join(state, "chain.log"),
		"TEGO_TEST_OWN_LOG_HOME="+filepath.Join(state, "log-home"), "TEGO_TEST_PLANE="+tc.plane)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("tego run --tier %s: %v\n%s", tc.tier, err, output)
	}
	res, err := os.ReadFile(filepath.Join(out, "res"))
	if err != nil {
		t.Fatalf("the probe wrote nothing: %v\n%s", err, output)
	}
	dirs := runDirs(t, root)
	if len(dirs) != 1 {
		t.Fatalf("run directories %v, want one\n%s", dirs, output)
	}
	return string(res), string(output), events(t, dirs[0])
}

// TestIntegrationNetDefaultRefusesAndOpenAllows is ADR 0179 on the real kernel at every tier the machine gives this
// test: a contract with no net: section cannot connect to an address outside the run (a listener of the test's own),
// the run's start says why in one line, and the record holds the refusal; net: {mode: open}, the old reading, reaches
// the same listener. Without the change the first run connected: the listener heard it.
func TestIntegrationNetDefaultRefusesAndOpenAllows(t *testing.T) {
	requireLandlock(t)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var heard atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			heard.Add(1)
			_ = c.Close()
		}
	}()
	addr := l.Addr().String()
	bin, tiers := netDefaultTiers(t)
	contract := func(section string) string {
		return fmt.Sprintf("version: 0\nname: netdefault\ncommand: [%q]\nfs:\n  write: [\"./out/\"]\nexec:\n  allow: [%q, %q]\n%senv:\n  pass: [PATH, HOME]\nlimits:\n  pids: 64\nrecord: summary\n",
			python, python, resolved, section)
	}
	const warning = "no net: section, so every connection is refused but name lookups and Tego's own endpoints"
	for _, tc := range tiers {
		t.Run(tc.tier, func(t *testing.T) {
			before := heard.Load()
			res, output, evs := netDefaultRun(t, bin, tc, contract(""), addr)
			if res != "EACCES" || heard.Load() != before {
				t.Fatalf("no net: section: the probe got %q and the listener heard %d connects, want EACCES and none\n%s", res, heard.Load()-before, output)
			}
			if !strings.Contains(output, warning) || !strings.Contains(output, "[net-default]") {
				t.Errorf("the run's start does not say why its connects are refused:\n%s", output)
			}
			refused := false
			for _, e := range evs {
				var p record.NetPayload
				if e.Kind == record.KindNet && e.Verdict == record.VerdictRefused && e.DecodePayload(&p) == nil && p.Dst == addr {
					refused = true
				}
			}
			if !refused {
				t.Errorf("the record holds no refused connect to %s", addr)
			}

			before = heard.Load()
			res, output, _ = netDefaultRun(t, bin, tc, contract("net: {mode: open}\n"), addr)
			if res != "ok" || heard.Load() != before+1 {
				t.Fatalf("net: {mode: open}: the probe got %q and the listener heard %d connects, want ok and one\n%s", res, heard.Load()-before, output)
			}
			if strings.Contains(output, "[net-default]") {
				t.Errorf("net: {mode: open} is told of the default section:\n%s", output)
			}
		})
	}
}

// TestIntegrationNetDefaultAdmitsTheModelHostAlone is the default section's own grant on the real kernel, at every
// tier the machine gives this test (ADR 0179 decision 2): under capture: off the agent connects to its model itself,
// so a contract with a models: entry and no net: section reaches that host and port, and a listener on another port
// of the same address stays refused. The model here is a listener of the test's own on loopback. Without the entry
// Load makes for the endpoint the first connect is refused like the second.
func TestIntegrationNetDefaultAdmitsTheModelHostAlone(t *testing.T) {
	requireLandlock(t)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	listen := func() (string, *atomic.Int64) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		heard := &atomic.Int64{}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				heard.Add(1)
				_ = c.Close()
			}
		}()
		return l.Addr().String(), heard
	}
	model, modelHeard := listen()
	other, otherHeard := listen()
	host, port, err := net.SplitHostPort(model)
	if err != nil {
		t.Fatal(err)
	}
	contract := fmt.Sprintf("version: 0\nname: netdefault-model-host\ncommand: [%q]\ncapture: off\nmodels:\n  - provider: anthropic\n    host: %s\n    port: %s\n"+
		"fs:\n  write: [\"./out/\"]\nexec:\n  allow: [%q, %q]\nenv:\n  pass: [PATH, HOME]\nlimits:\n  pids: 64\nrecord: summary\n",
		python, host, port, python, resolved)
	bin, tiers := netDefaultTiers(t)
	for _, tc := range tiers {
		t.Run(tc.tier, func(t *testing.T) {
			before := modelHeard.Load()
			res, output, _ := netDefaultRun(t, bin, tc, contract, model)
			if res != "ok" || modelHeard.Load() != before+1 {
				t.Fatalf("the models: host %s: the probe got %q and the listener heard %d connects, want ok and one\n%s", model, res, modelHeard.Load()-before, output)
			}
			if !strings.Contains(output, "Tego's own endpoints and the models: hosts") || !strings.Contains(output, "[net-default]") {
				t.Errorf("the run's start does not name the models: hosts among what it reaches:\n%s", output)
			}

			before = otherHeard.Load()
			res, output, evs := netDefaultRun(t, bin, tc, contract, other)
			if res != "EACCES" || otherHeard.Load() != before {
				t.Fatalf("another port, %s: the probe got %q and the listener heard %d connects, want EACCES and none\n%s", other, res, otherHeard.Load()-before, output)
			}
			refused := false
			for _, e := range evs {
				var p record.NetPayload
				if e.Kind == record.KindNet && e.Verdict == record.VerdictRefused && e.DecodePayload(&p) == nil && p.Dst == other {
					refused = true
				}
			}
			if !refused {
				t.Errorf("the record holds no refused connect to %s", other)
			}
		})
	}
}

// TestIntegrationNetDefaultReachesTheModel: a preset-shaped contract (capture: forwarder, one models: entry) with no
// net: section still reaches its model host through the forwarder, and a direct connect to the host stays refused
// (ADR 0179 decision 2), at tier landlock. It is TestIntegrationForwarderCapturesTheModelCall's run without its
// `net: {allow: []}`.
func TestIntegrationNetDefaultReachesTheModel(t *testing.T) {
	bin := tegoBinary(t)
	agentBin := modelAgentBinary(t)
	host, port, caFile := modelUpstream(t)
	withSection := modelContract("netdefault-model", agentBin, host, port, "")
	contract := strings.Replace(withSection, "net:\n  allow: []\n", "", 1)
	if contract == withSection {
		t.Fatal("modelContract no longer writes net: {allow: []}: this test removes it")
	}
	f := newFixture(t, contract)
	if !f.rt.Contract.NetDefaulted() {
		t.Fatal("the contract has a net: section of its own")
	}
	cfg := writeMachineConfig(t, f)
	run := exec.Command(bin, "run", filepath.Join(f.dir, "agent.yaml"), "--", agentBin)
	run.Dir = f.dir
	run.Env = append(os.Environ(), "TEGO_CONFIG="+cfg, "SSL_CERT_FILE="+caFile,
		"MODEL_CALLS=2", "MODEL_DIRECT="+net.JoinHostPort(host, strconv.Itoa(port)))
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("tego run: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "direct connect refused") {
		t.Fatalf("the upstream was reachable around the forwarder:\n%s", out)
	}
	reqs, resps := sslPairs(t, events(t, runDirs(t, f.root)[0]))
	if len(reqs) != 2 || len(resps) != 2 {
		t.Fatalf("the ledger holds %d ssl_request and %d ssl_response events, want 2 and 2: the model was not reached\n%s", len(reqs), len(resps), out)
	}
}
