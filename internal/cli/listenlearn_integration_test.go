// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package cli

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// listenAgent is a small service: an HTTP server on the port it is given, one on any free port, a TCP socket that listens
// with no bind, a UDP socket and a Unix socket in the folder run/. It asks the first server and the Unix socket once, and
// writes what it got.
const listenAgent = `import http.server, os, socket, sys, threading, urllib.request

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"served")
    def log_message(self, *args):
        pass

got = b""
for port in (int(sys.argv[1]), 0):
    s = http.server.HTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    if port:
        got += urllib.request.urlopen("http://127.0.0.1:%d/" % port).read()
z = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
z.listen(1)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("127.0.0.1", 0))
os.makedirs("run", exist_ok=True)
if os.path.exists("run/s.sock"):
    os.unlink("run/s.sock")
x = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
x.bind("run/s.sock")
x.listen(1)
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect("run/s.sock")
got += b" unix"
os.makedirs("out", exist_ok=True)
with open("out/got", "wb") as f:
    f.write(got)
`

// TestIntegrationAWatchedServerRunsUnderItsLearnedRules is watch, learn, enforce for a service: it is watched once, tego
// writes its rules from the record, and it runs under them. The rules used to name none of its ports, so the first bind
// was refused.
func TestIntegrationAWatchedServerRunsUnderItsLearnedRules(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the agent runs as the invoking user, who cannot reach the test's 0700 directories; the unprivileged run covers the path")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("no python3: %v", err)
	}
	bin := buildTegoBinary(t)
	w, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, work := filepath.Join(w, "home"), testutil.SunPathDir(t, "watched", len("/run/s.sock"))
	own := filepath.Join(home, ".tego")
	root := filepath.Join(own, "runs")
	for _, d := range []string{w, home, own, root} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(own, "machine.yaml")
	if err := os.WriteFile(cfg, []byte("version: 0\nledger_root: "+root+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(w, "service.py")
	if err := os.WriteFile(script, []byte(listenAgent), 0o600); err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(probe.Addr().(*net.TCPAddr).Port)
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	env := testutil.TegoEnv(t, w, "TEGO_CONFIG="+cfg, "TEGO_TEST_CHAIN_ANCHOR="+filepath.Join(own, "chain.log"), "HOME="+home, "PYTHONDONTWRITEBYTECODE=1")
	tego := func(args ...string) *exec.Cmd {
		cmd := exec.Command(bin, args...)
		cmd.Env, cmd.Dir = env, work
		return cmd
	}
	testutil.RequireTier(t, tego("doctor", "--require", "landlock"), "landlock")
	served := func(what string, cmd *exec.Cmd) {
		t.Helper()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", what, err, out)
		}
		got := filepath.Join(work, "out", "got")
		if b, err := os.ReadFile(got); err != nil || string(b) != "served unix" {
			t.Fatalf("%s: the service wrote %q (%v)\n%s", what, b, err, out)
		}
		if err := os.Remove(got); err != nil {
			t.Fatal(err)
		}
	}

	served("tego watch", tego("watch", "--", python, script, port))
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var runs []string
	for _, e := range entries {
		if ledger.IsRunID(e.Name()) {
			runs = append(runs, e.Name())
		}
	}
	if len(runs) != 1 {
		t.Fatalf("the ledger root holds the runs %q, want the watched one", runs)
	}
	learn := tego("rules", "learn", runs[0])
	var said bytes.Buffer
	learn.Stderr = &said
	rules, err := learn.Output()
	if err != nil {
		t.Fatalf("tego rules learn: %v\n%s%s", err, rules, &said)
	}
	for _, want := range []string{`- "tcp://127.0.0.1:` + port + `"`, `- "tcp://127.0.0.1:0"`, `- "tcp://0.0.0.0:0"`, `- "udp://127.0.0.1:0"`, `- "unix:` + work + `/run/s.sock"`} {
		if _, list, ok := strings.Cut(string(rules), "\n  listen:\n"); !ok || !strings.Contains(list, want) {
			t.Errorf("the learned rules' net.listen lacks %s", want)
		}
	}
	file := filepath.Join(own, "service.yaml")
	if err := os.WriteFile(file, rules, 0o600); err != nil {
		t.Fatal(err)
	}
	served("tego run with the learned rules\n"+string(rules), tego("run", "--tier", "landlock", file))
}
