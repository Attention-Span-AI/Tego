// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ownServersProbe is an agent that runs servers and connects to them. Each attempt's outcome goes into a JSON object:
// "ok", another word, or the errno's name. A server answers in a process of its own, as a test's server does.
//
// Where a program outside the run has to do something in between, the probe writes a file and waits for the answer's:
// see (outside).
const ownServersProbe = `import errno, json, os, select, signal, socket, sys, threading, time

out = sys.argv[1]
given = json.loads(sys.argv[2])
os.chdir(out)
TCP = (socket.SOCK_STREAM, 0)

def outside(name, value):
    with open(name + ".tmp", "w") as f:
        f.write(str(value))
    os.rename(name + ".tmp", name)
    end = time.monotonic() + 60
    while not os.path.exists(name + ".done"):
        if time.monotonic() > end:
            raise RuntimeError("nobody answered " + name)
        time.sleep(0.01)
    with open(name + ".done") as f:
        return f.read()

def server(family, host, port=0, before=None, backlog=16):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if before:
        before(s)
    s.bind((host, port))
    s.listen(backlog)
    return s

children = []
def serve(s):
    pid = os.fork()
    if pid == 0:
        while True:
            c, _ = s.accept()
            threading.Thread(target=echo, args=(c,), daemon=True).start()
    children.append(pid)
    return pid

def echo(c):
    with c:
        while True:
            b = c.recv(64)
            if not b:
                return
            c.sendall(b)

def talk(family, host, port):
    with socket.socket(family, socket.SOCK_STREAM) as c:
        c.settimeout(30)
        c.connect((host, port))
        c.sendall(b"ping")
        return "ok" if c.recv(64) == b"ping" else "lost"

def blocking(family, host, port):
    with socket.socket(family, socket.SOCK_STREAM) as c:
        c.connect((host, port))
        c.sendall(b"ping")
        return "ok" if c.recv(64) == b"ping" else "lost"

res = {}
def attempt(name, f, *args):
    try:
        res[name] = f(*args)
    except OSError as e:
        res[name] = errno.errorcode.get(e.errno, str(e.errno))
    except Exception as e:
        res[name] = repr(e)

def fixed():
    s = server(socket.AF_INET, "127.0.0.1", given["free"])
    serve(s)
    return blocking(socket.AF_INET, "127.0.0.1", given["free"])

def picked():
    s = server(socket.AF_INET, "127.0.0.1")
    serve(s)
    return talk(socket.AF_INET, "127.0.0.1", s.getsockname()[1])

def everywhere():
    s = server(socket.AF_INET, "0.0.0.0")
    serve(s)
    host, port = s.getsockname()
    if host != "127.0.0.1":
        return "bound to " + host
    return talk(socket.AF_INET, "127.0.0.1", port) + " " + talk(socket.AF_INET, "0.0.0.0", port)

def both():
    s = server(socket.AF_INET6, "::", before=lambda s: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0))
    serve(s)
    host, port = s.getsockname()[:2]
    if host != "::ffff:127.0.0.1":
        return "bound to " + host
    return " ".join([talk(socket.AF_INET, "127.0.0.1", port), talk(socket.AF_INET6, "::1", port), talk(socket.AF_INET6, "::", port)])

def only6():
    s = server(socket.AF_INET6, "::", before=lambda s: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1))
    serve(s)
    host, port = s.getsockname()[:2]
    if host != "::1":
        return "bound to " + host
    return talk(socket.AF_INET6, "::1", port)

def other_address():
    server(socket.AF_INET, given["address"])
    return "listening"

def search():
    # How webpack's dev server and portfinder look for a free port: it must be free at every address of the machine. An
    # address that is not there does not count, a port in use or a refusal leads to the next port.
    for port in range(given["search"], given["search"] + 20):
        try:
            for host in ["::", "0.0.0.0"] + given["addresses"]:
                try:
                    server(socket.AF_INET6 if ":" in host else socket.AF_INET, host, port).close()
                except OSError as e:
                    if e.errno not in (errno.EADDRNOTAVAIL, errno.EINVAL):
                        raise
            return "found"
        except OSError as e:
            if e.errno not in (errno.EADDRINUSE, errno.EACCES):
                raise
    return "none"

def unbound():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.listen(1)
    return "listening"

def polled():
    port = outside("polled", "")  # a port nobody has
    port = int(port)
    seen = []
    for i in range(3):
        try:
            talk(socket.AF_INET, "127.0.0.1", port)
            seen.append("up")
        except OSError as e:
            seen.append(errno.errorcode[e.errno])
    s = server(socket.AF_INET, "127.0.0.1", port)
    serve(s)
    end = time.monotonic() + 60
    while time.monotonic() < end:
        try:
            return " ".join(sorted(set(seen))) + " " + talk(socket.AF_INET, "127.0.0.1", port)
        except ConnectionRefusedError:
            time.sleep(0.01)
    return "never up"

def handed_over():
    s = server(socket.AF_INET, "127.0.0.1")
    port = s.getsockname()[1]
    pid = serve(s)
    first = talk(socket.AF_INET, "127.0.0.1", port)
    s.close()
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    children.remove(pid)
    outside("taken", port)
    try:
        return first + " " + talk(socket.AF_INET, "127.0.0.1", port)
    except OSError as e:
        return first + " " + errno.errorcode[e.errno]

def reuse(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)

def share(family, host, port):
    server(family, host, port, before=reuse)
    return "shared"

def shared_with(name, family, host):
    s = server(family, host, before=reuse)
    reuse(s)
    return outside(name, s.getsockname()[1])

def beside(family, host, port, only6=None):
    server(family, host, port, before=None if only6 is None else lambda s: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, only6))
    return "listening"

def beside_own():
    s = server(socket.AF_INET, "127.0.0.1")
    return beside(socket.AF_INET6, "::1", s.getsockname()[1])

def workers():
    # The parent binds, and every worker makes that one socket listen (uvicorn --workers).
    ends = set()
    for _ in range(30):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        r, w = os.pipe()
        pids = []
        for _ in range(4):
            pid = os.fork()
            if pid == 0:
                os.close(w)
                os.read(r, 1)  # until the parent closes its end
                try:
                    s.listen(16)
                    os._exit(0)
                except OSError as e:
                    os._exit(e.errno)
            pids.append(pid)
        os.close(r), os.close(w)
        ends |= {os.WEXITSTATUS(os.waitpid(pid, 0)[1]) for pid in pids}
        s.close()
    return " ".join(sorted(errno.errorcode.get(e, "listening") for e in ends))

def twice():
    s = server(socket.AF_INET, "127.0.0.1", before=reuse)
    server(socket.AF_INET, "127.0.0.1", s.getsockname()[1], before=reuse)
    return "shared"

def udp():
    a, b = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    reuse(a), reuse(b)
    a.bind(("0.0.0.0", 0))
    b.bind(("0.0.0.0", a.getsockname()[1]))
    b.setsockopt(socket.SOL_SOCKET, 25, b"lo\0")  # SO_BINDTODEVICE
    return "%s %d" % (a.getsockname()[0], b.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT))

def device():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, 25, b"lo\0")
    return "set"

def later():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, 30, 1)  # TCP_FASTOPEN_CONNECT
    return "set"

def fastopen(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c:
        c.sendto(b"ping", socket.MSG_FASTOPEN, (host, port))
        return "ok" if c.recv(64) == b"ping" else "lost"

def fast_own():
    s = server(socket.AF_INET, "127.0.0.1")
    serve(s)
    return fastopen("127.0.0.1", s.getsockname()[1])

def parallel():
    s = server(socket.AF_INET, "127.0.0.1", backlog=1)
    port = s.getsockname()[1]
    got, conns = [], []
    def one():
        try:
            got.append(blocking(socket.AF_INET, "127.0.0.1", port))
        except OSError as e:
            got.append(errno.errorcode[e.errno])
    threads = [threading.Thread(target=one) for _ in range(30)]
    for t in threads:
        t.start()
    for _ in range(30):  # as an event loop connects
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.setblocking(False)
        e = c.connect_ex(("127.0.0.1", port))
        if e not in (0, errno.EINPROGRESS):
            got.append(errno.errorcode[e])
            continue
        conns.append(c)
    serve(s)  # only now does the server accept
    for c in conns:
        select.select([], [c], [], 60)
        e = c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        c.setblocking(True)
        c.sendall(b"ping")
        got.append("ok" if e == 0 and c.recv(64) == b"ping" else errno.errorcode.get(e, "lost"))
    for t in threads:
        t.join()
    return "%d %s" % (len(got), " ".join(sorted(set(got))))

try:
    attempt("fixed", fixed)
    attempt("picked", picked)
    attempt("everywhere", everywhere)
    attempt("both", both)
    attempt("only6", only6)
    attempt("other_address", other_address)
    attempt("search", search)
    attempt("unbound", unbound)
    attempt("outside4", talk, socket.AF_INET, "127.0.0.1", given["outside4"])
    attempt("outside0", talk, socket.AF_INET, "0.0.0.0", given["outside4"])
    attempt("outside6", talk, socket.AF_INET6, "::1", given["outside6"])
    attempt("outside_fast", fastopen, "127.0.0.1", given["outside4"])
    attempt("polled", polled)
    attempt("handed_over", handed_over)
    attempt("share4", share, socket.AF_INET, "127.0.0.1", given["outside4"])
    attempt("share_all", share, socket.AF_INET, "0.0.0.0", given["outside4"])
    attempt("share6", share, socket.AF_INET6, "::1", given["outside6"])
    attempt("shared4", shared_with, "shared4", socket.AF_INET, "127.0.0.1")
    attempt("shared6", shared_with, "shared6", socket.AF_INET6, "::1")
    attempt("beside6", beside, socket.AF_INET, "127.0.0.1", given["outside6"])
    attempt("beside6_all", beside, socket.AF_INET, "0.0.0.0", given["outside6"])
    attempt("beside6_both", beside, socket.AF_INET6, "::", given["outside6"], 0)
    attempt("beside4", beside, socket.AF_INET6, "::1", given["outside4"], 1)
    attempt("beside4_both", beside, socket.AF_INET6, "::", given["outside4"], 0)
    attempt("beside_own", beside_own)
    attempt("workers", workers)
    attempt("twice", twice)
    attempt("udp", udp)
    attempt("device", device)
    attempt("later", later)
    attempt("fast_own", fast_own)
    attempt("parallel", parallel)
finally:
    for pid in children:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    with open("result.json", "w") as f:
        json.dump(res, f)
`

// reusePort is a listener of a program outside the run that is ready to share its port.
func reusePort(network, address string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}); cerr != nil {
			return cerr
		}
		return err
	}}
	return lc.Listen(context.Background(), network, address)
}

// quietListener is a listener outside the run that counts who connects.
type quietListener struct {
	net.Listener
	met chan string
}

func outsideListener(t *testing.T, network, address string) *quietListener {
	t.Helper()
	ln, err := reusePort(network, address)
	if err != nil {
		t.Skipf("no listener on %s: %v", address, err)
	}
	q := &quietListener{Listener: ln, met: make(chan string, 64)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			q.met <- c.RemoteAddr().String()
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return q
}

func (q *quietListener) port() int { return q.Addr().(*net.TCPAddr).Port }

// freePort is a TCP port of 127.0.0.1 nobody has now.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// ownAddress is an address of this machine that is not a loopback one, "" on a machine without a network.
func ownAddress(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	return "192.0.2.1"
}

// allAddresses are the addresses of this machine, the loopback ones too.
func allAddresses(t *testing.T) []string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	all := []string{ownAddress(t)}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			all = append(all, n.IP.String())
		}
	}
	return all
}

// answerOwnServers does what a program outside the run does when the probe asks for it (outside), until stop is closed.
func answerOwnServers(t *testing.T, dir string, stop <-chan struct{}) {
	t.Helper()
	take := func(address string) func(string) string {
		return func(port string) string {
			ln, err := reusePort("tcp", net.JoinHostPort(address, port))
			if err != nil {
				if strings.Contains(err.Error(), "address already in use") {
					return "EADDRINUSE"
				}
				return err.Error()
			}
			t.Cleanup(func() { _ = ln.Close() })
			return "shared"
		}
	}
	answers := map[string]func(string) string{
		"polled":  func(string) string { return strconv.Itoa(freePort(t)) },
		"taken":   take("127.0.0.1"),
		"shared4": take("127.0.0.1"),
		"shared6": take("::1"),
	}
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		for name, answer := range answers {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			tmp := filepath.Join(dir, name+".answer")
			if err := os.WriteFile(tmp, []byte(answer(string(raw))), 0o644); err != nil {
				t.Error(err)
			}
			if err := os.Rename(tmp, filepath.Join(dir, name+".done")); err != nil {
				t.Error(err)
			}
			delete(answers, name)
		}
	}
}

// TestIntegrationOwnServers is net.own_servers on the real kernel (ADR 0206): the servers a program of the run starts are
// up and reached, on a port it names, a port the system picks and all addresses, which become this computer's own; a
// port of a program outside the run is refused, before and after the run had it, and is shared in neither order. Nor does
// the run listen beside such a program, on the same port of ::1 or 127.0.0.1.
func TestIntegrationOwnServers(t *testing.T) {
	python, resolved := pythonFor(t)
	out4, out6 := outsideListener(t, "tcp4", "127.0.0.1:0"), outsideListener(t, "tcp6", "[::1]:0")
	f := newFixture(t, contractFor("ownservers", []string{python}, []string{python, resolved})+"net:\n  own_servers: true\n")
	script := filepath.Join(f.dir, "probe.py")
	if err := os.WriteFile(script, []byte(ownServersProbe), 0o644); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, script)
	given, err := json.Marshal(map[string]any{"free": freePort(t), "outside4": out4.port(), "outside6": out6.port(), "address": ownAddress(t),
		"search": freePort(t), "addresses": allAddresses(t)})
	if err != nil {
		t.Fatal(err)
	}
	stop, answered := make(chan struct{}), make(chan struct{})
	go func() { defer close(answered); answerOwnServers(t, f.out, stop) }()
	_, err = Run(context.Background(), f.rt, []string{python, script, f.out, string(given)}, f.deps(t, nil))
	close(stop)
	<-answered
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(f.out, "result.json"))
	if err != nil {
		t.Fatalf("the probe wrote nothing: %v", err)
	}
	got := map[string]string{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"fixed":         "ok",
		"picked":        "ok",
		"everywhere":    "ok ok",
		"both":          "ok ok ok",
		"only6":         "ok",
		"other_address": "EADDRNOTAVAIL",
		"search":        "found",
		"unbound":       "EACCES",
		"outside4":      "EACCES",
		"outside0":      "EACCES",
		"outside6":      "EACCES",
		"outside_fast":  "EACCES",
		"polled":        "ECONNREFUSED ok",
		"handed_over":   "ok EACCES",
		"share4":        "EADDRINUSE",
		"share_all":     "EADDRINUSE",
		"share6":        "EADDRINUSE",
		"shared4":       "EADDRINUSE",
		"shared6":       "EADDRINUSE",
		"beside6":       "EADDRINUSE",
		"beside6_all":   "EADDRINUSE",
		"beside6_both":  "EADDRINUSE",
		"beside4":       "EADDRINUSE",
		"beside4_both":  "EADDRINUSE",
		"beside_own":    "listening",
		"workers":       "listening",
		"twice":         "EADDRINUSE",
		"udp":           "0.0.0.0 1",
		"device":        "EPERM",
		"later":         "ENOTSUP", // Python's name for EOPNOTSUPP
		"fast_own":      "ok",
		"parallel":      "60 ok",
	} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q", name, got[name], want)
		}
	}
	for _, q := range []*quietListener{out4, out6} {
		select {
		case who := <-q.met:
			t.Errorf("the program outside the run on %s was reached from %s", q.Addr(), who)
		default:
		}
	}
	evs := events(t, runDirs(t, f.root)[0])
	ownServerLines(t, lines(t, evs, record.KindNet), out4.port())
	if !slices.ContainsFunc(lines(t, evs, record.KindRefused), func(l map[string]any) bool {
		return l["target"] == "127.0.0.1:"+strconv.Itoa(out4.port()) && l["what"] == record.WhatOutsidePort
	}) {
		t.Error("no refused line says whose port it was, so the agent is not told")
	}
}

// ownServerLines checks what the record says: a bind to all addresses names what was asked for and what it became, an
// admitted call names the key, a connect nobody took says so without being a refusal, and a refused one says whose port
// it was.
func ownServerLines(t *testing.T, got []map[string]any, outside int) {
	t.Helper()
	has := func(what string, match func(l map[string]any) bool) {
		if !slices.ContainsFunc(got, match) {
			t.Errorf("no line says: %s", what)
		}
	}
	own := func(l map[string]any, op any) bool {
		return l["_rule"] == "own_servers" && l["_verdict"] == string(record.VerdictAllow) && l["op"] == op
	}
	bound := func(l map[string]any, prefix string) bool {
		s, _ := l["bound"].(string)
		return strings.HasPrefix(s, prefix) && s != prefix+"0"
	}
	has("a bind to 0.0.0.0:0 is one to 127.0.0.1", func(l map[string]any) bool {
		return own(l, "bind") && l["dst"] == "0.0.0.0:0" && bound(l, "127.0.0.1:")
	})
	has("a bind to [::]:0 is one to ::1 for a socket of IPv6 alone", func(l map[string]any) bool {
		return own(l, "bind") && l["dst"] == "[::]:0" && bound(l, "[::1]:")
	})
	has("a listen", func(l map[string]any) bool { return own(l, "listen") })
	has("a connect", func(l map[string]any) bool { return own(l, nil) && l["syscall_errno"] == nil })
	has("a connect nobody took", func(l map[string]any) bool {
		return own(l, nil) && l["syscall_errno"] == float64(unix.ECONNREFUSED)
	})
	has("a refused connect to a program outside the run", func(l map[string]any) bool {
		return l["_verdict"] == string(record.VerdictRefused) && l["_rule"] == "unmatched" &&
			l["dst"] == "127.0.0.1:"+strconv.Itoa(outside) && l["what"] == record.WhatOutsidePort
	})
}

func pythonFor(t *testing.T) (python, resolved string) { return toolFor(t, "python3") }

func toolFor(t *testing.T, name string) (tool, resolved string) {
	t.Helper()
	tool, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("no %s: %v", name, err)
	}
	if resolved, err = filepath.EvalSymlinks(tool); err != nil {
		t.Fatal(err)
	}
	return tool, resolved
}

// serverAgain opens a port, closes it and opens it again at once, 200 times, and writes down what failed.
const serverAgain = `import errno, socket, sys
port, failed = int(sys.argv[1]), {}
for _ in range(200):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        call = "bind"
        s.bind(("127.0.0.1", port))
        call = "listen"
        s.listen(4)
    except OSError as e:
        what = call + " " + errno.errorcode[e.errno]
        failed[what] = failed.get(what, 0) + 1
    s.close()
with open(sys.argv[2], "w") as f:
    f.write(str(failed or "none"))
`

// TestIntegrationServerStartsAgainAtOnce: a program that closes its server and starts it again finds the port free, by
// net.own_servers and by an entry of net.listen: Tego holds no copy of the socket once it has answered.
func TestIntegrationServerStartsAgainAtOnce(t *testing.T) {
	python, resolved := pythonFor(t)
	port := strconv.Itoa(freePort(t))
	for name, rules := range map[string]string{"own_servers": "own_servers: true", "listen": `listen: ["tcp://127.0.0.1:` + port + `"]`} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, contractFor("again", []string{python}, []string{python, resolved})+"net:\n  "+rules+"\n")
			script, result := filepath.Join(f.dir, "again.py"), filepath.Join(f.out, "result")
			if err := os.WriteFile(script, []byte(serverAgain), 0o644); err != nil {
				t.Fatal(err)
			}
			agentOwns(t, script)
			if _, err := Run(context.Background(), f.rt, []string{python, script, port, result}, f.deps(t, nil)); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if failed, err := os.ReadFile(result); err != nil || string(failed) != "none" {
				t.Errorf("of 200 starts these failed: %s (%v), want none", failed, err)
			}
		})
	}
}

// TestIntegrationOwnServersOfRealTools: servers as people start them, on their default addresses, answer the run's own
// clients by every name of this computer, and without the key none of them starts.
func TestIntegrationOwnServersOfRealTools(t *testing.T) {
	const module = `import http.client, os, re, subprocess, sys
os.chdir(os.path.dirname(sys.argv[1]))
p = subprocess.Popen([sys.executable, "-u", "-m", "http.server", "0"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
said = []
for line in p.stdout:
    m = re.search(r"port (\d+)", line)
    if not m:
        continue
    for host in ("127.0.0.1", "localhost", "::1"):
        c = http.client.HTTPConnection(host, int(m.group(1)), timeout=30)
        c.request("GET", "/page.txt")
        said.append(c.getresponse().read().decode())
    break
p.kill()
p.wait()
with open(sys.argv[1], "w") as f:
    f.write(" ".join(said))
`
	const node = `const http = require('http'), fs = require('fs');
const said = [];
const server = http.createServer((q, s) => s.end('served'));
server.on('error', e => { fs.writeFileSync(process.argv[2], e.code); process.exit(0); });
server.listen(0, () => {
  const ask = hosts => {
    if (hosts.length === 0) { fs.writeFileSync(process.argv[2], said.join(' ')); process.exit(0); }
    http.get({host: hosts[0], port: server.address().port, agent: false}, r => {
      let body = '';
      r.on('data', d => body += d).on('end', () => { said.push(body); ask(hosts.slice(1)); });
    }).on('error', e => { said.push(e.code); ask(hosts.slice(1)); });
  };
  ask(['127.0.0.1', 'localhost', '::1']);
});
`
	for _, tc := range []struct{ tool, script, want, without string }{
		{tool: "python3", script: module, want: "served served served", without: ""},
		{tool: "node", script: node, want: "served served served", without: "EACCES"},
		{tool: ownHTTPArg, want: "served", without: ""},
	} {
		for _, key := range []bool{true, false} {
			t.Run(tc.tool+" "+strconv.FormatBool(key), func(t *testing.T) {
				var argv, allow []string
				if tc.tool == ownHTTPArg {
					argv = []string{os.Args[0], ownHTTPArg}
					allow = argv[:1]
				} else {
					tool, resolved := toolFor(t, tc.tool)
					argv, allow = []string{tool}, []string{tool, resolved}
				}
				f := newFixture(t, contractFor("realserver", argv[:1], allow)+"net:\n  own_servers: "+strconv.FormatBool(key)+"\n")
				if tc.script != "" {
					script := filepath.Join(f.dir, "server.script")
					for name, text := range map[string]string{script: tc.script, filepath.Join(f.out, "page.txt"): "served"} {
						if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
							t.Fatal(err)
						}
						agentOwns(t, name)
					}
					argv = append(argv, script)
				}
				result := filepath.Join(f.out, "result")
				if _, err := Run(context.Background(), f.rt, append(argv, result), f.deps(t, nil)); err != nil {
					t.Fatalf("Run: %v", err)
				}
				want := tc.want
				if !key {
					want = tc.without
				}
				raw, err := os.ReadFile(result)
				if string(raw) != want || key && err != nil {
					t.Errorf("the client got %q (%v), want %q", raw, err, want)
				}
			})
		}
	}
}

// TestIntegrationOwnServersOfNpm: npm run dev, while a program of the person holds the port its script asks for first. The
// script takes the next free one, as it does outside a run, and the agent reads the page from the address the script
// prints. Without the key no server starts.
func TestIntegrationOwnServersOfNpm(t *testing.T) {
	const dev = `const http = require('http');
const server = http.createServer((q, s) => { s.end('served'); if (q.url === '/stop') server.close(); });
server.on('error', e => {
  if (e.code === 'EADDRINUSE') server.listen(++port);
  else console.log('failed ' + e.code + '.');
});
server.on('listening', () => console.log('Local: http://localhost:' + server.address().port + '/'));
server.listen(port);
`
	const client = `const { spawn } = require('child_process'), http = require('http'), fs = require('fs');
const dev = spawn('npm', ['run', 'dev'], { cwd: __dirname, stdio: ['ignore', 'pipe', 'inherit'] });
const get = (url, then) => http.get({ host: url.hostname, port: url.port, path: url.pathname, agent: false }, r => {
  let body = '';
  r.on('data', d => body += d).on('end', () => then(body));
}).on('error', e => then(e.code));
let said = '', result = '';
dev.stdout.on('data', d => {
  said += d;
  const up = said.match(/Local: (\S+)\n/), failed = said.match(/failed (\w+)\./);
  if (failed) result = failed[1];
  if (!up || result !== '') return;
  const url = new URL(up[1]);
  result = url.port;
  get(url, body => { result += ' ' + body; get(new URL('/stop', url), () => {}); });
});
dev.on('close', () => fs.writeFileSync(process.argv[2], result));
`
	var allow []string
	for _, name := range []string{"node", "npm", "sh", "env"} {
		tool, resolved := toolFor(t, name)
		allow = append(allow, tool, resolved)
	}
	for _, key := range []bool{true, false} {
		t.Run(strconv.FormatBool(key), func(t *testing.T) {
			theirs := outsideListener(t, "tcp4", "127.0.0.1:0")
			f := newFixture(t, contractFor("npmdev", allow[:1], allow)+"net:\n  own_servers: "+strconv.FormatBool(key)+"\n")
			for name, text := range map[string]string{
				"package.json": `{"name": "site", "private": true, "scripts": {"dev": "node dev.js"}}`,
				"dev.js":       "let port = " + strconv.Itoa(theirs.port()) + ";\n" + dev,
				"client.js":    client,
			} {
				if err := os.WriteFile(filepath.Join(f.dir, name), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
				agentOwns(t, filepath.Join(f.dir, name))
			}
			result := filepath.Join(f.out, "result")
			argv := []string{allow[0], filepath.Join(f.dir, "client.js"), result}
			if _, err := Run(context.Background(), f.rt, argv, f.deps(t, nil)); err != nil {
				t.Fatalf("Run: %v", err)
			}
			raw, err := os.ReadFile(result)
			if err != nil {
				t.Fatal(err)
			}
			port, body, _ := strings.Cut(string(raw), " ")
			if key && (port == strconv.Itoa(theirs.port()) || body != "served") || !key && string(raw) != "EACCES" {
				t.Errorf("npm run dev gave %q; the person's program has port %d", raw, theirs.port())
			}
			select {
			case who := <-theirs.met:
				t.Errorf("the person's program was reached from %s", who)
			default:
			}
		})
	}
}

// TestIntegrationOwnServersOfAnotherRun: a run with the key does not reach the server of another run with the key.
func TestIntegrationOwnServersOfAnotherRun(t *testing.T) {
	python, resolved := pythonFor(t)
	const serve = `import os, socket, sys, time
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(4)
with open(sys.argv[1] + "/port.tmp", "w") as f:
    f.write(str(s.getsockname()[1]))
os.rename(sys.argv[1] + "/port.tmp", sys.argv[1] + "/port")
while not os.path.exists(sys.argv[1] + "/stop"):
    time.sleep(0.01)
`
	const reach = `import socket, sys
c = socket.socket()
e = c.connect_ex(("127.0.0.1", int(sys.argv[2])))
open(sys.argv[1] + "/errno", "w").write(str(e))
`
	start := func(name, source string, args ...string) (*fixture, chan error) {
		f := newFixture(t, contractFor(name, []string{python}, []string{python, resolved})+"net:\n  own_servers: true\n")
		script := filepath.Join(f.dir, name+".py")
		if err := os.WriteFile(script, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, script)
		ended := make(chan error, 1)
		go func() {
			_, err := Run(context.Background(), f.rt, append([]string{python, script, f.out}, args...), f.deps(t, nil))
			ended <- err
		}()
		return f, ended
	}
	first, firstEnded := start("serve", serve)
	var port string
	testutil.Eventually(t, func() bool {
		raw, err := os.ReadFile(filepath.Join(first.out, "port"))
		port = string(raw)
		return err == nil
	}, "the first run's server is up")
	second, secondEnded := start("reach", reach, port)
	if err := <-secondEnded; err != nil {
		t.Errorf("the second run: %v", err)
	}
	if err := os.WriteFile(filepath.Join(first.out, "stop"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := <-firstEnded; err != nil {
		t.Errorf("the first run: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(second.out, "errno"))
	if err != nil || string(raw) != strconv.Itoa(int(unix.EACCES)) {
		t.Errorf("the second run's connect to the first one's server: errno %q (%v), want EACCES", raw, err)
	}
}
