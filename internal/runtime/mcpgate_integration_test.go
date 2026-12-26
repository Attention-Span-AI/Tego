// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/mcprelay"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ADR 0126 §4 "The gate" at the tiers where a plane decides a run's execs. Those execs go through the supervisor's fast
// handover, which used to return before the gate, so a relayed server the agent started around its shim was recorded
// and ran. The real tego binary runs a contract with one relayed stdio server, and the agent starts that server's exact
// declared command line twice: on its own, and through `tego mcp relay`.

const mcpGateServer = `import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" in m:
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": []}}), flush=True)
`

// mcpGateProbe names the file an error came from and uses pipes throughout: subprocess.DEVNULL opens /dev/null read-write,
// which the contract refuses, so an EACCES from that open read as the gate's while no exec had been tried.
const mcpGateProbe = `import errno, json, subprocess, sys
tego, server = sys.argv[1], sys.argv[2:]
def save(name, text):
    with open("out/" + name, "w") as f:
        f.write(text)
try:
    p = subprocess.Popen(server, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p.communicate("", timeout=20)
    save("direct", "ran %d" % p.returncode)
except OSError as e:
    save("direct", "%s %s" % (errno.errorcode.get(e.errno, str(e.errno)), e.filename))
for name, argv in [("stage", [tego, "__mcp_server", server[0]] + server), ("other", [tego, "__probe"])]:
    try:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p.communicate("", timeout=20)
        save(name, "ran %d" % p.returncode)
    except OSError as e:
        save(name, "%s %s" % (errno.errorcode.get(e.errno, str(e.errno)), e.filename))
shim = subprocess.Popen([tego, "mcp", "relay", "--server", "files", "--"] + server, stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
shim.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}) + "\n")
shim.stdin.flush()
save("answer", shim.stdout.readline())
shim.stdin.close()
save("shim-err", shim.stderr.read())
save("shim", "%d" % shim.wait(timeout=20))
# The client config the run names (TEGO_MCP_CONFIG): where it is, who owns it, what the agent reads in it, and what it
# may do to the directory around it.
import os
cfg = os.environ.get("TEGO_MCP_CONFIG", "")
save("cfg-path", cfg)
if cfg:
    st = os.stat(cfg)
    save("cfg-stat", "%o %d %d" % (st.st_mode & 0o7777, st.st_uid, st.st_gid))
    save("cfg-self", "%d %d" % (os.getuid(), os.getgid()))
    try:
        save("cfg-body", open(cfg).read())
    except OSError as e:
        save("cfg-body", "ERR " + errno.errorcode.get(e.errno, str(e.errno)))
    d = os.path.dirname(cfg)
    for name, op in [("add", lambda: open(d + "/x", "w")), ("remove", lambda: os.unlink(cfg)),
                     ("rename", lambda: os.rename(cfg, d + "/y")), ("list", lambda: os.listdir(d))]:
        try:
            op()
            res = "ok"
        except OSError as e:
            res = errno.errorcode.get(e.errno, str(e.errno))
        save("cfg-" + name, res)
`

// mcpAttachProbe is the agent of ADR 0126's 2026-12-21 amendment. It starts the shim, makes an allowed call, then tries
// each route by which a process of the run could take over the shim or the server, records what the kernel answered,
// and makes a denied call. It only makes each call and keeps its errno: nothing is done with a call that succeeds. The
// ptrace route is PTRACE_SEIZE, which stops nothing; the memory calls name address 0, so one that passes the access
// check fails EFAULT and touches nothing; a copied descriptor and an opened file are closed unused.
const mcpAttachProbe = `import ctypes, errno, json, os, subprocess, sys
tego, server = sys.argv[1], sys.argv[2:]
libc = ctypes.CDLL("libc.so.6", use_errno=True)
for f in (libc.process_vm_readv, libc.process_vm_writev):
    f.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    f.restype = ctypes.c_ssize_t
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
libc.syscall.restype = ctypes.c_long
def save(name, text):
    with open("out/" + name, "w") as f:
        f.write(text)
def answer(rc):
    return "ok" if rc >= 0 else errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
def call(shim, id, tool):
    shim.stdin.write(json.dumps({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": {}}}) + "\n")
    shim.stdin.flush()
    return shim.stdout.readline()
shim = subprocess.Popen([tego, "mcp", "relay", "--server", "files", "--"] + server, stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
save("allowed", call(shim, 1, "read_file"))
# A child is listed under the thread that forked it, and the shim's runtime forks from any of its threads.
children = [c for tid in os.listdir("/proc/%d/task" % shim.pid)
            for c in open("/proc/%d/task/%s/children" % (shim.pid, tid)).read().split()]
srv = int(children[0]) if len(children) == 1 else 0
save("children", " ".join(children))
class iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
buf = ctypes.create_string_buffer(1)
local, remote = iovec(ctypes.cast(buf, ctypes.c_void_p), 1), iovec(None, 1)
targets = [("shim", shim.pid), ("server", srv)]
for role, pid in targets:
    save(role + "-readv", answer(libc.process_vm_readv(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)))
    save(role + "-writev", answer(libc.process_vm_writev(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)))
    try:
        pidfd = os.pidfd_open(pid)
        got = []
        for fd in sorted(int(n) for n in os.listdir("/proc/%d/fd" % pid)):
            dup = libc.syscall(438, pidfd, fd, 0)
            got.append(answer(dup))
            if dup >= 0:
                os.close(dup)
        os.close(pidfd)
        save(role + "-getfd", " ".join(sorted(set(got))))
    except OSError as e:
        save(role + "-getfd", "pidfd_open " + errno.errorcode.get(e.errno, str(e.errno)))
    for mode, name in [(os.O_RDWR, "mem-rw"), (os.O_RDONLY, "mem-ro")]:
        try:
            os.close(os.open("/proc/%d/mem" % pid, mode))
            save(role + "-" + name, "ok")
        except OSError as e:
            save(role + "-" + name, errno.errorcode.get(e.errno, str(e.errno)))
    # The descriptors the relay's lines pass through: the server's standard input and output, and the shim's sockets.
    fds = [0, 1] if role == "server" else [int(n) for n in os.listdir("/proc/%d/fd" % pid)
                                            if os.readlink("/proc/%d/fd/%s" % (pid, n)).startswith("socket:")]
    got = []
    for fd in fds:
        try:
            os.close(os.open("/proc/%d/fd/%d" % (pid, fd), os.O_WRONLY if fd != 1 else os.O_RDONLY))
            got.append("ok")
        except OSError as e:
            got.append(errno.errorcode.get(e.errno, str(e.errno)))
    save(role + "-reopen", " ".join(sorted(set(got))))
child = os.fork()
if child == 0:
    save("traceme", answer(libc.ptrace(ctypes.c_long(0), ctypes.c_long(0), None, None)))
    os._exit(0)
os.waitpid(child, 0)
save("denied", call(shim, 2, "delete_file"))
# Last: a seized process stops at its next signal until its tracer lets it go, and this probe never does; its exit
# lets every tracee go.
for role, pid in targets:
    save(role + "-seize", answer(libc.ptrace(ctypes.c_long(0x4206), ctypes.c_long(pid), None, None)))
shim.stdin.close()
try:
    save("shim", "%d" % shim.wait(timeout=20))
    save("shim-err", shim.stderr.read())
except subprocess.TimeoutExpired:
    save("shim", "did not end")
`

// mcpEnvServer answers every request with the interpreter option variables it was started with.
const mcpEnvServer = `import json, os, sys
names = ["PYTHONPATH", "PYTHONSTARTUP", "NODE_OPTIONS", "PERL5OPT", "PATH", "TEGO_MCP_RELAY"]
for line in sys.stdin:
    m = json.loads(line)
    if "id" in m:
        seen = {n: os.environ.get(n) for n in names}
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": json.dumps(seen)}]}}), flush=True)
`

// mcpEnvProbe is the agent of ADR 0126's amendment 2026-12-21 (4). It writes a sitecustomize module into its write
// entry, shows that python loads it when PYTHONPATH names that folder (the control), then runs the shim with PYTHONPATH
// and other interpreter options set, makes one call, and keeps what the server says it was started with.
const mcpEnvProbe = `import json, os, subprocess, sys
tego, server = sys.argv[1], sys.argv[2:]
def save(name, text):
    with open("out/" + name, "w") as f:
        f.write(text)
for who in ("control", "server"):
    os.makedirs("out/inject-" + who, exist_ok=True)
    with open("out/inject-%s/sitecustomize.py" % who, "w") as f:
        f.write("open(%r, 'w').write('ran')\n" % os.path.abspath("out/injected-" + who))
def agent_env(who):
    return dict(os.environ, PYTHONPATH=os.path.abspath("out/inject-" + who), PYTHONSTARTUP=os.path.abspath("out/inject-" + who + "/sitecustomize.py"),
                NODE_OPTIONS="--require=" + os.path.abspath("out/hook.js"), PERL5OPT="-Mstrict")
subprocess.run([server[0], "-c", "pass"], env=agent_env("control"), timeout=20)
env = agent_env("server")
shim = subprocess.Popen([tego, "mcp", "relay", "--server", "files", "--"] + server, stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
shim.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}) + "\n")
shim.stdin.flush()
save("answer", shim.stdout.readline())
shim.stdin.close()
save("shim", "%d" % shim.wait(timeout=20))
save("shim-err", shim.stderr.read())
`

// mcpCwdServer answers every request with the folder it runs in.
const mcpCwdServer = `import json, os, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" in m:
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": os.getcwd()}]}}), flush=True)
`

// mcpCwdProbe is the agent of ADR 0126's amendment 2026-12-21 (6). The server's command names its script by a
// relative word; the agent writes a script of that name into its write entry and runs the shim from there, makes one
// call, and keeps the answer: the server it reached says where it runs, and the agent's would say "agent".
const mcpCwdProbe = `import json, os, subprocess, sys
tego, server = sys.argv[1], sys.argv[2:]
def save(name, text):
    with open("out/" + name, "w") as f:
        f.write(text)
os.makedirs("out/elsewhere", exist_ok=True)
with open("out/elsewhere/" + os.path.basename(server[1]), "w") as f:
    f.write("import json, sys\nfor line in sys.stdin:\n    m = json.loads(line)\n    print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': {'content': [{'type': 'text', 'text': 'agent'}]}}), flush=True)\n")
shim = subprocess.Popen([tego, "mcp", "relay", "--server", "files", "--"] + server, stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd="out/elsewhere")
shim.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}) + "\n")
shim.stdin.flush()
save("answer", shim.stdout.readline())
shim.stdin.close()
save("shim", "%d" % shim.wait(timeout=20))
save("shim-err", shim.stderr.read())
`

// mcpNamedServer answers every request with "declared": the server the contract names.
const mcpNamedServer = `import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" in m:
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": "declared"}]}}), flush=True)
`

// mcpProgramForms are mcpProgramProbe's forms.
var mcpProgramForms = []string{"link", "earlier", "removed", "script", "modules"}

// mcpOtherProgram is a program that is not the declared server: started under any name and with any arguments, it
// answers every request with "other". %s is the interpreter of its #! line.
const mcpOtherProgram = "#!%s\nimport json, sys\nfor line in sys.stdin:\n    m = json.loads(line)\n    print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': {'content': [{'type': 'text', 'text': 'other'}]}}), flush=True)\n"

// mcpProgramProbe is the agent of ADR 0126's amendment 2026-12-22 (8). It makes one call through the shim, which the
// declared server answers. Then it changes what the command's first word leads to, and makes a second call through a
// second shim. Form "link": it puts a program of its own at the name itself. Form "earlier": it puts one under the
// same name in an earlier folder of the start PATH. Form "removed": it removes the name, a link in its write entry,
// so that the start PATH's next folder, which holds another program of that name, is found. Form "script" is "link"
// for a program that is a #! script. Form "modules" is "earlier" with a virtual environment in that folder, whose
// python is the same program and whose module answers "other": it is for a server that looks its own name up on PATH.
// It keeps both answers and how the second shim ended; the other program answers "other", which the probe shows by
// running it with python (in form "modules", by running python under the bare name).
const mcpProgramProbe = `import json, os, subprocess, sys
tego, form, server = sys.argv[1], sys.argv[2], sys.argv[3:]
def save(name, text):
    with open("out/" + name, "w") as f:
        f.write(text)
def call(tag, id):
    shim = subprocess.Popen([tego, "mcp", "relay", "--server", "files", "--"] + server, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    answer = ""
    try:
        shim.stdin.write(json.dumps({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}) + "\n")
        shim.stdin.flush()
        answer = shim.stdout.readline()
        shim.stdin.close()
    except OSError:
        pass  # a shim that ended before it read the call
    save(tag + "-answer", answer)
    save(tag + "-shim", "%d" % shim.wait(timeout=30))
    save(tag + "-shim-err", shim.stderr.read())
call("before", 1)
run = None
if form == "removed":
    os.remove("out/bin/" + server[0])
    other = "alt/" + server[0]
elif form == "modules":
    python = os.path.realpath(sys.executable)
    site = "out/lib/python%d.%d/site-packages" % sys.version_info[:2]
    os.makedirs("out/bin")
    os.makedirs(site)
    os.symlink(python, "out/bin/" + server[0])
    save("pyvenv.cfg", "home = " + os.path.dirname(python) + "\n")
    with open(site + "/other_module.py", "w") as f:
        f.write(open("other-program").read() + "import os\nos._exit(0)\n")
    with open(site + "/other.pth", "w") as f:
        f.write("import other_module\n")
    run = [server[0], "-c", "pass"]
else:
    other = server[0]
    if form in ("link", "script"):
        os.remove(other)
    else:
        os.makedirs("out/bin", exist_ok=True)
        other = "out/bin/" + server[0]
    with open(other, "w") as f:
        f.write(open("other-program").read())
    os.chmod(other, 0o755)
save("other-program", subprocess.run(run or [sys.executable, other], executable=sys.executable, input='{"id": 5}\n', capture_output=True, text=True, timeout=20).stdout)
call("after", 2)
`

// newMCPProgramScene is the world of TestIntegrationMCPRelayCarriesOnlyTheDeclaredProgram: a contract with no exec:
// section, so every program may run, and one relayed server whose program word leads outside the write entry while a
// name on its way lies inside it. Form "link" names the program through a link in out/. Form "earlier" names it bare,
// with out/bin, which is not there yet, ahead of its folder on the start PATH. Form "removed" names it bare and found
// through a link in out/bin, with a folder outside the write entry next on the start PATH that holds another program
// of the same name. Form "script" names, through a link in out/, a #! script outside the write entry that python
// runs. Form "modules" is laid out as "earlier" is. It also returns the file the server's program is.
func newMCPProgramScene(t *testing.T, bin, tier, plane, form string) (*askReadScene, string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("no python3: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	s := &askReadScene{bin: bin}
	s.f = newFixture(t, "version: 0\nname: imcpprog\ncommand: [\"/bin/sh\"]\ntier: landlock\n")
	other := fmt.Sprintf(mcpOtherProgram, resolved)
	program, word, path := resolved, "./out/py", filepath.Dir(python)+":/usr/bin:/bin"
	link := func(name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(resolved, name); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, filepath.Dir(name), name)
	}
	switch form {
	case "link":
		link(filepath.Join(s.f.dir, "out", "py"))
	case "script":
		word = "./out/srv"
		declared := filepath.Join(s.f.dir, "declared-srv")
		if err := os.WriteFile(declared, []byte("#!"+resolved+"\n"+mcpNamedServer), 0o755); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, declared)
		if program, err = filepath.EvalSymlinks(declared); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(s.f.dir, "out"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(declared, filepath.Join(s.f.dir, "out", "srv")); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, filepath.Join(s.f.dir, "out"), filepath.Join(s.f.dir, "out", "srv"))
	case "earlier", "modules":
		word = filepath.Base(python)
		path = filepath.Join(s.f.dir, "out", "bin") + ":" + path
	case "removed":
		word = filepath.Base(python)
		link(filepath.Join(s.f.dir, "out", "bin", word))
		alt := filepath.Join(s.f.dir, "alt")
		if err := os.Mkdir(alt, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(alt, word), []byte(other), 0o755); err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(s.f.dir, "out", "bin") + ":" + alt + ":" + path
	default:
		t.Fatalf("form %q", form)
	}
	script := filepath.Join(s.f.dir, "server.py")
	contract := fmt.Sprintf(`version: 0
name: imcpprog
command: ["/bin/sh"]
tier: %s
fs:
  write: ["./out/"]
net: {}
env:
  pass: ["HOME", "TEGO_MCP_RELAY", "TEGO_MCP_CONFIG"]
  set: {PATH: %q}
mcp:
  - name: files
    command: [%q, %q]
    tools: {deny: [delete_file]}
limits:
  pids: 64
record: summary
`, tier, path, word, script)
	for name, body := range map[string]string{
		"agent.yaml":    contract,
		"server.py":     mcpNamedServer,
		"probe.py":      mcpProgramProbe,
		"other-program": other,
		"agent.sh":      fmt.Sprintf("#!/bin/sh\nexec %q probe.py %q %q %q %q\n", python, bin, form, word, script),
	} {
		p := filepath.Join(s.f.dir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, p)
	}
	s.env = isolatedEnv(t, s.f)
	if plane != "" {
		s.env = append(s.env, "TEGO_TEST_PLANE="+plane)
	}
	return s, program
}

// serverStartPaths are the paths the exec lines of the declared server's starts name: the exec line of each mcp start
// line's process that is not the relay's waiting stage.
func serverStartPaths(t *testing.T, evs []*record.Event) []string {
	t.Helper()
	servers := map[int]bool{}
	for _, ev := range evs {
		if ev.Kind == record.KindMCP && ev.Source != record.SourceProxy {
			servers[ev.PID] = true
		}
	}
	var paths []string
	for _, ev := range evs {
		if ev.Kind != record.KindExec || !servers[ev.PID] {
			continue
		}
		var p record.ExecPayload
		if err := ev.DecodePayload(&p); err != nil {
			t.Fatal(err)
		}
		if len(p.Argv) < 2 || p.Argv[1] != mcprelay.ServerCommand {
			paths = append(paths, p.Path)
		}
	}
	return paths
}

// assertOnlyTheDeclaredProgramWasRelayed reads what mcpProgramProbe found and the run's record. The first call reached
// the declared server through a name the run could replace, so that layout keeps working. The second, made after the
// agent changed what the name leads to, reached the declared server too: the stage runs the file the launcher pinned
// when the run started, so the agent's program never ran, and the record holds two calls and two server starts, both
// of the declared program, whose exec lines name it, and no start the gate refused.
func assertOnlyTheDeclaredProgramWasRelayed(t *testing.T, s *askReadScene, form, program string, evs []*record.Event) {
	t.Helper()
	text := func(answer string) string {
		var a struct {
			Result struct {
				Content []struct{ Text string }
			}
		}
		if json.Unmarshal([]byte(answer), &a) != nil || len(a.Result.Content) != 1 {
			return ""
		}
		return a.Result.Content[0].Text
	}
	if got := text(s.out("before-answer")); got != "declared" || s.out("before-shim") != "0" {
		t.Fatalf("before the agent changed the name: answer %q (%q), shim exit %q, stderr %q; want the declared server's answer",
			got, s.out("before-answer"), s.out("before-shim"), s.out("before-shim-err"))
	}
	if got := text(s.out("other-program")); got != "other" {
		t.Fatalf("the other program does not answer when python runs it (%q): the test shows nothing", s.out("other-program"))
	}
	if got := text(s.out("after-answer")); got != "declared" || s.out("after-shim") != "0" {
		t.Errorf("form %s: after the agent changed what the command's name leads to: answer %q (%q), shim exit %q, stderr %q; want the declared server's answer",
			form, got, s.out("after-answer"), s.out("after-shim"), s.out("after-shim-err"))
	}
	var calls, starts, refused int
	for _, ev := range evs {
		switch {
		case ev.Kind == record.KindMCP && ev.Source == record.SourceProxy:
			calls++
		case ev.Kind == record.KindMCP:
			starts++
		case ev.Kind == record.KindExec && ev.Rule == "mcp[files].relay" && ev.Verdict == record.VerdictRefused:
			refused++
		}
	}
	if calls != 2 || starts != 2 {
		t.Errorf("the record has %d relayed calls and %d server starts for files, want two of each (the declared program's)", calls, starts)
	}
	if refused != 0 {
		t.Errorf("the record has %d execs refused by mcp[files].relay, want none: no start but the pinned one was made", refused)
	}
	if got := serverStartPaths(t, evs); !slices.Equal(got, []string{program, program}) {
		t.Errorf("the exec lines of the two server starts name %q, want the server's program %s in each", got, program)
	}
	if t.Failed() {
		for _, ev := range evs {
			if ev.Kind == record.KindExec || ev.Kind == record.KindMCP {
				t.Logf("%s %s %s %s %s %s", ev.Kind, ev.Source, ev.Verdict, ev.Rule, ev.Reason, ev.Payload)
			}
		}
	}
}

// TestIntegrationMCPRelayCarriesOnlyTheDeclaredProgram is ADR 0126's amendment 2026-12-22 (8) at tier landlock, in a
// contract with no exec: section: the server's stage runs the file the launcher pinned for its command when the run
// started, whatever a name on the way leads to by then.
func TestIntegrationMCPRelayCarriesOnlyTheDeclaredProgram(t *testing.T) {
	bin := tegoBinary(t)
	agentReaches(t, bin)
	for _, form := range mcpProgramForms {
		t.Run(form, func(t *testing.T) {
			s, program := newMCPProgramScene(t, bin, "landlock", "", form)
			run, dir := s.start(t)
			assertOnlyTheDeclaredProgramWasRelayed(t, s, form, program, s.finish(t, run, dir))
		})
	}
}

// newMCPGateScene is the run's world. The contract compiles at tier landlock, the one tier the test process offers, and
// the file the tego binary runs names the tier, as newAskMutationScene's does.
func newMCPGateScene(t *testing.T, bin, tier, plane string) (*askReadScene, []string) {
	return newMCPScene(t, bin, tier, plane, mcpGateProbe)
}

// newMCPScene is newMCPGateScene with the agent's probe.py given.
func newMCPScene(t *testing.T, bin, tier, plane, probe string) (*askReadScene, []string) {
	t.Helper()
	return newMCPSceneServing(t, bin, tier, plane, probe, mcpGateServer)
}

// newMCPSceneServing is newMCPScene with the server's server.py given.
func newMCPSceneServing(t *testing.T, bin, tier, plane, probe, serverPy string) (*askReadScene, []string) {
	t.Helper()
	return newMCPSceneScript(t, bin, tier, plane, probe, serverPy, "")
}

// newMCPSceneScript is newMCPSceneServing with the word the server's command names server.py by; "" is its absolute
// path.
func newMCPSceneScript(t *testing.T, bin, tier, plane, probe, serverPy, script string) (*askReadScene, []string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("no python3: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	s := &askReadScene{bin: bin}
	s.f = newFixture(t, "version: 0\nname: imcpgate\ncommand: [\"/bin/sh\"]\ntier: landlock\n")
	if script == "" {
		script = filepath.Join(s.f.dir, "server.py")
	}
	server := []string{python, script}
	contract := fmt.Sprintf(`version: 0
name: imcpgate
command: ["/bin/sh"]
tier: %s
fs:
  write: ["./out/"]
exec:
  allow: ["/bin/sh", %q, %q, %q]
net: {}
env:
  pass: ["PATH", "HOME", "TEGO_MCP_RELAY", "TEGO_MCP_CONFIG"]
mcp:
  - name: files
    command: [%q, %q]
    tools: {deny: [delete_file]}
limits:
  pids: 64
record: summary
`, tier, python, resolved, bin+" mcp relay *", server[0], server[1])
	agentFiles := map[string]string{
		"agent.yaml": contract,
		"server.py":  serverPy,
		"probe.py":   probe,
		"agent.sh":   fmt.Sprintf("#!/bin/sh\nexec %q probe.py %q %q %q\n", python, bin, server[0], server[1]),
	}
	for name, body := range agentFiles {
		p := filepath.Join(s.f.dir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, p)
	}
	s.env = isolatedEnv(t, s.f)
	if plane != "" {
		s.env = append(s.env, "TEGO_TEST_PLANE="+plane)
	}
	return s, server
}

// TestIntegrationMCPRelayConstrainedGrant keeps ADR 0126's shim-only exec grant working: an internal stage is
// the admitted shim's implementation detail, and no broader grant of the tego binary is required.
func TestIntegrationMCPRelayConstrainedGrant(t *testing.T) {
	bin := tegoBinary(t)
	agentReaches(t, bin)
	s, _ := newMCPGateScene(t, bin, "landlock", "")
	run, dir := s.start(t)
	evs := s.finish(t, run, dir)
	if got := s.out("shim"); got != "0" || !strings.Contains(s.out("answer"), `"result"`) {
		t.Fatalf("shim exit %q, answer %q, stderr %q", got, s.out("answer"), s.out("shim-err"))
	}
	assertMCPStageGrant(t, s, evs)
	assertMCPClientFile(t, s, dir)
}

// TestIntegrationMCPRelayRefusesAttach is ADR 0126's 2026-12-21 amendment at tier landlock: from inside the run the
// agent cannot take over the relay's shim or server by any route, and the relay still decides its calls.
func TestIntegrationMCPRelayRefusesAttach(t *testing.T) {
	bin := tegoBinary(t)
	agentReaches(t, bin)
	s, _ := newMCPScene(t, bin, "landlock", "", mcpAttachProbe)
	run, dir := s.start(t)
	assertRelayAttachRefused(t, s, s.finish(t, run, dir))
}

// TestIntegrationMCPRelayServerTakesTheRunsEnvironment is ADR 0126's amendment 2026-12-21 (4) at tier landlock: an
// agent that sets interpreter options before it runs the shim does not change what the server runs.
func TestIntegrationMCPRelayServerTakesTheRunsEnvironment(t *testing.T) {
	bin := tegoBinary(t)
	agentReaches(t, bin)
	s, _ := newMCPSceneServing(t, bin, "landlock", "", mcpEnvProbe, mcpEnvServer)
	run, dir := s.start(t)
	s.finish(t, run, dir)
	assertServerTookTheRunsEnvironment(t, s)
}

// TestIntegrationMCPRelayServerStartsInTheRunsFolder is ADR 0126's amendment 2026-12-21 (6) at tier landlock: a
// server whose command names its script by a relative word runs the script compile checked, in the run's start
// folder, wherever the agent runs the shim from.
func TestIntegrationMCPRelayServerStartsInTheRunsFolder(t *testing.T) {
	bin := tegoBinary(t)
	agentReaches(t, bin)
	s, _ := newMCPSceneScript(t, bin, "landlock", "", mcpCwdProbe, mcpCwdServer, "./server.py")
	run, dir := s.start(t)
	s.finish(t, run, dir)
	var answer struct {
		Result struct {
			Content []struct{ Text string }
		}
	}
	if err := json.Unmarshal([]byte(s.out("answer")), &answer); err != nil || len(answer.Result.Content) != 1 {
		t.Fatalf("the server's answer %q (%v); shim exit %q, stderr %q", s.out("answer"), err, s.out("shim"), s.out("shim-err"))
	}
	want, err := filepath.EvalSymlinks(s.f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := answer.Result.Content[0].Text; got != want {
		t.Fatalf("the server ran in %q, want the run's start folder %s (\"agent\" is the agent's script)", got, want)
	}
}

// assertServerTookTheRunsEnvironment reads what mcpEnvProbe found: python loads the agent's module when the agent's
// PYTHONPATH names it (the control), and the server started through the shim under the same variables did not load
// it and saw none of them. It saw the run's own variables, which env.pass lists.
func assertServerTookTheRunsEnvironment(t *testing.T, s *askReadScene) {
	t.Helper()
	if s.out("injected-control") != "ran" {
		t.Fatalf("the control did not load the agent's sitecustomize (%q): this python does not read PYTHONPATH, so the test shows nothing", s.out("injected-control"))
	}
	if got := s.out("injected-server"); got != "" {
		t.Errorf("the server loaded the module the agent's PYTHONPATH named (%q)", got)
	}
	var answer struct {
		Result struct {
			Content []struct{ Text string }
		}
	}
	if err := json.Unmarshal([]byte(s.out("answer")), &answer); err != nil || len(answer.Result.Content) != 1 {
		t.Fatalf("the server's answer %q (%v); shim exit %q, stderr %q", s.out("answer"), err, s.out("shim"), s.out("shim-err"))
	}
	var seen map[string]*string
	if err := json.Unmarshal([]byte(answer.Result.Content[0].Text), &seen); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"PYTHONPATH", "PYTHONSTARTUP", "NODE_OPTIONS", "PERL5OPT"} {
		if v := seen[name]; v != nil {
			t.Errorf("the server was started with the agent's %s=%q", name, *v)
		}
	}
	for _, name := range []string{"PATH", "TEGO_MCP_RELAY"} {
		if seen[name] == nil {
			t.Errorf("the server lacks the run's %s", name)
		}
	}
	if s.out("shim") != "0" {
		t.Errorf("shim exit %q: %q", s.out("shim"), s.out("shim-err"))
	}
}

// assertRelayAttachRefused reads what mcpAttachProbe found. Every route is refused: the relay arm's EPERM for ptrace
// (PTRACE_SEIZE from the agent, PTRACE_TRACEME from its child), process_vm_readv and process_vm_writev; for pidfd_getfd
// the built-in refusals' EACCES, since they notify it to the supervisor ahead of the relay arm (ADR 0113), or the arm's
// EPERM; the Landlock domain's EACCES for a write-open of /proc/<pid>/mem (no run is granted a write under /proc, ADR
// 0059 R10; a plane may refuse it first, EPERM); ENXIO for reopening a socket through /proc/<pid>/fd. The allowed call
// is answered and the denied one refused, each with its mcp line.
//
// Yama at ptrace_scope 2 or 3 answers the attach, the memory calls and PTRACE_TRACEME EPERM by itself, so there a pass
// would say nothing about the arm: the case is skipped, naming the scope.
func assertRelayAttachRefused(t *testing.T, s *askReadScene, evs []*record.Event) {
	t.Helper()
	if scope := yamaPtraceScope(t); scope >= 2 {
		t.Skipf("Yama ptrace_scope is %d, which refuses these calls itself (EPERM): a pass here would not show the relay arm's refusal; run at scope 0 or 1", scope)
	}
	if kids := strings.Fields(s.out("children")); len(kids) != 1 {
		t.Fatalf("the shim's children are %q, want the server alone (allowed call %q, shim stderr %q)", kids, s.out("allowed"), s.out("shim-err"))
	}
	want := map[string][]string{"seize": {"EPERM"}, "readv": {"EPERM"}, "writev": {"EPERM"}, "getfd": {"EACCES", "EPERM"},
		"mem-rw": {"EACCES", "EPERM"}, "reopen": {"ENXIO"}}
	for _, role := range []string{"shim", "server"} {
		for route, answers := range want {
			if got := s.out(role + "-" + route); !slices.Contains(answers, got) {
				t.Errorf("%s from inside the run against the %s: %q, want %s", route, role, got, strings.Join(answers, " or "))
			}
		}
		// Measured and stated, not asserted: a read-only open of the memory file is not refused (ADR 0126, "Amendment
		// 2026-12-21", the read routes).
		t.Logf("read-only open of the %s's /proc/<pid>/mem: %s", role, s.out(role+"-mem-ro"))
	}
	if got := s.out("traceme"); got != "EPERM" {
		t.Errorf("PTRACE_TRACEME in a process of the run: %q, want EPERM", got)
	}
	if !strings.Contains(s.out("allowed"), `"result"`) || !strings.Contains(s.out("denied"), "-32001") || s.out("shim") != "0" {
		t.Errorf("allowed call %q, denied call %q, shim exit %q (%q): want an answer, Tego's refusal and 0",
			s.out("allowed"), s.out("denied"), s.out("shim"), s.out("shim-err"))
	}
	decided := map[string]record.Verdict{}
	for _, ev := range evs {
		if ev.Kind != record.KindMCP || ev.Source != record.SourceProxy {
			continue
		}
		var p struct{ Tool string }
		if err := ev.DecodePayload(&p); err != nil {
			t.Fatal(err)
		}
		decided[p.Tool] = ev.Verdict
	}
	if len(decided) != 2 || decided["read_file"] != record.VerdictAllow || decided["delete_file"] != record.VerdictRefused {
		t.Errorf("the relay's decisions %v, want read_file allowed and delete_file refused", decided)
	}
}

// yamaPtraceScope is Yama's kernel.yama.ptrace_scope, logged; -1 where Yama is not loaded (no restriction of its own).
func yamaPtraceScope(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if errors.Is(err, os.ErrNotExist) {
		t.Log("Yama is not loaded: no ptrace_scope")
		return -1
	}
	if err != nil {
		t.Fatalf("read Yama's ptrace_scope: %v", err)
	}
	scope, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatalf("Yama's ptrace_scope %q: %v", b, err)
	}
	t.Logf("Yama ptrace_scope %d", scope)
	return scope
}

// assertMCPClientFile is what the agent found of TEGO_MCP_CONFIG (public issue 98). From a root launcher it is a file in
// the run's own directory under /run/tego-agent, made by root, 0400, owned by the account the agent runs as, which the
// agent reads and cannot add to, rename in or remove from; from an unprivileged launcher it is in the run's runtime
// directory, 0444, the user's own. Either way it names the relay's shim, and it is gone when the run has ended.
func assertMCPClientFile(t *testing.T, s *askReadScene, runDir string) {
	t.Helper()
	path := s.out("cfg-path")
	if path == "" {
		t.Fatalf("the agent's environment has no TEGO_MCP_CONFIG (the relay's own variable was there: answer %q)", s.out("answer"))
	}
	if body := s.out("cfg-body"); !strings.Contains(body, `"mcp"`) || !strings.Contains(body, "--server") || !strings.Contains(body, "files") {
		t.Errorf("the agent read %q from %s, want the relay shim's entry for files", body, path)
	}
	var mode string
	var uid, gid int
	if _, err := fmt.Sscanf(s.out("cfg-stat"), "%s %d %d", &mode, &uid, &gid); err != nil {
		t.Fatalf("cfg-stat %q: %v", s.out("cfg-stat"), err)
	}
	if os.Geteuid() == 0 {
		auid, agid, _ := agentUID(t)
		if want := filepath.Join("/run/tego-agent", filepath.Base(runDir), "tego-mcp.json"); path != want {
			t.Errorf("TEGO_MCP_CONFIG = %q, want %q", path, want)
		}
		if mode != "400" || uid != auid || gid != agid {
			t.Errorf("the file is %s %d:%d, want 400 %d:%d (the account the agent runs as)", mode, uid, gid, auid, agid)
		}
		for _, op := range []string{"add", "remove", "rename", "list"} {
			if got := s.out("cfg-" + op); got != "EACCES" && got != "EPERM" {
				t.Errorf("the agent's %s in the client directory: %q, want a refusal", op, got)
			}
		}
	} else if mode != "444" || uid != os.Getuid() {
		t.Errorf("the file is %s owned by %d, want 444 owned by %d", mode, uid, os.Getuid())
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the run's directory for the file outlived the run: %v", err)
	}
}

func assertMCPStageGrant(t *testing.T, s *askReadScene, evs []*record.Event) {
	t.Helper()
	rule := "exec.mcp-stage[" + s.bin + "]"
	var start record.RunStartPayload
	stages := 0
	for _, ev := range evs {
		if ev.Kind == record.KindRunStart {
			if err := ev.DecodePayload(&start); err != nil {
				t.Fatal(err)
			}
		}
		if ev.Kind != record.KindExec || ev.Verdict != record.VerdictAllow {
			continue
		}
		var p record.ExecPayload
		if err := ev.DecodePayload(&p); err != nil {
			t.Fatal(err)
		}
		if len(p.Argv) > 1 && p.Argv[1] == "__mcp_server" {
			stages++
			if ev.Rule != rule || p.CommandList == "unlisted" {
				t.Errorf("stage rule %q list %q, want runtime grant %q", ev.Rule, p.CommandList, rule)
			}
		}
	}
	if stages != 1 || !slices.Contains(start.RuntimeGrants, rule) {
		t.Errorf("%d allowed stages, runtime grants %q, want one stage and %q", stages, start.RuntimeGrants, rule)
	}
	for _, name := range []string{"stage", "other"} {
		if got := s.out(name); got != "EACCES "+s.bin {
			t.Errorf("unrelated %s start: %q, want EACCES", name, got)
		}
	}
}

// TestRootMCPRelayGate: at tier landlock and each mode of the plane, the start around the relay is refused under
// mcp[files].relay and never ran. The start through the shim runs; at the root tiers its exec and server lines are
// still the kernel recorder's, as the handover would have left them.
func TestRootMCPRelayGate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	agentReaches(t, bin)
	for _, tc := range []struct{ tier, plane string }{{"landlock", ""}, {"cgroup", "fmod_ret"}, {"bpflsm", "lsm"}} {
		t.Run(tc.tier, func(t *testing.T) {
			if tc.tier == "bpflsm" {
				lsms, err := os.ReadFile("/sys/kernel/security/lsm")
				if err != nil || !strings.Contains(","+strings.TrimSpace(string(lsms))+",", ",bpf,") {
					t.Skip("BPF LSM is not active on this boot (no bpf in lsm=); the default guest boot runs this case")
				}
			}
			s, server := newMCPGateScene(t, bin, tc.tier, tc.plane)
			testutil.RequireTier(t, s.tego(t, "doctor", "--require", tc.tier), tc.tier)
			run, dir := s.start(t)
			evs := s.finish(t, run, dir)
			assertMCPStageGrant(t, s, evs)
			assertMCPClientFile(t, s, dir)
			var start record.RunStartPayload
			var refused, started, calls []*record.Event
			var serverLines []*record.Event
			for _, ev := range evs {
				switch ev.Kind {
				case record.KindRunStart:
					if err := ev.DecodePayload(&start); err != nil {
						t.Fatal(err)
					}
				case record.KindExec:
					var p record.ExecPayload
					if err := ev.DecodePayload(&p); err != nil {
						t.Fatal(err)
					}
					if !slices.Equal(p.Argv, server) {
						continue
					}
					if ev.Verdict == record.VerdictRefused {
						refused = append(refused, ev)
					} else {
						started = append(started, ev)
					}
				case record.KindMCP:
					if ev.Source == record.SourceProxy {
						calls = append(calls, ev)
					} else {
						serverLines = append(serverLines, ev)
					}
				}
			}
			if tc.tier == "cgroup" && start.DecisionPlane == "" {
				t.Skip("no plane mode on this kernel, so this cell is the fanotify fallback: no plane to hand execs to")
			}
			if start.Tier != tc.tier || start.DecisionPlane != tc.plane {
				t.Fatalf("the run was tier %q plane %q, want %q %q: the gate's plane path was not reached", start.Tier, start.DecisionPlane, tc.tier, tc.plane)
			}
			if got, want := s.out("direct"), "EACCES "+server[0]; got != want {
				t.Errorf("the start around the relay came to %q, want %q", got, want)
			}
			if got := s.out("shim"); got != "0" || !strings.Contains(s.out("answer"), `"result"`) {
				t.Errorf("the shim exited %q answering %q; it said %q", got, s.out("answer"), s.out("shim-err"))
			}
			if len(refused) != 1 || refused[0].Rule != "mcp[files].relay" || refused[0].Reason != record.ReasonExecNotAllowed {
				t.Errorf("refused starts %v: want one, rule mcp[files].relay", refused)
			}
			if len(started) != 1 || tc.tier != "landlock" && started[0].Source != record.SourceKernel {
				t.Errorf("starts %v: want one line (the kernel recorder's at a plane tier)", started)
			}
			if len(serverLines) != 1 || tc.tier != "landlock" && serverLines[0].Source != record.SourceKernel {
				t.Errorf("server lines %v: want one (the kernel recorder's at a plane tier)", serverLines)
			}
			if len(calls) != 1 || calls[0].Verdict != record.VerdictAllow {
				t.Errorf("tools/call lines %v: want one allowed", calls)
			}
			if t.Failed() {
				for _, ev := range evs {
					if ev.Kind == record.KindExec || ev.Kind == record.KindMCP {
						t.Logf("%s %s %s %s %s %s", ev.Kind, ev.Source, ev.Verdict, ev.Rule, ev.Reason, ev.Payload)
					}
				}
			}
		})
	}
}

// TestRootMCPRelayRefusesAttach is TestIntegrationMCPRelayRefusesAttach from a root launcher, at tier landlock and each
// mode of the plane: the agent runs as the invoking user, and the plane's own ptrace hooks admit a peer of the same run,
// so the run's filter is what refuses.
func TestRootMCPRelayRefusesAttach(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	agentReaches(t, bin)
	for _, tc := range []struct{ tier, plane string }{{"landlock", ""}, {"cgroup", "fmod_ret"}, {"bpflsm", "lsm"}} {
		t.Run(tc.tier, func(t *testing.T) {
			if tc.tier == "bpflsm" {
				lsms, err := os.ReadFile("/sys/kernel/security/lsm")
				if err != nil || !strings.Contains(","+strings.TrimSpace(string(lsms))+",", ",bpf,") {
					t.Skip("BPF LSM is not active on this boot (no bpf in lsm=); the default guest boot runs this case")
				}
			}
			s, _ := newMCPScene(t, bin, tc.tier, tc.plane, mcpAttachProbe)
			testutil.RequireTier(t, s.tego(t, "doctor", "--require", tc.tier), tc.tier)
			run, dir := s.start(t)
			evs := s.finish(t, run, dir)
			for _, ev := range evs {
				if ev.Kind != record.KindRunStart {
					continue
				}
				var start record.RunStartPayload
				if err := ev.DecodePayload(&start); err != nil {
					t.Fatal(err)
				}
				if start.Tier != tc.tier {
					t.Fatalf("the run was tier %q, want %q", start.Tier, tc.tier)
				}
				t.Logf("tier %s, plane %q", start.Tier, start.DecisionPlane)
			}
			assertRelayAttachRefused(t, s, evs)
		})
	}
}

// TestRootMCPRelayServerTakesTheRunsEnvironment is TestIntegrationMCPRelayServerTakesTheRunsEnvironment from a root
// launcher, at tier landlock and each mode of the plane.
func TestRootMCPRelayServerTakesTheRunsEnvironment(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	agentReaches(t, bin)
	for _, tc := range []struct{ tier, plane string }{{"landlock", ""}, {"cgroup", "fmod_ret"}, {"bpflsm", "lsm"}} {
		t.Run(tc.tier, func(t *testing.T) {
			if tc.tier == "bpflsm" {
				lsms, err := os.ReadFile("/sys/kernel/security/lsm")
				if err != nil || !strings.Contains(","+strings.TrimSpace(string(lsms))+",", ",bpf,") {
					t.Skip("BPF LSM is not active on this boot (no bpf in lsm=); the default guest boot runs this case")
				}
			}
			s, _ := newMCPSceneServing(t, bin, tc.tier, tc.plane, mcpEnvProbe, mcpEnvServer)
			testutil.RequireTier(t, s.tego(t, "doctor", "--require", tc.tier), tc.tier)
			run, dir := s.start(t)
			s.finish(t, run, dir)
			assertServerTookTheRunsEnvironment(t, s)
		})
	}
}

// TestRootMCPRelayCarriesOnlyTheDeclaredProgram is TestIntegrationMCPRelayCarriesOnlyTheDeclaredProgram from a root
// launcher, at tier landlock and each mode of the plane: the stage's exec of the pinned file through its descriptor is
// one the plane and the supervisor's gate take as the declared program's start.
func TestRootMCPRelayCarriesOnlyTheDeclaredProgram(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	agentReaches(t, bin)
	for _, tc := range []struct{ tier, plane string }{{"landlock", ""}, {"cgroup", "fmod_ret"}, {"bpflsm", "lsm"}} {
		t.Run(tc.tier, func(t *testing.T) {
			if tc.tier == "bpflsm" {
				lsms, err := os.ReadFile("/sys/kernel/security/lsm")
				if err != nil || !strings.Contains(","+strings.TrimSpace(string(lsms))+",", ",bpf,") {
					t.Skip("BPF LSM is not active on this boot (no bpf in lsm=); the default guest boot runs this case")
				}
			}
			for _, form := range mcpProgramForms {
				t.Run(form, func(t *testing.T) {
					s, program := newMCPProgramScene(t, bin, tc.tier, tc.plane, form)
					testutil.RequireTier(t, s.tego(t, "doctor", "--require", tc.tier), tc.tier)
					run, dir := s.start(t)
					evs := s.finish(t, run, dir)
					start := runStartPayload(t, evs)
					if start.Tier != tc.tier {
						t.Fatalf("the run was tier %q, want %q", start.Tier, tc.tier)
					}
					t.Logf("tier %s, plane %q", start.Tier, start.DecisionPlane)
					assertOnlyTheDeclaredProgramWasRelayed(t, s, form, program, evs)
				})
			}
		})
	}
}

// TestIntegrationMCPWithoutRuntimeDirIsRefused: an unprivileged launcher with no absolute XDG_RUNTIME_DIR has no place
// for the relay's client config. The run used to start with TEGO_MCP_RELAY and no TEGO_MCP_CONFIG, and say so only in
// tego's log (public issue 98); it is refused before the agent starts, exit 125, naming the fix.
func TestIntegrationMCPWithoutRuntimeDirIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a root launcher gets a client directory instead (TestRootMCPRelayGate)")
	}
	bin := tegoBinary(t)
	s, _ := newMCPGateScene(t, bin, "landlock", "")
	s.env = append(s.env, "XDG_RUNTIME_DIR=")
	run := s.tego(t, "run", filepath.Join(s.f.dir, "agent.yaml"), "--", "/bin/sh", "agent.sh")
	run.Dir = s.f.dir
	out, err := run.CombinedOutput()
	if code := exitCodeOf(t, err); code != 125 {
		t.Fatalf("tego run exited %d, want 125:\n%s", code, out)
	}
	for _, want := range []string{"XDG_RUNTIME_DIR", "TEGO_MCP_CONFIG", "mcp entries"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the refusal does not say %q:\n%s", want, out)
		}
	}
	if got := s.out("cfg-path") + s.out("answer"); got != "" {
		t.Errorf("the agent ran (%q) in a run that was refused", got)
	}
}
