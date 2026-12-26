// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ADR 0126, amendment 2026-12-23: a start of a relayed server is one however it is spelled, and the server's own
// processes may start it again.

// mcpStartServer is the server of the contract. Started with --worker, or with TOY_WORKER set, it only says that it
// ran. Otherwise it answers calls, and keeps each tool it runs in out/tools; "work" starts the server's own file again
// as a worker, once with another word and once with the declared words, the way a cluster does.
const mcpStartServer = `import json, os, subprocess, sys
def note(name, text):
    with open("out/" + name, "a") as f:
        f.write(text + "\n")
if "--worker" in sys.argv or os.environ.get("TOY_WORKER"):
    note("workers", "worker" if "--worker" in sys.argv else "same words")
    sys.exit(0)
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    tool = m["params"]["name"]
    note("tools", tool)
    text = "ran " + tool
    if tool == "work":
        text = " ".join(str(subprocess.run(argv, env=dict(os.environ, **env), stdin=subprocess.PIPE).returncode) for argv, env in [
            ([sys.executable, sys.argv[0], "--worker"], {}), ([sys.argv[1], sys.argv[0], sys.argv[1]], {"TOY_WORKER": "1"})])
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": text}]}}), flush=True)
`

// mcpStartProbe is a client that starts the server itself: in each form it asks for the denied tool and keeps what came
// of it. "search" is a client's search of PATH, whose second folder holds another python3. Then it does the ordinary
// work beside the server, and last it uses the server through the shim.
const mcpStartProbe = `import errno, json, os, subprocess, sys
tego, second, server = sys.argv[1], sys.argv[2], sys.argv[3:]
python, script, word = server
def save(name, text):
    with open("out/" + name, "w") as f:
        f.write(text)
def line(id, tool):
    return json.dumps({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": {}}}) + "\n"
def start(name, argv, text, **kw):
    try:
        p = subprocess.run(argv, input=text, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, **kw)
        save(name, "ran %d %s%s" % (p.returncode, p.stdout, p.stderr[-300:]))
    except OSError as e:
        save(name, errno.errorcode.get(e.errno, str(e.errno)))
path = os.path.dirname(python) + ":" + os.path.dirname(second)
delete = line(1, "delete_file")
start("declared", server, delete)
start("search", ["python3", script, word], delete, env=dict(os.environ, PATH=path))
start("second", [second, script, word], delete)
start("options", [python, "-u", script, word], delete)
start("words", [python, script, word, "--more"], delete)
start("relative", [python, os.path.basename(script), word], delete, cwd=os.path.dirname(script))
start("itself", [script, word], delete)
start("read", ["cat", script], "")
start("lint", [python, "lint.py", script], "")
start("beside", [second, "test_server.py"], "")
shim = subprocess.Popen([tego, "mcp", "relay", "--server", "files", "--"] + server, stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
for id, tool in [(1, "read_file"), (2, "delete_file"), (3, "work")]:
    shim.stdin.write(line(id, tool))
    shim.stdin.flush()
    save("relayed-" + tool, shim.stdout.readline())
shim.stdin.close()
save("shim", "%d" % shim.wait(timeout=30))
save("shim-err", shim.stderr.read())
`

var (
	mcpStartRefused = []string{"declared", "search", "second", "options", "words", "relative", "itself"}
	mcpStartAllowed = []string{"read", "lint", "beside"}
)

// newMCPStartScene is a contract with no exec: section, so every program may run, and one relayed server. A second
// python3, a file of its own, lies in the project.
func newMCPStartScene(t *testing.T, bin, tier, plane string) *askReadScene {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("no python3: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(resolved)
	if err != nil {
		t.Fatal(err)
	}
	s := &askReadScene{bin: bin}
	s.f = newFixture(t, "version: 0\nname: imcpstart\ncommand: [\"/bin/sh\"]\ntier: landlock\n")
	script, second := filepath.Join(s.f.dir, "server.py"), filepath.Join(s.f.dir, "second", "python3")
	contract := fmt.Sprintf(`version: 0
name: imcpstart
command: ["/bin/sh"]
tier: %s
fs:
  write: ["./out/"]
net: {}
env:
  pass: ["HOME", "PATH", "TEGO_MCP_RELAY", "TEGO_MCP_CONFIG"]
mcp:
  - name: files
    command: [%q, %q, %q]
    tools: {deny: [delete_file]}
limits:
  pids: 64
record: summary
`, tier, python, script, python)
	if err := os.Mkdir(filepath.Dir(second), 0o755); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, filepath.Dir(second))
	for name, body := range map[string]string{
		"agent.yaml":     contract,
		"server.py":      "#!" + resolved + "\n" + mcpStartServer,
		"test_server.py": "print('tested')\n",
		"lint.py":        "import sys\nprint(len(open(sys.argv[1]).read()))\n",
		"probe.py":       mcpStartProbe,
		"second/python3": string(program),
		"agent.sh":       fmt.Sprintf("#!/bin/sh\nexec %q probe.py %q %q %q %q %q\n", python, bin, second, python, script, python),
	} {
		p := filepath.Join(s.f.dir, name)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil { //nolint:gosec // G306: the agent runs it
			t.Fatal(err)
		}
		agentOwns(t, p)
	}
	s.env = isolatedEnv(t, s.f)
	if plane != "" {
		s.env = append(s.env, "TEGO_TEST_PLANE="+plane)
	}
	return s
}

// assertOnlyTheRelayStartsTheServer: every start of the client's own was refused under the relay's rule and none of
// them ran a tool, the ordinary work ran, the relayed server answered, and its two workers started.
func assertOnlyTheRelayStartsTheServer(t *testing.T, s *askReadScene, evs []*record.Event) {
	t.Helper()
	for _, form := range mcpStartRefused {
		if got := s.out(form); got != "EACCES" {
			t.Errorf("the client's own start, form %s, came to %q, want EACCES", form, got)
		}
	}
	for _, form := range mcpStartAllowed {
		if got := s.out(form); !strings.HasPrefix(got, "ran 0 ") {
			t.Errorf("ordinary work, form %s, came to %q, want it to run", form, got)
		}
	}
	if got := strings.Fields(s.out("tools")); !slices.Equal(got, []string{"read_file", "work"}) {
		t.Errorf("the server ran the tools %q, want read_file and work alone", got)
	}
	if got := s.out("shim"); got != "0" || !strings.Contains(s.out("relayed-read_file"), "ran read_file") || !strings.Contains(s.out("relayed-delete_file"), `"error"`) {
		t.Errorf("the relayed server: shim exit %q, allowed %q, denied %q, stderr %q", got, s.out("relayed-read_file"), s.out("relayed-delete_file"), s.out("shim-err"))
	}
	if got := s.out("relayed-work"); !strings.Contains(got, `"0 0"`) || s.out("workers") != "worker\nsame words\n" {
		t.Errorf("the server's own workers: answer %q, said %q; want both to run", got, s.out("workers"))
	}
	refused, servers := 0, 0
	for _, ev := range evs {
		switch {
		case ev.Kind == record.KindExec && ev.Verdict == record.VerdictRefused && ev.Rule == "mcp[files].relay":
			refused++
		case ev.Kind == record.KindMCP && ev.Source != record.SourceProxy:
			servers++
		}
	}
	if refused < len(mcpStartRefused) || servers != 1 {
		t.Errorf("%d execs refused under mcp[files].relay, %d server starts; want at least %d, and one", refused, servers, len(mcpStartRefused))
	}
	if t.Failed() {
		for _, ev := range evs {
			if ev.Kind == record.KindExec || ev.Kind == record.KindMCP {
				t.Logf("%s %s %s %s %s %s", ev.Kind, ev.Source, ev.Verdict, ev.Rule, ev.Reason, ev.Payload)
			}
		}
	}
}

func TestIntegrationMCPRelayRefusesAnotherStart(t *testing.T) {
	bin := tegoBinary(t)
	agentReaches(t, bin)
	s := newMCPStartScene(t, bin, "landlock", "")
	run, dir := s.start(t)
	assertOnlyTheRelayStartsTheServer(t, s, s.finish(t, run, dir))
}

// TestRootMCPRelayRefusesAnotherStart is TestIntegrationMCPRelayRefusesAnotherStart from a root launcher, at tier
// landlock and each mode of the plane.
func TestRootMCPRelayRefusesAnotherStart(t *testing.T) {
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
			s := newMCPStartScene(t, bin, tc.tier, tc.plane)
			testutil.RequireTier(t, s.tego(t, "doctor", "--require", tc.tier), tc.tier)
			run, dir := s.start(t)
			evs := s.finish(t, run, dir)
			start := runStartPayload(t, evs)
			if start.Tier != tc.tier {
				t.Fatalf("the run was tier %q, want %q", start.Tier, tc.tier)
			}
			t.Logf("tier %s, plane %q", start.Tier, start.DecisionPlane)
			assertOnlyTheRelayStartsTheServer(t, s, evs)
		})
	}
}
