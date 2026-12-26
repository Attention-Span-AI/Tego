// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/mcptools"
	"github.com/attention-span-ai/tego/internal/runtime/mcprelay"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// lockedMCPProbe is the agent: it relays a call of delete_file, which the contract denies, waits for the test's go
// file, then relays delete_file again and read_file, saving each answer. A switch to allow was written into the run's
// overlay between the first and the second.
const lockedMCPProbe = `import json, os, subprocess, sys, time
tego, server = sys.argv[1], sys.argv[2:]
def save(name, text):
    with open("out/" + name + ".tmp", "w") as f:
        f.write(text)
    os.rename("out/" + name + ".tmp", "out/" + name)
shim = subprocess.Popen([tego, "mcp", "relay", "--server", "files", "--"] + server, stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
def call(i, tool):
    shim.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": tool, "arguments": {}}}) + "\n")
    shim.stdin.flush()
    return shim.stdout.readline()
save("first", call(1, "delete_file"))
while not os.path.exists("out/go"):
    time.sleep(0.1)
save("second", call(2, "delete_file"))
save("third", call(3, "read_file"))
shim.stdin.close()
save("shim", "%d" % shim.wait(timeout=20))
`

// runLockedMCPSwitch is one cell of the test below: bin is the tego binary, tier the tier the contract pins and plane
// the plane mode the run is told to take there ("" for tier landlock).
func runLockedMCPSwitch(t *testing.T, bin, tier, plane string) {
	t.Helper()
	s, server := newMCPGateScene(t, bin, tier, plane)
	probe := filepath.Join(s.f.dir, "probe.py")
	if err := os.WriteFile(probe, []byte(lockedMCPProbe), 0o700); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, probe)
	requireRootTier(t, s.tego(t, "doctor", "--require", tier), tier)

	run, dir := s.start(t)
	const rule = "mcp[files].tools.deny[delete_file]"
	waitOut := func(name string) string {
		t.Helper()
		var got string
		testutil.Eventually(t, func() bool { got = s.out(name); return got != "" }, "the agent to save "+name)
		return got
	}
	if first := waitOut("first"); !strings.Contains(first, rule) {
		t.Fatalf("the first delete_file came back %q, want a refusal under %s (server %v)", first, rule, server)
	}

	const author = "uid:1 pid:2 not-tego-writer"
	if _, err := mcptools.Update(context.Background(), dir, filepath.Base(dir), func(o *mcptools.Overlay) (bool, error) {
		return o.Set("files", "delete_file", "allow", author, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	held := func() bool {
		for _, ev := range events(t, dir) {
			var p record.GapPayload
			if ev.Kind == record.KindGap && ev.DecodePayload(&p) == nil && p.Why == record.GapMCPToolChanged && p.MCPTool != nil &&
				p.MCPTool.Tool == "delete_file" {
				return true
			}
		}
		return false
	}
	testutil.Eventually(t, held, "the relay to write a line for the switch")
	if err := os.WriteFile(filepath.Join(s.f.out, "go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	second, third := waitOut("second"), waitOut("third")
	if !strings.Contains(second, rule) || strings.Contains(second, `"result"`) {
		t.Errorf("delete_file after the switch to allow came back %q, want the refusal under %s", second, rule)
	}
	if !strings.Contains(third, `"result"`) {
		t.Errorf("read_file, which the contract allows, came back %q", third)
	}
	evs := s.finish(t, run, dir)

	var changes []record.MCPToolChange
	for _, ev := range evs {
		var p record.GapPayload
		if ev.Kind == record.KindGap && ev.DecodePayload(&p) == nil && p.Why == record.GapMCPToolChanged && p.MCPTool != nil {
			changes = append(changes, *p.MCPTool)
		}
	}
	if len(changes) != 1 || changes[0].Tool != "delete_file" || changes[0].Decision != "reset" ||
		changes[0].By != author+mcprelay.HeldByLocked {
		t.Errorf("the relay's change lines %+v, want one: delete_file reset by %q%s", changes, author, mcprelay.HeldByLocked)
	}
	if got := runStartPayload(t, evs).Tier; got != tier {
		t.Errorf("the run's tier is %q, want %q", got, tier)
	}
}

// TestRootLockedRunHoldsALooseningMCPSwitchAtTheRootTiers is GAPS C39 at tier cgroup and at tier bpflsm, through the real
// binary: on a Locked run (a contract with no live: section) whose contract denies a tool, a switch to allow written into
// the run's mcp-tools.json by a process that is not tego, as a same-user process outside the run could, is held out of
// force by the relay. The tool is refused under its contract rule before and after the switch, the tool the contract
// allows still goes through, and the ledger holds the relay's line saying the contract decides, with the author named.
// The relay's own tests (internal/runtime/mcprelay) hold this to a stand-in run; the entry owes a guest at a root tier.
func TestRootLockedRunHoldsALooseningMCPSwitchAtTheRootTiers(t *testing.T) {
	needRootLauncher(t)
	bin := tegoBPFBinary(t)
	agentReaches(t, bin)
	for _, tc := range []struct{ tier, plane string }{{"cgroup", "fmod_ret"}, {"bpflsm", "lsm"}} {
		t.Run(tc.tier, func(t *testing.T) { runLockedMCPSwitch(t, bin, tc.tier, tc.plane) })
	}
}

// TestIntegrationLockedRunHoldsALooseningMCPSwitch is the same at tier landlock, where a user's own launcher runs it.
func TestIntegrationLockedRunHoldsALooseningMCPSwitch(t *testing.T) {
	bin := tegoBinary(t)
	agentReaches(t, bin)
	runLockedMCPSwitch(t, bin, "landlock", "")
}
