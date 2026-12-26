// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A file operation a person approved is recorded by the supervisor's one line, which names the ask that approved it
// (ask_id, record revision 43), at every tier: the supervisor completes an approved held operation itself and hands
// the kernel recorder nothing of it. The dashboard's line page then names the outcome of the ask. These tests run
// a held write, a held delete and a held rename through the real binary and a real broker, and read the record the way
// the dashboard does. The tier landlock rows are the reference the root rows (TestRootApprovedWriteNamesItsAsk) are
// held to.

// unlinkProbe deletes held/a and leaves what came of it in out/rc.
const unlinkProbe = `import errno, os
try:
    os.unlink("held/a")
    r = "ok"
except OSError as e:
    r = errno.errorcode.get(e.errno, str(e.errno))
with open("out/rc", "w") as f:
    f.write(r)
`

// heldOpAgent is the agent script of one operation of the scene newAskMutationScene builds.
func heldOpAgent(t *testing.T, s *askReadScene, op string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("no python3: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho AGENT-WROTE > held/a; echo $? > out/rc\n"
	if op == record.FSUnlink {
		probe := filepath.Join(s.f.dir, "unlink.py")
		if err := os.WriteFile(probe, []byte(unlinkProbe), 0o600); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, probe)
		script = fmt.Sprintf("#!/bin/sh\nexec %q unlink.py\n", resolved)
	}
	if err := os.WriteFile(filepath.Join(s.f.dir, "agent.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// runApprovedHeldOp runs op (record.FSOpen for a write, record.FSUnlink) in the held scope at tier, approves it from
// a separate process, and checks the record of it.
func runApprovedHeldOp(t *testing.T, bin, tier, op string) {
	t.Helper()
	s := newAskMutationScene(t, bin, tier, "held/b")
	heldOpAgent(t, s, op)
	target := filepath.Join(s.f.dir, "held", "a")
	run, dir := s.start(t)
	req := s.pending(t, filepath.Base(dir))
	askID, _ := req["ask_id"].(string)
	if askID == "" || req["target"] != target {
		t.Fatalf("held request %v: want one on %s", req, target)
	}
	s.answer(t, "approve", filepath.Base(dir), askID)
	evs := s.finish(t, run, dir)
	switch op {
	case record.FSOpen:
		if b, _ := os.ReadFile(target); string(b) != "AGENT-WROTE\n" {
			t.Fatalf("held/a holds %q after the approved write", b)
		}
	case record.FSUnlink:
		if _, err := os.Lstat(target); err == nil {
			t.Fatal("held/a is still there after the approved delete")
		}
	}
	approvedLineNamesAsk(t, s.f.root, dir, evs, askID, op, target)
}

// approvedLineNamesAsk checks that the ledger of the run in dir holds one fs line of op on path, the person's, written
// by this tier's supervisor and not by the kernel recorder, that it names askID, and that the dashboard's explanation of the ask line
// lists it as what the answer decided.
func approvedLineNamesAsk(t *testing.T, root, dir string, evs []*record.Event, askID, op, path string) {
	t.Helper()
	var line *record.Event
	var askSeq uint64
	for _, e := range evs {
		var p struct {
			Op    string `json:"op"`
			Path  string `json:"path"`
			AskID string `json:"ask_id"`
		}
		if json.Unmarshal(e.Payload, &p) != nil {
			continue
		}
		switch {
		case e.Kind == record.KindAsk && p.AskID == askID:
			askSeq = e.Seq
		case e.Kind == record.KindFS && p.Op == op && p.Path == path:
			if line != nil {
				t.Fatalf("two fs lines of %s on %s: seq %d and %d", op, path, line.Seq, e.Seq)
			}
			line = e
			if e.Authority != record.AuthorityHuman || e.Verdict != record.VerdictAllow || e.Source == record.SourceKernel || p.AskID != askID {
				t.Fatalf("the line of the approved %s (seq %d): authority %q, verdict %q, source %q, ask_id %q; want the person's allow, not the kernel recorder's, naming %s",
					op, e.Seq, e.Authority, e.Verdict, e.Source, p.AskID, askID)
			}
		}
	}
	if line == nil || askSeq == 0 {
		t.Fatalf("the ledger has the fs line (%v) and the ask line (seq %d) of ask %s: want both", line != nil, askSeq, askID)
	}
	r, err := ledgerview.LoadRun(root, filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	v, err := ledgerview.Explain(root, r, askSeq)
	if err != nil {
		t.Fatal(err)
	}
	a := v.Ask
	if a == nil || a.NoOutcomeLine || a.ConsequenceGuessed || !slices.Equal(a.ConsequenceSeqs, []uint64{line.Seq}) {
		t.Fatalf("the dashboard's explanation of ask %s: %+v; want it to name line %d as what the answer decided, with no guess", askID, a, line.Seq)
	}
}

func TestIntegrationApprovedHeldOperationNamesItsAsk(t *testing.T) {
	bin := tegoBinary(t)
	for _, op := range []string{record.FSOpen, record.FSUnlink} {
		t.Run(op, func(t *testing.T) { runApprovedHeldOp(t, bin, "landlock", op) })
	}
}

// TestRootApprovedWriteNamesItsAsk is the same at the root tiers, where a kernel recorder reads the run beside the
// supervisor: the approved write, delete and rename each have the supervisor's one line, and it names its ask.
func TestRootApprovedWriteNamesItsAsk(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	for _, tier := range []string{"cgroup", "bpflsm"} {
		t.Run(tier, func(t *testing.T) {
			probe := newAskMutationScene(t, bin, tier, "held/b")
			testutil.RequireTier(t, probe.tego(t, "doctor", "--require", tier), tier)
			for _, op := range []string{record.FSOpen, record.FSUnlink} {
				t.Run(op, func(t *testing.T) { runApprovedHeldOp(t, bin, tier, op) })
			}
		})
	}
}
