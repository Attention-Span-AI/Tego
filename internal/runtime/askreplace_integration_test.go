// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A file is never lost between two answers. git and other tools replace a file by deleting it, or moving it aside, and
// then writing it anew, so a person who said yes to the first step and no to the second, or was gone by then, was left
// with no file. Each tool here replaces a file of a folder under fs.ask while a person says yes to its first questions
// and no to every later one, for each number of yeses: the file is there afterwards, with its old content or the new one.

const (
	replaceOld = "old 1\nold 2\nold 3\n"
	replaceNew = "new 1\nnew 2\nnew 3\n"
)

// replaceTool replaces held/<name>/f, run by the agent's shell in the project folder.
type replaceTool struct {
	name, program, script string
	// asks is how many questions it takes a person who says yes to each.
	asks int
}

const replaceGit = "git --git-dir=out/repo.git --work-tree=. "

var replaceTools = []replaceTool{
	{"git-apply", "git", "git apply out/git-apply.diff", 1},
	{"git-checkout", "git", replaceGit + "checkout -- held/git-checkout/f", 1},
	{"git-stash", "git", replaceGit + "stash pop", 1},
	{"mv", "mv", "mv out/mv held/mv/f", 1},
	{"cp", "cp", "cp --remove-destination out/new held/cp/f", 1},
	{"install", "install", "install out/new held/install/f", 1},
	{"tar", "tar", "tar -xf out/new.tar", 2},
	{"patch", "patch", "patch -p1 -i out/patch.diff", 2},
	{"sed", "sed", "sed -i s/old/new/ held/sed/f", 2},
	{"aside", "python3", "python3 out/aside.py", 1},
}

// asideProbe moves the old file to another name of its folder and writes the file anew.
const asideProbe = `import os
os.rename("held/aside/f", "held/aside/f~")
with open("held/aside/f", "x") as f:
    f.write(open("out/new").read())
`

// replaceToolsHere is the tools whose program this machine has.
func replaceToolsHere(t *testing.T) []replaceTool {
	t.Helper()
	var here []replaceTool
	for _, tool := range replaceTools {
		if _, err := exec.LookPath(tool.program); err != nil {
			t.Logf("no %s installed: %s is not tried", tool.program, tool.name)
			continue
		}
		here = append(here, tool)
	}
	return here
}

// newReplaceScene lays out a file for each tool with what the tool needs, and an agent that runs them one after another.
func newReplaceScene(t *testing.T, bin, tier string, tools []replaceTool) *askReadScene {
	t.Helper()
	allow, seen := []string{`"/bin/sh"`}, map[string]bool{}
	script := "#!/bin/sh\n"
	for _, tool := range tools {
		path, err := exec.LookPath(tool.program)
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{path, resolved} {
			if !seen[p] {
				seen[p], allow = true, append(allow, fmt.Sprintf("%q", p))
			}
		}
		script += fmt.Sprintf("(%s) > out/said-%s 2>&1\n", tool.script, tool.name)
	}
	contract := fmt.Sprintf(`version: 0
name: iaskreplace
command: ["/bin/sh"]
tier: landlock
fs:
  write: ["./out/"]
  ask: ["./held/"]
exec:
  allow: [%s]
net: {}
env:
  pass: ["PATH", "HOME"]
ask:
  timeout: 30s
limits:
  pids: 64
record: summary
`, strings.Join(allow, ", "))
	s := &askReadScene{bin: bin}
	s.f = newFixture(t, contract)
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(s.f.dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("agent.yaml", strings.Replace(contract, "tier: landlock\n", "tier: "+tier+"\n", 1))
	write("agent.sh", script+"exit 0\n") // a refused tool fails, the run does not
	for _, tool := range tools {
		write("held/"+tool.name+"/f", replaceOld)
		write("out/"+tool.name+".diff", replaceDiff("held/"+tool.name+"/f"))
	}
	write("out/new", replaceNew)
	write("out/mv", replaceNew)
	write("out/aside.py", asideProbe)
	write("out/new.tar", replaceTar(t, "held/tar/f"))
	if _, err := exec.LookPath("git"); err == nil {
		// The index holds the new content of git-checkout's file, and the stash the new content of git-stash's.
		git := func(args string) {
			t.Helper()
			out := gitIn(t, s.f.dir, t.TempDir(), strings.Fields(strings.TrimPrefix(replaceGit, "git ")+args)...)
			if strings.Contains(out, "fatal") {
				t.Fatalf("git %s: %s", args, out)
			}
		}
		git("init -q")
		write("held/git-checkout/f", replaceNew)
		git("add held/git-checkout/f held/git-stash/f")
		git("commit -q -m old")
		write("held/git-stash/f", replaceNew)
		git("stash -q")
		write("held/git-checkout/f", replaceOld)
	}
	agentOwnsTree(t, s.f.dir)
	s.env = isolatedEnv(t, s.f)
	return s
}

// replaceDiff is a patch of path from the old content to the new one.
func replaceDiff(path string) string {
	minus, plus := strings.ReplaceAll("\n"+replaceOld, "\n", "\n-"), strings.ReplaceAll("\n"+replaceNew, "\n", "\n+")
	return "--- a/" + path + "\n+++ b/" + path + "\n@@ -1,3 +1,3 @@" + strings.TrimSuffix(minus, "\n-") + strings.TrimSuffix(plus, "+")
}

// replaceTar is an archive that holds the new content at path.
func replaceTar(t *testing.T, path string) string {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: path, Mode: 0o644, Size: int64(len(replaceNew))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(replaceNew)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// personSaysYes answers the questions of the run in dir until it ends: yes to the first yes about each folder of held/ and
// no to the rest. It returns the questions each folder had, in order.
func (s *askReadScene) personSaysYes(t *testing.T, dir string, yes int) map[string][]string {
	t.Helper()
	held := filepath.Join(s.f.dir, "held") + "/"
	asked, answered := map[string][]string{}, map[string]bool{}
	look := time.NewTicker(5 * time.Millisecond)
	defer look.Stop()
	for {
		select {
		case <-s.ended:
			return asked
		case <-look.C:
		}
		// A run that is starting or ending has no broker to reach; the questions it holds are seen at the next look.
		pending, _ := ask.ListFor(context.Background(), dir, s.run.Process.Pid)
		for _, p := range pending {
			if answered[p.AskID] {
				continue
			}
			answered[p.AskID] = true
			q, err := ask.DetailFor(context.Background(), dir, s.run.Process.Pid, p.AskID) // the list cuts a long target
			if err != nil {
				t.Errorf("reading %s %s: %v", p.Op, p.Target, err)
				continue
			}
			folder, _, _ := strings.Cut(strings.TrimPrefix(q.Target, held), "/")
			asked[folder] = append(asked[folder], q.Op+" "+strings.TrimPrefix(q.Target, held+folder+"/"))
			if _, err := ask.AnswerFor(context.Background(), dir, s.run.Process.Pid, q.AskID, len(asked[folder]) <= yes, false); err != nil {
				t.Errorf("answering %s %s: %v", q.Op, q.Target, err)
			}
		}
	}
}

// runAskReplace runs every tool with a person who says yes to each one's first yes questions.
func runAskReplace(t *testing.T, bin, tier string, yes int) {
	t.Helper()
	tools := replaceToolsHere(t)
	s := newReplaceScene(t, bin, tier, tools)
	run, dir := s.start(t)
	asked := s.personSaysYes(t, dir, yes)
	evs := s.finish(t, run, dir)
	for _, tool := range tools {
		t.Run(tool.name, func(t *testing.T) {
			path := filepath.Join(s.f.dir, "held", tool.name, "f")
			got, err := os.ReadFile(path)
			q := asked[tool.name]
			t.Logf("%d yes: the file holds %q (%v), %d questions %q; the tool said %q", yes, got, err, len(q), q, s.out("said-"+tool.name))
			switch {
			case err != nil:
				t.Errorf("the file is lost after %d yes: %v", yes, err)
			case yes == 0 && string(got) != replaceOld:
				t.Errorf("the file holds %q though every answer was no", got)
			case yes >= tool.asks && (string(got) != replaceNew || len(q) != tool.asks):
				t.Errorf("the file holds %q after %d questions, all answered yes: want the new content after %d", got, len(q), tool.asks)
			case string(got) != replaceOld && string(got) != replaceNew:
				t.Errorf("the file holds %q: neither the old content nor the new one", got)
			}
			if yes > 0 && tool.asks == 1 {
				coveredReplaceRecorded(t, evs, path)
			}
		})
	}
}

// coveredReplaceRecorded checks that the record has one question about path, which says that a yes covers its create, and
// names it on the person's line of each of the two steps.
func coveredReplaceRecorded(t *testing.T, evs []*record.Event, path string) {
	t.Helper()
	var asks, steps []map[string]any
	for _, l := range lines(t, evs, record.KindAsk) {
		if l["target"] == path {
			asks = append(asks, l)
		}
	}
	if len(asks) != 1 || asks[0]["covers_create"] != true {
		t.Fatalf("ask lines %v: want one that covers the create", asks)
	}
	for _, l := range lines(t, evs, record.KindFS) {
		if l["ask_id"] == asks[0]["ask_id"] {
			steps = append(steps, l)
		}
	}
	if len(steps) != 2 {
		t.Fatalf("lines of the question's answer %v: want the first step and the create", steps)
	}
	for _, l := range steps {
		if l["path"] != path || l["_verdict"] != "allow" || l["_authority"] != "human" {
			t.Errorf("line %v: want the person's allow on %s", l, path)
		}
	}
}

func TestIntegrationAskReplaceNeverLosesTheFile(t *testing.T) {
	bin := tegoBinary(t)
	for yes := range 3 {
		t.Run(fmt.Sprintf("%d yes", yes), func(t *testing.T) { runAskReplace(t, bin, "landlock", yes) })
	}
}

// TestRootAskReplaceNeverLosesTheFile is the same at the root tiers, where the supervisor makes both steps outside the
// run's cgroup and the kernel recorder writes neither.
func TestRootAskReplaceNeverLosesTheFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	for _, tier := range []string{"cgroup", "bpflsm"} {
		t.Run(tier, func(t *testing.T) {
			probe := newReplaceScene(t, bin, tier, replaceToolsHere(t))
			testutil.RequireTier(t, probe.tego(t, "doctor", "--require", tier), tier)
			for yes := range 3 {
				t.Run(fmt.Sprintf("%d yes", yes), func(t *testing.T) { runAskReplace(t, bin, tier, yes) })
			}
		})
	}
}
