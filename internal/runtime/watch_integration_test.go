// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestIntegrationAWatchOfADenyReadTargetIsRefused is GAPS A10's watch at tier landlock on the real kernel, through the
// compiled contract, Prepare's filter and the ledger: the agent's inotify watch of a deny_read directory the ruleset
// enforces is refused EACCES, and so is a dnotify watch (fcntl F_NOTIFY) of a descriptor of it, opened to list on the
// READ_DIR the ruleset leaves it, and a fanotify mark of it where the kernel offers unprivileged fanotify, while a
// watch of its write directory is made (watchHelper's exit 0). Each refusal is a refused line in events.jsonl, op the
// syscall, target the directory, reason read-denied, rule the entry. Before,
// no watch call was notified and no hook of the tier saw one: the watch was made, and reported which of the target's
// files were opened and changed (watchHelper exits watchExitTargetWatched, and with the inotify and fanotify arms
// alone, watchExitDnotifyWatched).
func TestIntegrationAWatchOfADenyReadTargetIsRefused(t *testing.T) {
	secret := t.TempDir()
	if err := os.WriteFile(filepath.Join(secret, "token"), []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentReaches(t, secret)
	agentOwns(t, secret)
	f := newFixture(t, `version: 0
name: iwatch
command: ["/bin/true"]
tier: landlock
fs:
  write: ["./out/"]
  deny_read: ["`+secret+`/"]
env:
  pass: ["PATH", "HOME"]
limits:
  pids: 64
record: summary
`)
	res, err := Run(context.Background(), f.rt, []string{os.Args[0], watchArg, secret, f.out}, f.deps(t, nil))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("agent exit %d, want 0: 3 is an inotify watch of the deny_read target that was made, 4 one refused "+
			"with another errno, 5 the write directory's watch refused, 6 or 7 the same as 3 or 4 for the fanotify mark, 8 "+
			"or 10 for the dnotify watch, 11 the target not opened to list, 12 the write directory's dnotify watch "+
			"refused, 9 a helper failure", res.ExitCode)
	}
	rule := ""
	for _, r := range f.rt.FS {
		if r.Kind == agent.FSDenyRead && filepath.Clean(r.Path) == secret {
			rule = r.RuleName() // the entry as declared: fs.deny_read[<secret>/]
		}
	}
	if rule == "" {
		t.Fatalf("the compiled table has no deny_read entry at %s", secret)
	}
	// The dnotify watch is named by its descriptor's own file: the target where its walk lands.
	landed, err := filepath.EvalSymlinks(secret)
	if err != nil {
		t.Fatal(err)
	}
	var ops []string
	for _, dir := range runDirs(t, f.root) {
		for _, ev := range events(t, dir) {
			if ev.Kind != record.KindRefused {
				continue
			}
			var p record.RefusedPayload
			if err := ev.DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			if p.Op != "inotify_add_watch" && p.Op != "fanotify_mark" && p.Op != "fcntl" {
				continue
			}
			named := p.Target == secret || p.Op == "fcntl" && p.Target == landed
			if !named || ev.Rule != rule || ev.Reason != record.ReasonReadDenied {
				t.Errorf("refused %s %q rule=%s reason=%s, want target %q under %s, read-denied", p.Op, p.Target, ev.Rule,
					ev.Reason, secret, rule)
			}
			ops = append(ops, p.Op)
		}
	}
	// Each line's target, rule and reason are checked above; which of the watch lines the ledger holds first is not a
	// promise (under -race the dnotify line has landed after the fanotify mark's), so only their presence is.
	if !slices.Contains(ops, "inotify_add_watch") || !slices.Contains(ops, "fcntl") {
		t.Errorf("refused watch lines %q, want the inotify watch's and the dnotify watch's (and the fanotify mark's, "+
			"where the kernel offers one)", ops)
	}
}

// TestRootWatchOfADenyReadTargetIsRefused is the same at the root tiers, from a root launcher: at tiers cgroup and
// bpflsm the agent's inotify watch, dnotify watch and fanotify mark of a deny_read directory are refused, each by a
// refused line in the ledger naming the syscall, the directory, the entry and read-denied, while the watches of the
// directory beside it are made. The decisions were checked on a fake kernel only (GAPS A10). The agent is this test
// binary (watchReport), copied into the project so the dropped agent can reach it. Where the plane already refuses the
// open the dnotify watch needs, that is the watch refused (the open's answer is EACCES), and the fanotify mark is tried
// all the same.
func TestRootWatchOfADenyReadTargetIsRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	for _, tier := range []string{"cgroup", "bpflsm"} {
		t.Run(tier, func(t *testing.T) {
			secret := t.TempDir()
			if err := os.WriteFile(filepath.Join(secret, "token"), []byte("t"), 0o600); err != nil {
				t.Fatal(err)
			}
			agentReaches(t, secret)
			agentOwns(t, secret)
			contract := fmt.Sprintf(`version: 0
name: irootwatch
command: ["/bin/true"]
tier: landlock
fs:
  write: ["./out/"]
  deny_read: ["%s/"]
env:
  pass: ["PATH", "HOME"]
limits:
  pids: 64
record: summary
`, secret)
			f := newFixture(t, contract)
			exe := filepath.Join(f.dir, "watcher")
			if err := copyExecutable(os.Args[0], exe); err != nil {
				t.Fatal(err)
			}
			agentOwns(t, exe)
			s := &askReadScene{bin: bin, f: f}
			s.env = isolatedEnv(t, f)
			testutil.RequireTier(t, s.tego(t, "doctor", "--require", tier), tier)
			// The fixture compiled for the tier this process offers, landlock; the file the binary runs pins the root tier.
			pinned := strings.Replace(contract, "command: [\"/bin/true\"]\ntier: landlock\n",
				fmt.Sprintf("command: [%q]\ntier: %s\nexec:\n  allow: [%q]\n", exe, tier, exe), 1)
			if err := os.WriteFile(filepath.Join(f.dir, "agent.yaml"), []byte(pinned), 0o600); err != nil {
				t.Fatal(err)
			}
			agentOwns(t, filepath.Join(f.dir, "agent.yaml"))
			run := s.tego(t, "run", filepath.Join(f.dir, "agent.yaml"), "--", exe, watchReportArg, secret, f.out)
			run.Dir = f.dir
			out, err := run.CombinedOutput()
			if err != nil {
				t.Fatalf("tego run --tier %s: %v\n%s", tier, err, out)
			}
			results := map[string]string{}
			for _, l := range strings.Split(string(out), "\n") {
				if w := strings.Fields(l); len(w) == 3 && w[0] == "RESULT" {
					results[w[1]] = w[2]
				}
			}
			if results["inotify-target"] != "EACCES" {
				t.Errorf("the inotify watch of the deny_read directory: %q, want EACCES\n%s", results["inotify-target"], out)
			}
			if got := results["inotify-beside"]; got != "ok" {
				t.Errorf("the inotify watch of the directory beside it: %q, want ok\n%s", got, out)
			}
			// The dnotify watch is refused itself, or the open it needs is (the plane refuses what it keys).
			if results["dnotify-target"] != "EACCES" && results["dnotify-target-open"] != "EACCES" {
				t.Errorf("the dnotify watch of the deny_read directory: %q / open %q, want EACCES\n%s",
					results["dnotify-target"], results["dnotify-target-open"], out)
			}
			if got := results["dnotify-beside"]; got != "ok" {
				t.Errorf("the dnotify watch of the directory beside it: %q, want ok\n%s", got, out)
			}
			fan := results["fanotify-target"]
			if fan != "EACCES" && fan != "no-group" {
				t.Errorf("the fanotify mark of the deny_read directory: %q, want EACCES (or no-group where the kernel gives this user none)\n%s", fan, out)
			}
			rule := ""
			for _, r := range f.rt.FS {
				if r.Kind == agent.FSDenyRead && filepath.Clean(r.Path) == secret {
					rule = r.RuleName()
				}
			}
			if rule == "" {
				t.Fatalf("the compiled table has no deny_read entry at %s", secret)
			}
			var ops []string
			for _, dir := range runDirs(t, f.root) {
				for _, ev := range events(t, dir) {
					if ev.Kind != record.KindRefused {
						continue
					}
					var p record.RefusedPayload
					if err := ev.DecodePayload(&p); err != nil {
						t.Fatal(err)
					}
					if p.Op != "inotify_add_watch" && p.Op != "fanotify_mark" && p.Op != "fcntl" {
						continue
					}
					if ev.Rule != rule || ev.Reason != record.ReasonReadDenied {
						t.Errorf("refused %s %q rule=%s reason=%s, want %s and read-denied", p.Op, p.Target, ev.Rule, ev.Reason, rule)
					}
					ops = append(ops, p.Op)
				}
			}
			if !slices.Contains(ops, "inotify_add_watch") {
				t.Errorf("refused watch lines %q, want the inotify watch's", ops)
			}
			if results["dnotify-target"] == "EACCES" && !slices.Contains(ops, "fcntl") {
				t.Errorf("refused watch lines %q, want the dnotify watch's (fcntl)", ops)
			}
			if fan == "EACCES" && !slices.Contains(ops, "fanotify_mark") {
				t.Errorf("refused watch lines %q, want the fanotify mark's", ops)
			}
		})
	}
}

// copyExecutable copies the file at src to dst, mode 0755.
func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close() //nolint:errcheck // read-only
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
