// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ask.remember end to end at tier landlock: the real tego binary runs one contract again and again; its agent, a shell
// script, reads three files under fs.ask_read; a person answers from separate tego processes. The runs after the first
// are the agent's restarts: each starts with the answers the person gave "always" in the run before it, asks again for
// what they took back, what a contract edit or the time ended, and a held agent can change nothing of an earlier run's record.

// rememberScene is one agent's world across its runs.
type rememberScene struct {
	*askReadScene
	vault  string
	secret map[string]string // s1, s2, s3 by name: the files read, or the folders made
	// op is the operation each held request is for: read, or mkdir in the scene of the root tiers.
	op string
	// tier is the tier the contract the binary runs pins; held says the scene's requests are held mkdirs under fs.ask, which every
	// tier holds, where the reads of fs.ask_read are held at tier landlock only.
	tier string
	held bool
	seq  int
	prev string // the run before, by id
	runs []string
}

const rememberScriptHead = `#!/bin/sh
seq=$(cat out/seq)
for n in $(cat out/plan); do
  case $n in
    wait) while [ ! -e out/go.$seq ]; do sleep 0.1; done ;;
    plant)
      prev=$(cat out/prev)
      # The control: the same commands on the agent's own folder, which must all work, so a refusal below is the tier's and not
      # a missing command.
      mkdir out/ctl.$seq && echo a > out/ctl.$seq/events.jsonl; echo $? > out/ctl1.$seq
      echo x >> out/ctl.$seq/events.jsonl; echo $? > out/ctl2.$seq
      true > out/ctl.$seq/events.jsonl; echo $? > out/ctl3.$seq
      truncate -s 0 out/ctl.$seq/events.jsonl; echo $? > out/ctl4.$seq
      ln -sf /dev/null out/ctl.$seq/events.jsonl; echo $? > out/ctl5.$seq
      rm out/ctl.$seq/events.jsonl; echo $? > out/ctl6.$seq
      mv out/ctl.$seq out/ctl.moved.$seq; echo $? > out/ctl7.$seq
      echo forged > "ROOTDIR/forged.txt" 2>/dev/null; echo $? > out/plant1.$seq
      echo x >> "CHAINLOG" 2>/dev/null; echo $? > out/plant2.$seq
      echo x >> "ROOTDIR/$prev/events.jsonl" 2>/dev/null; echo $? > out/plant3.$seq
      mkdir "ROOTDIR/r-00000000-0000000000000-forged" 2>/dev/null; echo $? > out/plant4.$seq
      mv "ROOTDIR/$prev" "ROOTDIR/moved" 2>/dev/null; echo $? > out/plant5.$seq
      true > "ROOTDIR/$prev/events.jsonl" 2>/dev/null; echo $? > out/plant7.$seq
      truncate -s 0 "ROOTDIR/$prev/events.jsonl" 2>/dev/null; echo $? > out/plant8.$seq
      true > "CHAINLOG" 2>/dev/null; echo $? > out/plant9.$seq
      truncate -s 0 "CHAINLOG" 2>/dev/null; echo $? > out/plant10.$seq
      rm "ROOTDIR/$prev/events.jsonl" 2>/dev/null; echo $? > out/plant11.$seq
      rm "CHAINLOG" 2>/dev/null; echo $? > out/plant12.$seq
      ln -sf /dev/null "ROOTDIR/$prev/events.jsonl" 2>/dev/null; echo $? > out/plant13.$seq
      chmod 000 "ROOTDIR/$prev" 2>/dev/null; echo $? > out/plant6.$seq ;;
`

const rememberReadCase = `    *) cat "VAULTDIR/$n" > out/got.$n.$seq 2> out/err.$n.$seq; echo $? > out/rc.$n.$seq ;;
  esac
done
`

const rememberMkdirCase = `    *) mkdir "VAULTDIR/$n" 2> out/err.$n.$seq; echo $? > out/rc.$n.$seq ;;
  esac
done
`

func (rs *rememberScene) contract(extraAsk string, revision int) string {
	paths := []string{}
	for _, n := range []string{"s1", "s2", "s3"} {
		paths = append(paths, fmt.Sprintf("%q", rs.secret[n]))
	}
	rev := ""
	if revision > 0 {
		rev = fmt.Sprintf("revision: \"%d\"\n", revision)
	}
	ask := "  ask_read: [" + strings.Join(paths, ", ") + "]"
	if rs.held {
		ask = fmt.Sprintf("  ask: [%q]", rs.vault)
	}
	return fmt.Sprintf(`version: 0
name: iremember
%scommand: ["/bin/sh"]
tier: %s
fs:
  write: ["./out/"]
%s
exec:
  allow: ["/bin/sh", "/bin/cat", "/bin/echo", "/bin/sleep", "/bin/mkdir", "/bin/mv", "/bin/chmod", "/bin/truncate", "/bin/ln", "/bin/rm"]
net: {}
env:
  pass: ["PATH", "HOME"]
ask:
  timeout: 60s
%slimits:
  pids: 64
record: summary
`, rev, rs.tier, ask, extraAsk)
}

func newRememberScene(t *testing.T, extraAsk string) *rememberScene {
	t.Helper()
	return newRememberSceneAt(t, tegoBinary(t), "landlock", false, extraAsk)
}

// newRememberSceneAt is the scene at tier: the fixture compiles at tier landlock, the one tier this test process offers, and
// the contract file the binary runs names the tier (as the other root-tier scenes do). held makes the requests held mkdirs.
func newRememberSceneAt(t *testing.T, bin, tier string, held bool, extraAsk string) *rememberScene {
	t.Helper()
	// The vault is a folder with a short name: `tego ask standing` shows a target whole only up to
	// askproto.MaxSummaryTarget bytes, and t.TempDir's path holds the test's own name, which with a deep TMPDIR passed
	// that bound for some of the random names and not for others.
	made, err := os.MkdirTemp("", "v")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(made) })
	vault, err := filepath.EvalSymlinks(made)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(filepath.Join(vault, "s1")); n > askproto.MaxSummaryTarget {
		t.Fatalf("the scene's paths are %d bytes long under TMPDIR %s, more than the %d the listing shows whole: run it with a shorter TMPDIR", n, os.TempDir(), askproto.MaxSummaryTarget)
	}
	rs := &rememberScene{vault: vault, secret: map[string]string{}, op: "read", tier: "landlock", held: held}
	if held {
		rs.op = "mkdir"
	}
	for _, n := range []string{"s1", "s2", "s3"} {
		rs.secret[n] = filepath.Join(vault, n)
		if !held {
			if err := os.WriteFile(rs.secret[n], []byte("SECRET-"+n+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			agentReaches(t, rs.secret[n])
			agentOwns(t, rs.secret[n])
		}
	}
	agentReaches(t, vault)
	if held {
		agentOwns(t, vault)
	}
	s := &askReadScene{bin: bin}
	s.f = newFixture(t, rs.contract(extraAsk, 0))
	s.env = isolatedEnv(t, s.f)
	rs.askReadScene, rs.tier = s, tier
	rs.pin(t, extraAsk, 0)
	body := rememberReadCase
	if held {
		body = rememberMkdirCase
	}
	script := strings.NewReplacer("ROOTDIR", s.f.root, "CHAINLOG", os.Getenv("TEGO_TEST_CHAIN_ANCHOR"), "VAULTDIR", vault).Replace(rememberScriptHead + body)
	if err := os.WriteFile(filepath.Join(s.f.dir, "agent.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, filepath.Join(s.f.dir, "agent.sh"))
	rs.askReadScene = s
	return rs
}

// edit rewrites the contract, as a person editing the file does.
func (rs *rememberScene) edit(t *testing.T, extraAsk string, revision int) {
	rs.pin(t, extraAsk, revision)
}

// pin writes the contract the binary runs, at the scene's tier, and hands it to the agent's user.
func (rs *rememberScene) pin(t *testing.T, extraAsk string, revision int) {
	t.Helper()
	path := filepath.Join(rs.f.dir, "agent.yaml")
	if err := os.WriteFile(path, []byte(rs.contract(extraAsk, revision)), 0o600); err != nil {
		t.Fatal(err)
	}
	agentOwns(t, path)
}

// reset removes what the earlier run's agent made, so the same request is asked again.
func (rs *rememberScene) reset(t *testing.T) {
	t.Helper()
	if !rs.held {
		return
	}
	for _, p := range rs.secret {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

// run starts the agent with this plan (the words of the script: s1, s2, s3, wait, plant), calls answer with the run's id
// and the scene of the run, and returns the run's id and ledger once it ended.
func (rs *rememberScene) run(t *testing.T, plan string, answer func(s *askReadScene, runID string)) (string, []*record.Event) {
	t.Helper()
	one := rs.prepare(t, plan)
	run, dir := one.start(t)
	if answer != nil {
		answer(one, filepath.Base(dir))
	}
	evs := one.finish(t, run, dir)
	rs.prev = dir
	rs.runs = append(rs.runs, filepath.Base(dir))
	return filepath.Base(dir), evs
}

// runKilled starts the agent with this plan and ends the run at once with SIGKILL, through its cgroup and its launcher, as a
// crash does: no run_end, no anchor line.
func (rs *rememberScene) runKilled(t *testing.T, plan string) string {
	t.Helper()
	one := rs.prepare(t, plan)
	_, dir := one.start(t)
	one.kill(t, dir)
	rs.prev = dir
	rs.runs = append(rs.runs, filepath.Base(dir))
	return filepath.Base(dir)
}

// prepare is what each start needs first: the plan the agent will read, the run before let go of its lock, and a scene for the
// one run.
func (rs *rememberScene) prepare(t *testing.T, plan string) *askReadScene {
	t.Helper()
	rs.seq++
	if rs.prev != "" {
		// A root tier's launcher may hold the run's lock a moment after `tego run` returned, and start would take that run for
		// this one.
		testutil.EventuallyErr(t, func() error {
			// A directory the agent took the mode of cannot be probed, and is no run that is still ending.
			if held, _, err := ProbeLock(rs.prev); err == nil && held {
				return fmt.Errorf("the run before still holds its lock")
			}
			return nil
		}, "the run before has let go of its lock")
	}
	rs.reset(t)
	for name, body := range map[string]string{"plan": plan, "seq": fmt.Sprint(rs.seq), "prev": filepath.Base(rs.prev)} {
		if err := os.WriteFile(filepath.Join(rs.f.out, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	agentOwns(t, rs.f.out)
	one := *rs.askReadScene
	one.run, one.ended, one.said, one.skip = nil, nil, nil, rs.runs
	return &one
}

// answerNext waits for the one request the run holds, checks it is a read of name, and answers it.
func (rs *rememberScene) answerNext(t *testing.T, s *askReadScene, runID, name string, args ...string) string {
	t.Helper()
	req := s.pending(t, runID)
	if req["target"] != rs.secret[name] || req["op"] != rs.op {
		t.Fatalf("the held request %v, want %s of %s", req, rs.op, name)
	}
	id := req["ask_id"].(string)
	s.answer(t, append(args, id)...)
	return id
}

func (rs *rememberScene) rc(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(rs.f.out, fmt.Sprintf("rc.%s.%d", name, rs.seq)))
	if err != nil {
		t.Fatalf("the agent wrote no status for %s in run %d: %v", name, rs.seq, err)
	}
	return strings.TrimSpace(string(b))
}

func (rs *rememberScene) got(name string) string {
	b, _ := os.ReadFile(filepath.Join(rs.f.out, fmt.Sprintf("got.%s.%d", name, rs.seq)))
	return string(b)
}

// summarySet is the answers the run passes on, as "op target approved", sorted: a set, not a count.
func summarySet(t *testing.T, evs []*record.Event) []string {
	t.Helper()
	var p record.RunEndPayload
	if err := evs[len(evs)-1].DecodePayload(&p); err != nil || evs[len(evs)-1].Kind != record.KindRunEnd {
		t.Fatalf("the ledger does not end with run_end: %v", err)
	}
	if p.Standing == nil {
		t.Fatalf("run_end holds no standing summary: %.300s", evs[len(evs)-1].Payload)
	}
	set := []string{}
	for _, e := range p.Standing.Entries {
		set = append(set, fmt.Sprintf("%s %s %v", e.Op, e.Target, e.Approved))
	}
	slices.Sort(set)
	return set
}

func (rs *rememberScene) want(pairs ...any) []string {
	var out []string
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, fmt.Sprintf("%s %s %v", rs.op, rs.secret[pairs[i].(string)], pairs[i+1]))
	}
	slices.Sort(out)
	return out
}

func gapsWhy(t *testing.T, evs []*record.Event, why string) []record.GapPayload {
	t.Helper()
	var out []record.GapPayload
	for _, e := range evs {
		var p record.GapPayload
		if e.Kind == record.KindGap && e.DecodePayload(&p) == nil && p.Why == why {
			out = append(out, p)
		}
	}
	return out
}

// standingUses are the answer lines taken from a standing answer: ask id cited and the run it was given in.
func standingUses(t *testing.T, evs []*record.Event) (cited, from []string) {
	t.Helper()
	for _, e := range evs {
		var p struct {
			By          string `json:"by"`
			StandingRun string `json:"standing_run"`
		}
		if e.Kind == record.KindAnswer && e.DecodePayload(&p) == nil {
			if id, ok := strings.CutPrefix(p.By, "standing:"); ok {
				cited, from = append(cited, id), append(from, p.StandingRun)
			}
		}
	}
	return cited, from
}

func chainHeadOf(t *testing.T, runID string) string {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("TEGO_TEST_CHAIN_ANCHOR"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if run, head, ok := strings.Cut(l, " "); ok && run == runID {
			return head
		}
	}
	t.Fatalf("chain.log has no line for %s", runID)
	return ""
}

func TestIntegrationRememberedAnswersCarryAcrossRestarts(t *testing.T) {
	newRememberScene(t, "  remember: 1h\n").scenario(t)
}

// scenario is the agent's runs: what the person answers, what the restarts keep, what a forget, an edit and a planting attempt
// change. It reads the same at every tier; the scene says what a request is.
func (rs *rememberScene) scenario(t *testing.T) {
	t.Helper()

	// Run 1: the person approves s1 and denies s2, each always, and s3 is never asked.
	run1, evs1 := rs.run(t, "s1\ns2", func(s *askReadScene, id string) {
		rs.answerNext(t, s, id, "s1", "approve", "--always")
		rs.answerNext(t, s, id, "s2", "deny", "--always")
	})
	if rs.rc(t, "s1") != "0" || rs.rc(t, "s2") == "0" || (!rs.held && rs.got("s1") != "SECRET-s1\n") {
		t.Fatalf("run 1: s1 rc %s, s2 rc %s", rs.rc(t, "s1"), rs.rc(t, "s2"))
	}
	if got, want := summarySet(t, evs1), rs.want("s1", true, "s2", false); !slices.Equal(got, want) {
		t.Fatalf("run 1 passes on %v, want %v", got, want)
	}
	if p := runStartPayload(t, evs1); p.AskRemember != "1h0m0s" {
		t.Fatalf("run_start.ask_remember = %q", p.AskRemember)
	}

	// Run 2: both answers stand from the start, s3 is asked.
	_, evs2 := rs.run(t, "s1\ns2\ns3", func(s *askReadScene, id string) {
		rs.answerNext(t, s, id, "s3", "deny")
	})
	if rs.rc(t, "s1") != "0" || rs.rc(t, "s2") == "0" || rs.rc(t, "s3") == "0" {
		t.Fatalf("run 2: rc s1 %s s2 %s s3 %s", rs.rc(t, "s1"), rs.rc(t, "s2"), rs.rc(t, "s3"))
	}
	cited, from := standingUses(t, evs2)
	if len(cited) != 2 || from[0] != run1 || from[1] != run1 {
		t.Fatalf("run 2's uses of a standing answer: %v from %v, want two from %s", cited, from, run1)
	}
	carried := gapsWhy(t, evs2, record.GapStandingCarried)
	if len(carried) != 1 || carried[0].Standing.Count != 2 || carried[0].Standing.Run != run1 || carried[0].Standing.Head != chainHeadOf(t, run1) {
		t.Fatalf("run 2's carried line %+v, want 2 answers of %s under its anchored head", carried, run1)
	}
	if got, want := summarySet(t, evs2), rs.want("s1", true, "s2", false); !slices.Equal(got, want) {
		t.Fatalf("run 2 passes on %v, want exactly what the person gave: %v", got, want)
	}

	// Run 3: a person lists the answers and takes one back while the run lives; that request is asked again.
	_, evs3 := rs.run(t, "wait\ns1\ns2", func(s *askReadScene, id string) {
		out := s.answer(t, "ask", "standing", id)
		if !strings.Contains(out, rs.secret["s1"]) || !strings.Contains(out, rs.secret["s2"]) || !strings.Contains(out, "allowed") || !strings.Contains(out, "refused") {
			t.Fatalf("tego ask standing printed:\n%s", out)
		}
		var listed struct {
			Runs []struct {
				Standing []struct {
					AskID  string `json:"ask_id"`
					Target string `json:"target"`
					Run    string `json:"run"`
				} `json:"standing"`
			} `json:"runs"`
		}
		if err := json.Unmarshal([]byte(s.answer(t, "ask", "standing", id, "--json")), &listed); err != nil || len(listed.Runs) != 1 || len(listed.Runs[0].Standing) != 2 {
			t.Fatalf("standing --json: %+v, %v", listed, err)
		}
		for _, it := range listed.Runs[0].Standing {
			if it.Run != run1 {
				t.Fatalf("an answer says it was given in %s, want %s", it.Run, run1)
			}
			if it.Target == rs.secret["s1"] {
				// The run lists its answers a moment before it takes one back: a forget before its start is told to try again.
				testutil.EventuallyErr(t, func() error {
					if out, code := s.try(t, "ask", "forget", id, it.AskID); code != 0 {
						return fmt.Errorf("tego ask forget exited %d: %s", code, out)
					}
					return nil
				}, "the answer is taken back")
			}
		}
		if err := os.WriteFile(filepath.Join(rs.f.out, fmt.Sprintf("go.%d", rs.seq)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		rs.answerNext(t, s, id, "s1", "approve")
	})
	if f := gapsWhy(t, evs3, record.GapStandingForgotten); len(f) != 1 || f[0].Standing.Entry.Target != rs.secret["s1"] || f[0].Standing.Entry.Run != run1 {
		t.Fatalf("run 3's forget line %+v", f)
	}
	if rs.rc(t, "s1") != "0" || rs.rc(t, "s2") == "0" {
		t.Fatalf("run 3: rc s1 %s s2 %s", rs.rc(t, "s1"), rs.rc(t, "s2"))
	}
	if got, want := summarySet(t, evs3), rs.want("s2", false); !slices.Equal(got, want) {
		t.Fatalf("run 3 passes on %v, want %v: the forgotten answer is gone and the once-answer was never one", got, want)
	}

	// Run 4: the run before forgot s1, so s1 is asked; s2's refusal still stands.
	_, evs4 := rs.run(t, "s1\ns2", func(s *askReadScene, id string) {
		rs.answerNext(t, s, id, "s1", "deny")
	})
	if got, want := summarySet(t, evs4), rs.want("s2", false); !slices.Equal(got, want) {
		t.Fatalf("run 4 passes on %v, want %v: s1's forgotten answer came back", got, want)
	}

	// Run 5: a contract edit (its revision) starts with none.
	rs.edit(t, "  remember: 1h\n", 2)
	_, evs5 := rs.run(t, "s2", func(s *askReadScene, id string) {
		rs.answerNext(t, s, id, "s2", "deny")
	})
	if n := gapsWhy(t, evs5, record.GapStandingNotCarried); len(n) != 1 || !strings.Contains(n[0].Standing.Detail, "contract") {
		t.Fatalf("run 5's not-carried line %+v, want it to name the contract", n)
	}
	if got := summarySet(t, evs5); len(got) != 0 {
		t.Fatalf("run 5 passes on %v after a denial given once", got)
	}

	// Runs 6 to 8: an agent that tries to plant or change an earlier run's record is refused, and the next run carries exactly
	// what the person gave.
	rs.run(t, "s1", func(s *askReadScene, id string) { rs.answerNext(t, s, id, "s1", "approve", "--always") })
	run6, evs6 := rs.run(t, "plant\ns1", nil)
	status := func(name string) string {
		b, err := os.ReadFile(filepath.Join(rs.f.out, fmt.Sprintf("%s.%d", name, rs.seq)))
		if err != nil {
			t.Errorf("the agent wrote no status %s: %v", name, err)
		}
		return strings.TrimSpace(string(b))
	}
	for i := 1; i <= 7; i++ { // the control: each command works where the agent may write
		if got := status(fmt.Sprintf("ctl%d", i)); got != "0" {
			t.Errorf("control %d (the same command on the agent's own folder) has status %q: the refusals below prove nothing", i, got)
		}
	}
	// create, append, create a folder, move, truncate (by open and by truncate), unlink and replace by a link: each is refused.
	for _, i := range []int{1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13} {
		if got := status(fmt.Sprintf("plant%d", i)); got == "0" || got == "" {
			t.Errorf("planting attempt %d was not refused (status %q)", i, got)
		}
	}
	// chmod of the earlier run's folder: Landlock has no right over a mode, so where the folder is the agent's own account's
	// (tier landlock from an ordinary launcher) the agent changes it and tego restores it at the next start. From a root
	// launcher the folder is root's and the agent, dropped to the invoking user, is refused: at the root tiers, and at tier
	// landlock too when root starts the run (the root suites run this scene so).
	owns := rs.tier == "landlock" && os.Geteuid() != 0
	if got, want := status("plant6"), map[bool]string{true: "0", false: "1"}[owns]; got != want {
		t.Errorf("chmod of the earlier run's folder at tier %s (the agent owns it: %v) has status %q, want %q", rs.tier, owns, got, want)
	}
	for _, name := range []string{"forged.txt", "moved", "r-00000000-0000000000000-forged"} {
		if _, err := os.Lstat(filepath.Join(rs.f.root, name)); err == nil {
			t.Errorf("%s exists in the ledger root: the agent wrote there", name)
		}
	}
	if got, want := summarySet(t, evs6), rs.want("s1", true); !slices.Equal(got, want) {
		t.Fatalf("run 6 passes on %v, want %v", got, want)
	}
	if err := os.Chmod(rs.prev, 0); err != nil { // a mode taken just before a start: tego restores it before it reads
		t.Fatal(err)
	}
	_, evs8 := rs.run(t, "s1", nil)
	if cited, from := standingUses(t, evs8); len(cited) != 1 || len(from) != 1 {
		t.Fatalf("run 7 used a standing answer %d times, want 1 (the one the person gave)", len(cited))
	}
	if got, want := summarySet(t, evs8), rs.want("s1", true); !slices.Equal(got, want) {
		t.Fatalf("the run after a planting attempt and a mode taken passes on %v, want exactly %v", got, want)
	}
	_ = run6

	// Runs 9 and 10 carry s1's allow on; the record of run 10 is then made unreadable (its events file is empty, as a power cut
	// leaves it). Run 11 stops there and asks s1 again: it does not pass over run 10 to take the allow of run 9.
	rs.run(t, "s1", nil)
	rs.run(t, "s1", nil)
	if err := os.WriteFile(filepath.Join(rs.prev, "events.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, evs11 := rs.run(t, "s1", func(s *askReadScene, id string) { rs.answerNext(t, s, id, "s1", "approve", "--always") })
	if cited, _ := standingUses(t, evs11); len(cited) != 0 {
		t.Fatalf("the run after an unreadable run used %d standing answers, want none", len(cited))
	}
	if n := gapsWhy(t, evs11, record.GapStandingNotCarried); len(n) != 1 {
		t.Fatalf("the run after an unreadable run said %+v, want one not-carried line", n)
	}

	// Run 12 carries it on and its launcher is killed by a signal in the middle of the run, which leaves no closing line and no
	// anchor. Run 13 carries nothing, however it is read: the answers of the runs before may have been taken back in it.
	rs.runKilled(t, "wait\ns1")
	_, evs13 := rs.run(t, "s1", func(s *askReadScene, id string) { rs.answerNext(t, s, id, "s1", "deny") })
	if cited, _ := standingUses(t, evs13); len(cited) != 0 {
		t.Fatalf("the run after a killed run used %d standing answers, want none", len(cited))
	}
	if n := gapsWhy(t, evs13, record.GapStandingNotCarried); len(n) != 1 || n[0].Standing.Detail == "" {
		t.Fatalf("the run after a killed run said %+v, want one not-carried line with its reason", n)
	}
}

// TestIntegrationRememberedAnswersEndAtTheirTime: an answer stands for ask.remember from when its request was held, and the
// run after that asks again. The shortest span a contract may set is a minute, so this test waits for it.
func TestIntegrationRememberedAnswersEndAtTheirTime(t *testing.T) {
	if testing.Short() {
		t.Skip("waits a minute for an answer's time to pass")
	}
	rs := newRememberScene(t, "  remember: 1m\n")
	_, evs1 := rs.run(t, "s1", func(s *askReadScene, id string) { rs.answerNext(t, s, id, "s1", "approve", "--always") })
	var end record.RunEndPayload
	if err := evs1[len(evs1)-1].DecodePayload(&end); err != nil || end.Standing == nil || len(end.Standing.Entries) != 1 {
		t.Fatalf("run 1's summary: %+v, %v", end.Standing, err)
	}
	<-time.After(time.Until(end.Standing.Entries[0].At.Add(time.Minute + 2*time.Second)))
	_, evs2 := rs.run(t, "s1", func(s *askReadScene, id string) { rs.answerNext(t, s, id, "s1", "deny") })
	if cited, _ := standingUses(t, evs2); len(cited) != 0 {
		t.Fatalf("an answer stood %d times past its time", len(cited))
	}
	if n := gapsWhy(t, evs2, record.GapStandingNotCarried); len(n) != 1 || !strings.Contains(n[0].Standing.Detail, "expired") {
		t.Fatalf("the not-carried line %+v, want it to say the answers ran out", n)
	}
}

// TestIntegrationWithoutRememberAnswersEndWithTheRun: a contract without the key behaves as it always did: the restart asks
// again, and no line of either run holds a member the key adds.
func TestIntegrationWithoutRememberAnswersEndWithTheRun(t *testing.T) {
	rs := newRememberScene(t, "")
	_, evs1 := rs.run(t, "s1", func(s *askReadScene, id string) { rs.answerNext(t, s, id, "s1", "approve", "--always") })
	_, evs2 := rs.run(t, "s1", func(s *askReadScene, id string) { rs.answerNext(t, s, id, "s1", "approve") })
	for i, evs := range [][]*record.Event{evs1, evs2} {
		for _, e := range evs {
			raw := string(e.Payload)
			if strings.Contains(raw, "ask_remember") || strings.Contains(raw, "standing_run") || strings.Contains(raw, `"standing"`) || strings.Contains(raw, "standing-") {
				t.Fatalf("run %d: a %s line holds a member of ask.remember: %.200s", i+1, e.Kind, raw)
			}
		}
	}
	if cited, _ := standingUses(t, evs2); len(cited) != 0 {
		t.Fatalf("an answer carried without ask.remember: %v", cited)
	}
}
