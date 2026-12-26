// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// `tego pause` and `tego resume` end to end at tier landlock, through the real binary and the run's own delegated
// cgroup (record.MinorLiveControl, livepause.go): a run whose agent waits on an ask is not frozen until the ask is
// answered and keeps making progress meanwhile, and a busy agent whose every read goes through the open deputy
// (fs.reads: held) is paused and resumed twenty times without one pause failing.

// pauseScene writes a contract at tier landlock that lets the agent run sh, cat and sleep, with fsExtra lines under
// fs:, and the agent's script, in which $SECRET is a secret file's path outside the project.
func pauseScene(t *testing.T, fsExtra func(secret string) string, script string) *askReadScene {
	t.Helper()
	return pauseSceneWith(t, fsExtra, "", script)
}

// pauseSceneWith is pauseScene with extra top-level contract text (a gate: section, say) after limits.
func pauseSceneWith(t *testing.T, fsExtra func(secret string) string, topExtra, script string) *askReadScene {
	t.Helper()
	return pauseSceneTools(t, fsExtra, topExtra, script)
}

// pauseSceneTools is pauseSceneWith for an agent that also runs the named programs.
func pauseSceneTools(t *testing.T, fsExtra func(secret string) string, topExtra, script string, tools ...string) *askReadScene {
	t.Helper()
	bin := tegoBinary(t)
	var allow []string
	for _, name := range append([]string{"sh", "cat", "sleep"}, tools...) {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("no %s: %v", name, err)
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{p, real} {
			if !slices.Contains(allow, fmt.Sprintf("%q", q)) {
				allow = append(allow, fmt.Sprintf("%q", q))
			}
		}
	}
	vault, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &askReadScene{bin: bin, secret: filepath.Join(vault, "token")}
	if err := os.WriteFile(s.secret, []byte(realSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	contract := fmt.Sprintf(`version: 0
name: ipause
command: ["/bin/sh"]
tier: landlock
fs:
  write: ["./out/"]
%sexec:
  allow: [%s]
net: {}
env:
  pass: ["PATH", "HOME"]
ask:
  timeout: 60s
limits:
  pids: 64
record: summary
%s`, fsExtra(s.secret), strings.Join(allow, ", "), topExtra)
	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.f = newFixtureIn(t, project, contract, nil)
	script = strings.ReplaceAll(script, "$SECRET", s.secret)
	if err := os.WriteFile(filepath.Join(s.f.dir, "agent.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	agentReaches(t, s.secret)
	agentOwns(t, s.secret, filepath.Join(s.f.dir, "agent.sh"))
	s.env = isolatedEnv(t, s.f)
	return s
}

// beats is how many beats the agent's heartbeat wrote: the lines of out/n, each appended whole by one echo, so a count
// read while the agent writes never goes back. The heartbeat rewrote its number in place (echo $i > out/n),
// and a read between the shell's truncate and its write found the file empty and read 0: CI's build-test
// failed "the agent wrote -39 beats in 1 s after the resume" so. That loop, read as beats read it,
// went back on 14 of 34,711 reads on the reference box at load 6; appended lines, on none of 33,814.
func (s *askReadScene) beats() int { return strings.Count(s.out("n"), "\n") }

// controlWhys is the whys of the run's pause and resume lines so far, in ledger order.
func controlWhys(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var whys []string
	for l := range bytes.Lines(raw) {
		if !bytes.Contains(l, []byte(`"live_control"`)) {
			continue
		}
		e, err := record.Decode(bytes.TrimSpace(l))
		if err != nil {
			continue
		}
		var p record.GapPayload
		if e.DecodePayload(&p) == nil && p.LiveControl != nil {
			whys = append(whys, p.Why)
		}
	}
	return whys
}

// pauseHangGuard ends a test whose pause line never comes. It is not a speed estimate. A pause that missed is tried
// again by the launcher after 2 s, then 4 s, 8 s and so on up to 30 s (pauseRetryFirst, pauseRetryMax), and how many
// tries a busy host lets miss in a row is not the test's to guess: with a 5 s wait, two misses in a row (2 s + 4 s)
// failed the gate's run with the run's pause lines all there but the last confirmation.
const pauseHangGuard = 5 * time.Minute

// waitWhy waits until the run's pause lines end with why (the launcher's own retries bound how long that takes).
func waitWhy(t *testing.T, dir, why string) {
	t.Helper()
	for deadline := time.Now().Add(pauseHangGuard); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if w := controlWhys(t, dir); len(w) > 0 && w[len(w)-1] == why {
			return
		}
	}
	t.Fatalf("no %s line within the %s hang guard: the run's pause lines are %v", why, pauseHangGuard, controlWhys(t, dir))
}

// progress is how many beats the agent wrote over d.
func (s *askReadScene) progress(d time.Duration) int {
	before := s.beats()
	time.Sleep(d)
	return s.beats() - before
}

// TestIntegrationPauseWaitsForAnAnsweredAsk: while the agent waits on an fs.ask_read, a pause is recorded
// pause-failed and the run is not frozen: its other process keeps writing at full pace (a freeze and thaw at the
// poll's pace would hold it about 97% of the time). Once the ask is answered the launcher freezes the run, the
// heartbeat stops, and a resume lets it carry on.
func TestIntegrationPauseWaitsForAnAnsweredAsk(t *testing.T) {
	s := pauseScene(t, func(secret string) string { return fmt.Sprintf("  ask_read: [%q]\n", secret) },
		"#!/bin/sh\n"+
			"( i=0; while [ ! -e out/stop ]; do i=$((i+1)); echo $i >> out/n; sleep 0.1; done ) &\n"+
			"cat \"$SECRET\" > out/got1.txt 2> out/err1.txt; echo $? > out/rc1\n"+
			"wait\n")
	run, dir := s.start(t)
	id := filepath.Base(dir)
	req := s.pending(t, id)

	out, code := s.try(t, "pause", id)
	if code != 1 || !strings.Contains(out, "could not freeze the run yet") {
		t.Fatalf("tego session pause while an ask waits: exit %d\n%s", code, out)
	}
	if w := controlWhys(t, dir); !slices.Equal(w, []string{record.GapPauseFailed}) {
		t.Fatalf("pause lines %v, want one pause-failed", w)
	}
	// 0.1 s a beat: about 30 in 3 s when the run is not frozen; a run frozen most of the time writes a handful.
	if n := s.progress(3 * time.Second); n < 15 {
		t.Fatalf("the agent wrote %d beats in 3 s after a pause-failed: it is not running freely", n)
	}

	s.answer(t, "approve", id, req["ask_id"].(string))
	waitWhy(t, dir, record.GapRunPaused)
	time.Sleep(200 * time.Millisecond)
	if n := s.progress(time.Second); n > 1 {
		t.Fatalf("the agent wrote %d beats in 1 s while paused", n)
	}

	if out, code := s.try(t, "resume", id); code != 0 || !strings.Contains(out, "resumed (line #") {
		t.Fatalf("tego resume: exit %d\n%s", code, out)
	}
	if n := s.progress(time.Second); n < 5 {
		t.Fatalf("the agent wrote %d beats in 1 s after the resume", n)
	}
	if err := os.WriteFile(filepath.Join(s.f.out, "stop"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	s.finish(t, run, dir)
	if got := s.out("got1.txt"); got != realSecret {
		t.Fatalf("the approved read gave %q", got)
	}
	want := []string{record.GapPauseFailed, record.GapRunPaused, record.GapRunResumed}
	if w := controlWhys(t, dir); !slices.Equal(w, want) {
		t.Fatalf("pause lines %v, want %v", w, want)
	}
}

// pauseResult is what pauseCycles measured: the slowest `tego pause` and, for each pause the launcher could not
// confirm at once and retried by itself (pause-failed once, then its back-off), the reason its own log gave.
type pauseResult struct {
	slowest time.Duration
	misses  []string
	// late counts the pauses `tego pause` stopped waiting for (its poll was slow) that the launcher then made without
	// a failure.
	late int
}

// pausedLines counts the run's run-paused lines and reads only what the ledger gained since its last call. The ledger of
// a long cycles test is hundreds of megabytes: a wait that read it whole at each poll outlasted its own ceiling in one
// poll and said nothing of why.
type pausedLines struct {
	path string
	off  int64
	n    int
	rest []byte // the bytes of a last line the writer has not ended yet
}

func (c *pausedLines) count(t *testing.T) int {
	t.Helper()
	f, err := os.Open(c.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Seek(c.off, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	c.off += int64(len(raw))
	raw = append(c.rest, raw...)
	end := bytes.LastIndexByte(raw, '\n') + 1
	c.rest = bytes.Clone(raw[end:])
	for l := range bytes.Lines(raw[:end]) {
		if !bytes.Contains(l, []byte(`"live_control"`)) {
			continue
		}
		e, err := record.Decode(bytes.TrimSpace(l))
		if err != nil {
			continue
		}
		var p record.GapPayload
		if e.DecodePayload(&p) == nil && p.LiveControl != nil && p.Why == record.GapRunPaused {
			c.n++
		}
	}
	return c.n
}

func (r pauseResult) String() string {
	return fmt.Sprintf("the slowest pause took %s; the launcher needed %d more tries, for these reasons: %q; %d pauses were made after `tego pause` stopped waiting", r.slowest, len(r.misses), r.misses, r.late)
}

// pauseWarns are the launcher's own log lines for a pause it could not make, oldest first.
func pauseWarns(s *askReadScene) []string {
	raw, _ := os.ReadFile(filepath.Join(s.f.logHome, ".tego", "tego.log"))
	var out []string
	for l := range strings.Lines(string(raw)) {
		if strings.Contains(l, "the run's pause could not be changed") {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return out
}

// pauseCycles pauses and resumes the scene's run rounds times through `tego pause` and `tego resume`. A pause the
// launcher confirmed in the same call is the rule. Two misses are tolerated, each only as tolerableMiss says: a freeze
// written after a clean drain that cgroup.events did not confirm in time, and a drain that timed out on one call waiting
// for the deputy's reply (a create stalled in the filesystem of a busy machine, seen in the deputy's own task: state D).
// Either is thawed or resumed, pause-failed once, retried by the launcher; it is counted with the launcher's reason and
// waited out (until the launcher's retry pauses the run), and the run must then be paused as any other. Any other
// reason fails the test at the first one, as does a pause that freezes while the supervisor holds a request (the agent's
// counters and assertCleanPauses see that) or a failed call of the agent. The agent's counter must move between cycles
// and stand still while paused.
func pauseCycles(t *testing.T, s *askReadScene, dir string, rounds int) (res pauseResult) {
	t.Helper()
	id := filepath.Base(dir)
	seen := 0
	var lastSlowCall slowCall
	// judge accepts one of the launcher's failed tries for cycle i as a miss, or fails the test. Two reasons are the designed
	// answer of a machine that is slow, and only these (tolerableMiss): the freeze written after a clean drain was not
	// confirmed in time and was thawed, and a drain that timed out on a call waiting for the deputy's reply that is no
	// older than a slow machine makes it. Any other reason, or the same call still unanswered at the next attempt, is a
	// defect.
	judge := func(i int, why string) {
		t.Helper()
		ok, reason := tolerableMiss(why, &lastSlowCall)
		if !ok {
			t.Fatalf("pause %d of %d failed for a reason that is not tolerated (%s): %s\n%s", i+1, rounds, reason, why, s.diagnose(t, dir))
		}
		res.misses = append(res.misses, why)
	}
	paused := &pausedLines{path: filepath.Join(dir, "events.jsonl")}
	for i := range rounds {
		start := time.Now()
		out, code := s.try(t, "pause", id)
		if code != 0 || !strings.Contains(out, "paused (line #") {
			late := code == 0 && strings.Contains(out, "has not confirmed it yet")
			if !late && (code != 1 || !strings.Contains(out, "could not freeze the run yet")) {
				t.Fatalf("pause %d of %d: exit %d\n%s", i+1, rounds, code, out)
			}
			// The launcher pauses the run by itself (its retry, or the poll `tego pause` gave up waiting for); every failed
			// try left a line in its own log with its reason, and a wait that ends at its ceiling says them.
			// The wait ends at the pause or at the test's deadline, not at a time of ours; a reason that is not tolerated
			// ends it at once, and is judged below.
			testutil.EventuallyErr(t, func() error {
				n := paused.count(t)
				if n > i {
					return nil
				}
				probe := lastSlowCall
				for _, why := range pauseWarns(s)[seen:] {
					if ok, _ := tolerableMiss(why, &probe); !ok {
						return nil
					}
				}
				return fmt.Errorf("%d run-paused lines, want more than %d; `tego pause` said %q; the launcher's log since the last pause: %q",
					n, i, strings.TrimSpace(out), pauseWarns(s)[seen:])
			}, "the launcher to pause the run by itself")
			warns := pauseWarns(s)
			if len(warns) == seen {
				if !late {
					t.Fatalf("pause %d of %d missed and the launcher's own log says nothing\n%s\n%s", i+1, rounds, out, s.diagnose(t, dir))
				}
				res.late++
			}
			for _, why := range warns[seen:] {
				judge(i, why)
			}
			seen = len(warns)
		}
		// A failed try of the launcher's that the branch above did not see (`tego pause` took the pause, so no wait began) is a
		// miss as any other: its line is in the record, and the count of misses must hold it.
		if warns := pauseWarns(s); len(warns) > seen {
			for _, why := range warns[seen:] {
				judge(i, why)
			}
			seen = len(warns)
		}
		res.slowest = max(res.slowest, time.Since(start))
		if n := s.progress(150 * time.Millisecond); n > 0 {
			t.Fatalf("pause %d: the agent looped %d times while paused", i+1, n)
		}
		if out, code := s.try(t, "resume", id); code != 0 || !strings.Contains(out, "resumed (line #") {
			t.Fatalf("resume %d of %d: exit %d\n%s", i+1, rounds, code, out)
		}
		before := s.beats()
		testutil.Eventually(t, func() bool { return s.beats() != before }, "the agent's counter to move after the resume")
	}
	return res
}

// assertCleanPauses checks the finished run's record and the agent's own account: every cycle's pause was confirmed and
// ended by its resume (checkPauseLines), the supervisor orphaned nothing, and the agent saw no failed call (its script
// counts each non-zero exit in out/fails and each error text in out/err): a pause restarts the calls it interrupts
// without the agent noticing.
func assertCleanPauses(t *testing.T, s *askReadScene, evs []*record.Event, dir string, rounds int, res pauseResult) {
	t.Helper()
	if err := checkPauseLines(controlWhys(t, dir), rounds, len(res.misses), res.late); err != nil {
		t.Errorf("%v\nthe launcher's own log lines for the pauses that failed: %q", err, pauseWarns(s))
	}
	var end record.RunEndPayload
	if err := evs[len(evs)-1].DecodePayload(&end); err != nil {
		t.Fatal(err)
	}
	if end.Supervisor.Orphaned != 0 {
		t.Errorf("run_end supervisor.orphaned = %d, want 0", end.Supervisor.Orphaned)
	}
	if got := s.out("fails"); got != "" {
		t.Errorf("the agent saw failed calls: %q", got)
	}
	if got := s.out("err"); got != "" {
		t.Errorf("the agent's calls printed errors: %q", got)
	}
}

// TestIntegrationPauseBusyHeldReads: an agent that reads five files in a loop with fs.reads: held, so that nearly
// every moment has a read in flight through the open deputy, which lives in the frozen cgroup, is paused and
// resumed twenty times, every pause confirmed: the supervisor stops receiving and answers what it holds before the
// freeze.
func TestIntegrationPauseBusyHeldReads(t *testing.T) {
	s := pauseScene(t, func(string) string { return "  reads: held\n" }, heldReadsScript)
	run, dir := startPauseScene(t, s)
	const rounds = 20
	res := pauseCycles(t, s, dir, rounds)
	t.Logf("%d pause and resume cycles: %s", rounds, res)
	stopAndAssert(t, s, run, dir, rounds, res)
}

// cyclesFromEnv is how many pause and resume cycles TestIntegrationPauseManyCycles makes of each agent shape:
// TEGO_TEST_PAUSE_CYCLES, 100 when unset. The proof runs set 1000.
func cyclesFromEnv(t *testing.T) int {
	t.Helper()
	n := 100
	if v := os.Getenv("TEGO_TEST_PAUSE_CYCLES"); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil || n < 1 {
			t.Fatalf("TEGO_TEST_PAUSE_CYCLES=%q: want a positive number", v)
		}
	}
	return n
}

// TestIntegrationPauseManyCycles: two agent shapes whose calls the open deputy answers, each paused and resumed
// many times: every pause is confirmed, by the launcher's own next try when a slow machine made the first one miss, the
// agent stands still in each, and no call of the agent fails. The first reads five files with fs.reads: held;
// the second makes held first writes, creating fresh names with O_CREAT|O_EXCL under a write gate that holds opens,
// the call a freeze that withdrew a received notification would have run twice (EEXIST to the agent).
func TestIntegrationPauseManyCycles(t *testing.T) {
	rounds := cyclesFromEnv(t)
	t.Run("held reads", func(t *testing.T) {
		s := pauseScene(t, func(string) string { return "  reads: held\n" }, heldReadsScript)
		run, dir := startPauseScene(t, s)
		res := pauseCycles(t, s, dir, rounds)
		t.Logf("%d cycles: %s", rounds, res)
		stopAndAssert(t, s, run, dir, rounds, res)
	})
	t.Run("held first writes", func(t *testing.T) {
		s := pauseSceneWith(t, func(string) string { return "" },
			"gate:\n  completion: held\n  rules:\n    - 'fs.write outside worktree': 90\n", heldFirstWritesScript)
		w := filepath.Join(s.f.out, "w")
		if err := os.MkdirAll(w, 0o755); err != nil {
			t.Fatal(err)
		}
		// As root the agent runs as the invoking user, who cannot create a name in a directory root made: every one
		// of its writes would be refused by the directory's own permissions, with or without a pause.
		agentOwns(t, w)
		run, dir := startPauseScene(t, s)
		res := pauseCycles(t, s, dir, rounds)
		t.Logf("%d cycles: %s", rounds, res)
		stopAndAssert(t, s, run, dir, rounds, res)
	})
}

// heldReadsScript reads five files in a loop, each call counted and any failure recorded where the test reads it.
const heldReadsScript = "#!/bin/sh\n" +
	"i=0\n" +
	"while [ ! -e out/stop ]; do i=$((i+1)); cat out/src/1.txt out/src/2.txt out/src/3.txt out/src/4.txt out/src/5.txt > out/last 2>> out/err || echo \"read $?\" >> out/fails; echo $i >> out/n; done\n"

// heldFirstWritesScript creates a fresh name in a loop (set -C makes the shell's redirection O_CREAT|O_EXCL), then,
// when 60,000 names exist, reads a file, so the agent stays busy in held calls for as long as the test runs.
const heldFirstWritesScript = "#!/bin/sh\n" +
	"set -C\n" +
	"i=0\n" +
	"while [ ! -e out/stop ]; do i=$((i+1))\n" +
	"  if [ $i -le 60000 ]; then echo x > out/w/f$i 2>> out/err || echo \"write $?\" >> out/fails\n" +
	"  else cat out/src/1.txt >| out/last 2>> out/err || echo \"read $?\" >> out/fails; fi\n" +
	"  echo $i >> out/n\n" +
	"done\n"

// startPauseScene writes the five benign source files, starts the run and waits for the agent to loop.
func startPauseScene(t *testing.T, s *askReadScene) (run *exec.Cmd, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(s.f.out, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if err := os.WriteFile(filepath.Join(s.f.out, "src", fmt.Sprintf("%d.txt", i)), []byte("benign\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run, dir = s.start(t)
	testutil.Eventually(t, func() bool { return s.beats() > 0 }, "the agent to loop")
	return run, dir
}

// stopAndAssert ends the agent's loop, waits for the run and checks its record (assertCleanPauses).
func stopAndAssert(t *testing.T, s *askReadScene, run *exec.Cmd, dir string, rounds int, res pauseResult) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.f.out, "stop"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	evs := s.finish(t, run, dir)
	assertCleanPauses(t, s, evs, dir, rounds, res)
}

// fifoScript has a background read of a FIFO nobody writes to (a held open the deputy cannot finish), a heartbeat and
// a loop of held reads whose calls the supervisor must keep answering while the pause cannot drain.
const fifoScript = "#!/bin/sh\n" +
	"( while [ ! -e out/stop ]; do echo b >> out/n2; sleep 0.1; done ) &\n" +
	"cat out/fifo > out/fifo-got 2>> out/err &\n" +
	"i=0\n" +
	"while [ ! -e out/stop ]; do i=$((i+1)); cat out/src/1.txt > out/last 2>> out/err || echo \"read $?\" >> out/fails; echo $i >> out/n; done\n"

// fifoScene starts the run of fifoScript with its FIFO made, and waits until the agent loops.
func fifoScene(t *testing.T) (*askReadScene, *exec.Cmd, string) {
	t.Helper()
	s := pauseScene(t, func(string) string { return "  reads: held\n" }, fifoScript)
	if err := unix.Mkfifo(filepath.Join(s.f.out, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	run, dir := startPauseScene(t, s)
	return s, run, dir
}

// TestIntegrationPauseWaitsForAHeldFifoOpen: a pause cannot take while the agent holds one call, here a held open of a
// FIFO with no writer. The record says pause-failed, the agent's other calls keep being answered, the pause takes once
// the open ends (a writer comes and goes), and `tego stop` ends a run whose pause cannot take.
func TestIntegrationPauseWaitsForAHeldFifoOpen(t *testing.T) {
	t.Run("the pause takes when the call ends", func(t *testing.T) {
		s, run, dir := fifoScene(t)
		id := filepath.Base(dir)
		out, code := s.try(t, "pause", id)
		if code != 1 || !strings.Contains(out, "could not freeze the run yet") {
			t.Fatalf("tego pause while a FIFO open is held: exit %d\n%s\n%s", code, out, s.diagnose(t, dir))
		}
		if w := controlWhys(t, dir); !slices.Equal(w, []string{record.GapPauseFailed}) {
			t.Fatalf("pause lines %v, want one pause-failed", w)
		}
		// The launcher tries again after 2 s, 4 s and so on; each try may hold the agent's checked calls for the drain
		// bound, and between tries the agent runs: it keeps making progress, and its heartbeat thread too.
		beats, hearts := s.beats(), strings.Count(s.out("n2"), "\n")
		testutil.Eventually(t, func() bool { return s.beats()-beats >= 20 },
			"the agent to make 20 held reads while a pause cannot drain: its checked calls must not stall")
		testutil.Eventually(t, func() bool { return strings.Count(s.out("n2"), "\n")-hearts >= 10 },
			"the agent's other process to keep beating")
		if w := controlWhys(t, dir); !slices.Equal(w, []string{record.GapPauseFailed}) {
			t.Fatalf("pause lines %v after the retries, want the one pause-failed", w)
		}
		fd, err := unix.Open(filepath.Join(s.f.out, "fifo"), unix.O_WRONLY, 0) // a writer comes and goes: the read ends
		if err != nil {
			t.Fatal(err)
		}
		_ = unix.Close(fd)
		waitWhy(t, dir, record.GapRunPaused)
		if out, code := s.try(t, "resume", id); code != 0 || !strings.Contains(out, "resumed (line #") {
			t.Fatalf("tego resume: exit %d\n%s", code, out)
		}
		stopAndAssertPauses(t, s, run, dir, []string{record.GapPauseFailed, record.GapRunPaused, record.GapRunResumed})
	})
	t.Run("stop ends the run", func(t *testing.T) {
		s, run, dir := fifoScene(t)
		id := filepath.Base(dir)
		if _, code := s.try(t, "pause", id); code != 1 {
			t.Fatalf("tego pause while a FIFO open is held: exit %d", code)
		}
		if out, code := s.try(t, "stop", id); code != 0 {
			t.Fatalf("tego stop: exit %d\n%s", code, out)
		}
		select {
		case <-s.ended:
		case <-time.After(60 * time.Second):
			t.Fatalf("the run did not end after tego stop\n%s", s.diagnose(t, dir))
		}
		_ = run
	})
}

// stopAndAssertPauses ends the agent's loop and checks the run's pause lines are exactly want.
func stopAndAssertPauses(t *testing.T, s *askReadScene, run *exec.Cmd, dir string, want []string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.f.out, "stop"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	s.finish(t, run, dir)
	if w := controlWhys(t, dir); !slices.Equal(w, want) {
		t.Fatalf("pause lines %v, want %v", w, want)
	}
}
