// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A launched run's scope has two leaves and the open deputy is moved into its own once, before the run is armed
// (ADR 0161): these tests start real runs through the real binary and read the layout from outside, in the kernel's own
// files. They signal and end processes, so they run in a guest only.

// placementStarts is how many runs TestIntegrationDeputyPlacement starts (TEGO_TEST_PLACEMENT_STARTS; the guest row
// asks for 200 per tier).
func placementStarts(t *testing.T) int {
	t.Helper()
	v := os.Getenv("TEGO_TEST_PLACEMENT_STARTS")
	if v == "" {
		return 3
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		t.Fatalf("TEGO_TEST_PLACEMENT_STARTS=%q", v)
	}
	return n
}

// sceneScope is the run's scope as `tego stop`'s backstop finds it, with its leaves.
func sceneScope(t *testing.T, s *askReadScene, dir string) cgroup.Cgroup {
	t.Helper()
	c := sceneScopeAnyLayout(t, s, dir)
	if c.Agent == nil || c.Deputy == nil {
		t.Fatalf("the scope %s has no leaves", c.Path)
	}
	return c
}

// sceneScopeAnyLayout is the run's scope with its leaves when it has them: the record-shape test also runs against the build
// from before the split, as the control of its comparison, and that build's scope is one flat cgroup.
func sceneScopeAnyLayout(t *testing.T, s *askReadScene, dir string) cgroup.Cgroup {
	t.Helper()
	m, err := cgroup.Detect(os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	c, ok, err := RunScope(m, s.f.root, filepath.Base(dir), runAgentOf(dir))
	if err != nil || !ok {
		t.Fatalf("the run's scope: found %v, %v", ok, err)
	}
	return c.WithLeaves()
}

// procsOf is the pids a cgroup's cgroup.procs lists.
func procsOf(t *testing.T, cgPath string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(cgPath, "cgroup.procs"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(b))
}

// readPlacements reads the lines the launcher's test hook appended, one per placed deputy.
func readPlacements(t *testing.T, file string) []placementLine {
	t.Helper()
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only
	var out []placementLine
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var p placementLine
		if err := json.Unmarshal(sc.Bytes(), &p); err != nil {
			t.Fatalf("placement line %q: %v", sc.Text(), err)
		}
		out = append(out, p)
	}
	return out
}

// placementLine is deputyplace_testhook.go's placement, as the tests read it.
type placementLine struct {
	Run         string   `json:"run"`
	PID         int      `json:"pid"`
	StartBefore uint64   `json:"start_before"`
	StartAfter  uint64   `json:"start_after"`
	Tasks       []string `json:"tasks"`
	PidsCurrent string   `json:"pids_current"`
}

// sceneMaker makes a scene at one tier: pauseSceneTools at tier landlock, rootSceneFor's at a root tier.
type sceneMaker func(t *testing.T, fsExtra func(string) string, topExtra, script string, tools ...string) *askReadScene

// stopScene ends the agent's loop and waits for the run.
func stopScene(t *testing.T, s *askReadScene, run *exec.Cmd, dir string) []*record.Event {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.f.out, "stop"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return s.finish(t, run, dir)
}

// Each start places the open deputy in its own leaf, with its pid, its start time and its tasks as the launcher read
// them before the move, the scope holds no process, the agent's leaf holds the agent's and not the deputy, the scope's
// pids.current is the two leaves' tasks, and the run's directories are gone when it ends.
func TestIntegrationDeputyPlacement(t *testing.T) { placementStarts200(t, pauseSceneTools) }

func placementStarts200(t *testing.T, mk sceneMaker) {
	file := filepath.Join(t.TempDir(), "placements.jsonl")
	for i := 0; i < placementStarts(t); i++ {
		t.Run(fmt.Sprintf("start %d", i+1), func(t *testing.T) {
			s := mk(t, func(string) string { return "  reads: held\n" }, "", heldReadsScript)
			s.env = append(s.env, "TEGO_TEST_DEPUTY_PLACEMENT="+file)
			run, dir := startPauseScene(t, s)
			c := sceneScope(t, s, dir)

			deputies := procsOf(t, c.Deputy.Path)
			if len(deputies) != 1 {
				t.Fatalf("the deputy's leaf lists %v, want the deputy alone", deputies)
			}
			dpid := deputies[0]
			cmdline, _ := os.ReadFile("/proc/" + dpid + "/cmdline")
			if !strings.Contains(string(cmdline), "__open-deputy") {
				t.Errorf("the process in the deputy's leaf is %q, not the open deputy", cmdline)
			}
			if got := procsOf(t, c.Path); len(got) != 0 {
				t.Errorf("the scope itself holds processes %v", got)
			}
			agents := procsOf(t, c.Agent.Path)
			if len(agents) == 0 {
				t.Error("the agent's leaf holds no process")
			}
			for _, p := range agents {
				if p == dpid {
					t.Errorf("the deputy %s is listed in the agent's leaf", dpid)
				}
			}
			tasks, _ := os.ReadDir("/proc/" + dpid + "/task")
			for _, task := range tasks {
				line, _ := os.ReadFile("/proc/" + dpid + "/task/" + task.Name() + "/cgroup")
				if !strings.HasSuffix(strings.TrimSpace(string(line)), "/"+filepath.Base(c.Path)+"/deputy") {
					t.Errorf("deputy task %s is in %q, want the deputy leaf of %s", task.Name(), strings.TrimSpace(string(line)), filepath.Base(c.Path))
				}
			}
			// No line on pids.current here: the agent's loop starts and ends a process every few milliseconds, so no read of
			// it can be compared with the leaves' tasks exactly. That the scope's counter holds both leaves is read on a quiet
			// scope by cgroup's TestIntegrationLeaves.
			var mine []placementLine
			for _, p := range readPlacements(t, file) {
				if p.Run == filepath.Base(dir) {
					mine = append(mine, p)
				}
			}
			if len(mine) != 1 {
				t.Fatalf("placement lines of this run: %v, want one", mine)
			}
			p := mine[0]
			if strconv.Itoa(p.PID) != dpid || p.StartBefore == 0 || p.StartBefore != p.StartAfter {
				t.Errorf("placement %+v: want the deputy %s with an unchanged start time", p, dpid)
			}
			for _, line := range p.Tasks {
				if !strings.HasSuffix(line, "/"+filepath.Base(c.Path)+"/deputy") {
					t.Errorf("the launcher read a deputy task in %q after the move", line)
				}
			}
			evs := stopScene(t, s, run, dir)
			if len(evs) == 0 {
				t.Error("no record")
			}
			for _, d := range []string{c.Agent.Path, c.Deputy.Path, c.Path} {
				if _, err := os.Stat(d); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s is left after the run: %v", d, err)
				}
			}
		})
	}
}

// The deputy's pid stays an unreaped zombie of the launcher after the agent (or anyone) ends it, from before the move to
// the run's end: its pid cannot be given to a later process while the recorder drops the deputy's records.
func TestIntegrationDeputyPinSurvivesTheMove(t *testing.T) { deputyPinSurvives(t, pauseSceneTools) }

func deputyPinSurvives(t *testing.T, mk sceneMaker) {
	s := mk(t, func(string) string { return "  reads: held\n" }, "", heldReadsScript)
	run, dir := startPauseScene(t, s)
	c := sceneScope(t, s, dir)
	deputies := procsOf(t, c.Deputy.Path)
	if len(deputies) != 1 {
		t.Fatalf("the deputy's leaf lists %v", deputies)
	}
	dpid, _ := strconv.Atoi(deputies[0])
	if err := unix.Kill(dpid, unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		b, _ := os.ReadFile("/proc/" + strconv.Itoa(dpid) + "/stat")
		if i := strings.LastIndexByte(string(b), ')'); i >= 0 && len(b) > i+2 {
			return string(b[i+2 : i+3])
		}
		return ""
	}
	testutil.Eventually(t, func() bool { return state() == "Z" }, "the ended deputy to be a zombie")
	testutil.Never(t, func() bool { return state() != "Z" }, 1500*time.Millisecond, "the ended deputy to be reaped before the run ends")
	_ = stopScene2(t, s, run, dir)
}

// stopScene2 ends the loop and waits for the run's end whatever its exit code: a run whose deputy was ended may end
// with the agent's failed reads.
func stopScene2(t *testing.T, s *askReadScene, run *exec.Cmd, dir string) error {
	t.Helper()
	_ = os.WriteFile(filepath.Join(s.f.out, "stop"), nil, 0o644)
	select {
	case <-s.ended:
	case <-time.After(sceneEndWait):
		t.Fatalf("the run did not end\n%s", s.diagnose(t, dir))
	}
	return s.waitErr
}

// A move that fails is a deputy that did not start (ADR 0161): a run that holds its reads is refused before run_start,
// with exit 125, and a gate-only run starts without a deputy, says so, and has none in either leaf. The launcher's test
// hook makes every move refused (TEGO_TEST_DEPUTY_MOVE=fail).
func TestIntegrationDeputyMoveFailure(t *testing.T) { deputyMoveFailure(t, pauseSceneTools) }

func deputyMoveFailure(t *testing.T, mk sceneMaker) {
	t.Run("a run that holds its reads is refused", func(t *testing.T) {
		s := mk(t, func(string) string { return "  reads: held\n" }, "", heldReadsScript)
		s.env = append(s.env, "TEGO_TEST_DEPUTY_MOVE=fail")
		cmd := s.tego(t, "run", filepath.Join(s.f.dir, "agent.yaml"), "--", "/bin/sh", "agent.sh")
		cmd.Dir = s.f.dir
		out, err := cmd.CombinedOutput()
		if code := exitCodeOf(t, err); code != 125 {
			t.Fatalf("tego run exited %d, want 125:\n%s", code, out)
		}
		if !strings.Contains(string(out), "the open deputy did not start") {
			t.Errorf("the refusal does not say the deputy did not start:\n%s", out)
		}
		if dirs := runDirs(t, s.f.root); len(dirs) != 0 {
			if evs := events(t, dirs[0]); len(lines(t, evs, record.KindRunStart)) != 0 {
				t.Errorf("a run_start was written for a refused run")
			}
		}
	})
	t.Run("a gate-only run degrades", func(t *testing.T) {
		s := mk(t, func(string) string { return "" },
			"gate:\n  completion: held\n  rules:\n    - 'fs.write outside worktree': 90\n", heldFirstWritesScript)
		w := filepath.Join(s.f.out, "w")
		if err := os.MkdirAll(w, 0o755); err != nil {
			t.Fatal(err)
		}
		agentOwns(t, w) // as root the agent is the invoking user, who cannot create a name in a directory root made
		s.env = append(s.env, "TEGO_TEST_DEPUTY_MOVE=fail")
		run, dir := startPauseScene(t, s)
		c := sceneScope(t, s, dir)
		if got := procsOf(t, c.Deputy.Path); len(got) != 0 {
			t.Errorf("the deputy's leaf holds %v after a refused move", got)
		}
		for _, p := range procsOf(t, c.Agent.Path) {
			if b, _ := os.ReadFile("/proc/" + p + "/cmdline"); strings.Contains(string(b), "__open-deputy") {
				t.Errorf("the open deputy %s is left in the agent's leaf", p)
			}
		}
		evs := stopScene(t, s, run, dir)
		if len(evs) == 0 {
			t.Error("no record")
		}
		said := s.said.String()
		if !strings.Contains(said, "open deputy did not start") && !strings.Contains(said, "held-unavailable") {
			t.Errorf("the run did not say its deputy was not started:\n%s", said)
		}
	})
}

// The agent's script: it stops the deputy, changes its priority, scheduling class, affinity and I/O priority, signals
// the deputy's process group, signals its own group with a trapped signal, and makes one held read after all of it. The
// deputy's pid and process group, which the test writes to out/deputy.pid once the run is live: the deputy's own
// /proc files are not the agent's to read (its held opens of them are refused). Each step writes "<name> rc=<n>".
const deputySignalsScript = `#!/bin/sh
while [ ! -e out/go ]; do sleep 0.1; done
read dp dpg < out/deputy.pid
r() { echo "$1 rc=$2" >> out/x8.txt; }
: > out/x8.txt
echo "deputy_pgid=$dpg" >> out/x8.txt
kill -s STOP $dp 2>/dev/null; r stop $?
kill -s CONT $dp 2>/dev/null
renice -n 5 -p $dp > /dev/null 2>&1; r renice $?
chrt -i -p 0 $dp > /dev/null 2>&1; r sched $?
taskset -p 1 $dp > /dev/null 2>&1; r affinity $?
ionice -c3 -p $dp > /dev/null 2>&1; r ioprio $?
kill -s STOP -- -$dpg 2>/dev/null; r groupstop $?
kill -s CONT -- -$dpg 2>/dev/null
setsid sh -c 'trap "echo trapped >> out/x8.trap; exit 0" USR1; while :; do sleep 0.1; done' &
job=$!
sleep 0.5
kill -s USR1 -- -$job 2>/dev/null; r owngroup $?
sleep 0.5
cat out/src/1.txt > out/last 2>> out/err; r read $?
echo done >> out/x8.txt
while [ ! -e out/stop ]; do sleep 0.2; done
`

// TestIntegrationAgentCannotStopTheDeputy holds that priority, scheduling, affinity and I/O priority changes aimed at the
// deputy are refused and recorded (process-scope), and a signal to it or to its group is refused and recorded
// (signal-scope) where the supervisor decides signals, below Landlock ABI 6; from ABI 6 the kernel refuses them (the stage
// stacks a signal-scope layer beneath the deputy's domain: ADR 0041 D2), and no line says so. At every ABI the signal to the
// deputy or to its group fails with EPERM and the deputy is never in state T, and the agent's signal to its own process group
// is delivered.
func TestIntegrationAgentCannotStopTheDeputy(t *testing.T) {
	agentCannotStopTheDeputy(t, pauseSceneTools)
}

func agentCannotStopTheDeputy(t *testing.T, mk sceneMaker) {
	for _, tool := range []string{"renice", "chrt", "taskset", "ionice", "setsid"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s: %v", tool, err)
		}
	}
	abi, err := sys.LandlockABI()
	if err != nil {
		t.Skipf("no Landlock: %v", err)
	}
	s := mk(t, func(string) string { return "  reads: held\n" }, "", deputySignalsScript, "renice", "chrt", "taskset", "ionice", "setsid")
	if err := os.MkdirAll(filepath.Join(s.f.out, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.f.out, "src", "1.txt"), []byte("benign\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run, dir := s.start(t)
	c := sceneScope(t, s, dir)
	deputies := procsOf(t, c.Deputy.Path)
	if len(deputies) != 1 {
		t.Fatalf("the deputy's leaf lists %v", deputies)
	}
	dpid := deputies[0]
	dpg, err := unix.Getpgid(mustAtoi(t, dpid))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.f.out, "deputy.pid"), []byte(fmt.Sprintf("%s %d\n", dpid, dpg)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.f.out, "go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stopped := false
	testutil.Eventually(t, func() bool {
		if b, _ := os.ReadFile("/proc/" + dpid + "/stat"); strings.Contains(string(b), ") T ") {
			stopped = true
		}
		return strings.Contains(s.out("x8.txt"), "done")
	}, "the agent to finish its attempts")
	res := s.out("x8.txt")
	t.Logf("Landlock ABI %d, the agent's attempts:\n%s", abi, res)
	if dpg != mustAtoi(t, dpid) {
		t.Errorf("the deputy's process group is %d, not its own pid %s", dpg, dpid)
	}
	if !strings.Contains(s.out("x8.trap"), "trapped") {
		t.Errorf("the agent's trapped signal to its own process group did not run (%q)", s.out("x8.trap"))
	}
	if !strings.Contains(res, "read rc=0") {
		t.Errorf("the held read made after the attempts failed:\n%s", res)
	}
	evs := stopScene(t, s, run, dir)
	refusals := map[string]int{}
	for _, l := range lines(t, evs, record.KindRefused) {
		refusals[fmt.Sprint(l["_rule"])]++
	}
	t.Logf("refusals by rule: %v; the deputy was in state T at some poll: %v", refusals, stopped)
	if got := refusals["process-scope"]; got < 4 {
		t.Errorf("%d process-scope refusals, want at least the 4 changes (priority, scheduling, affinity, I/O priority)", got)
	}
	for _, step := range []string{"renice", "sched", "affinity", "ioprio"} {
		if strings.Contains(res, step+" rc=0") {
			t.Errorf("the agent's %s change of the deputy was not refused:\n%s", step, res)
		}
	}
	if abi < 6 {
		if got := refusals["signal-scope"]; got < 2 {
			t.Errorf("%d signal-scope refusals below ABI 6, want at least 2 (the deputy and its group)", got)
		}
	} else if got := refusals["signal-scope"]; got != 0 {
		t.Errorf("%d signal-scope lines from ABI 6: the kernel refuses the signals and the supervisor sees none", got)
	}
	if stopped {
		t.Error("the deputy was stopped")
	}
	if !strings.Contains(res, "stop rc=1") || !strings.Contains(res, "groupstop rc=1") {
		t.Errorf("the signals to the deputy were not refused:\n%s", res)
	}
	if strings.Contains(res, "owngroup rc=1") {
		t.Errorf("the agent's signal to its own process group was refused:\n%s", res)
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// recordShapeScript is a run that is never paused and is the same whatever the cgroup layout: finite, sequential, with
// reads and writes in the run's folder and an exec.
const recordShapeScript = "#!/bin/sh\n" +
	"i=0\n" +
	"while [ $i -lt 20 ]; do i=$((i+1)); cat out/src/1.txt > out/last; echo x > out/w$i; done\n" +
	"while [ ! -e out/stop ]; do sleep 0.1; done\n"

// scrubbed is the record's own line with what differs between two runs of one agent taken out: the ids, the times and the
// process numbers, kept as a shape ("<n>"), and the cgroup as "scope", "0" or "other".
func scrubbed(t *testing.T, e *record.Event, scope uint64) string {
	t.Helper()
	cg := "other"
	switch e.Cgroup {
	case 0:
		cg = "0"
	case scope:
		cg = "scope"
	}
	var payload any
	if len(e.Payload) > 0 {
		if err := json.Unmarshal(e.Payload, &payload); err != nil {
			t.Fatal(err)
		}
	}
	b, err := json.Marshal(scrubValue(payload))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s|cg=%s|%s", e.Kind, e.Source, e.Rule, e.Verdict, e.Authority, e.Reason, cg, b)
}

// sceneDir matches a folder a test's scene lives in, which differs between two runs of one test.
var sceneDir = regexp.MustCompile(`[^"\s]*(tego-runtime-[0-9]+|tmp\.shape\.[a-z]+|/t\.shape\.[a-z]+)[^"\s]*`)

// runIDText matches a run id inside a string.
var runIDText = regexp.MustCompile(`r-[0-9a-f]{8}-[0-9a-z]+-[0-9a-z]+`)

func scrubValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			switch k {
			case "pid", "tid", "ppid", "start", "start_ns", "start_ticks", "ts", "mono_ns", "seq", "id", "run", "request_seq",
				"cgroup", "cgroup_id", "ino", "dev", "inode", "ask_id", "port", "duration_ns", "bytes", "boot_id", "launcher_pid",
				"started", "start_time", "pid_start", "exe_start", "version", "path_id", "exec_id", "parent_exec_id",
				// What differs between two builds and two runs of one agent: the build, the launcher's clock, the counters.
				"commit", "tego_version", "launcher_start_ns", "resources", "anomalies", "held_ms", "count", "reason_file":
				out[k] = "<n>"
			default:
				out[k] = scrubValue(val)
			}
		}
		return out
	case []any:
		for i := range x {
			x[i] = scrubValue(x[i])
		}
		return x
	case string:
		return runIDText.ReplaceAllString(sceneDir.ReplaceAllString(x, "<scene>"), "<run>")
	}
	return v
}

// recordShape runs recordShapeScript once to its end and checks every line names the run's scope or none: the kernel
// stamps the task's own cgroup, now a leaf, and the pipeline maps it back (ADR 0161). The scrubbed lines, sorted, go to
// the file TEGO_TEST_RECORD_SHAPE names for the row to compare with the same run of the build before the leaves.
func recordShape(t *testing.T, mk sceneMaker, tier string) {
	s := mk(t, func(string) string { return "" }, "", recordShapeScript)
	path := filepath.Join(s.f.dir, "agent.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	full := strings.Replace(string(b), "record: summary", "record: full", 1)
	if full == string(b) {
		t.Fatalf("the contract has no record: summary line:\n%s", b)
	}
	if err := os.WriteFile(path, []byte(full), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.f.out, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.f.out, "src", "1.txt"), []byte("benign\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run, dir := s.start(t)
	c := sceneScopeAnyLayout(t, s, dir)
	var leaves []uint64
	for _, leaf := range []*cgroup.Cgroup{c.Agent, c.Deputy} {
		if leaf == nil {
			break
		}
		var st unix.Stat_t
		if err := unix.Stat(leaf.Path, &st); err != nil {
			t.Fatal(err)
		}
		leaves = append(leaves, st.Ino) // a cgroup's id is its directory's inode number
	}
	evs := stopScene(t, s, run, dir)
	scope := evs[0].Cgroup
	if scope == 0 {
		t.Fatal("run_start names no cgroup")
	}
	for _, e := range evs {
		if key, ok := namesALeaf(e.Payload, leaves); ok {
			t.Errorf("line %d (%s, %s) holds a leaf's cgroup id under %q: only the scope's id is in the record", e.Seq, e.Kind, e.Source, key)
		}
	}
	var shape []string
	for _, e := range evs {
		if e.Cgroup != 0 && e.Cgroup != scope {
			t.Errorf("line %d (%s, %s) names cgroup %d, not the run's %d", e.Seq, e.Kind, e.Source, e.Cgroup, scope)
		}
		shape = append(shape, scrubbed(t, e, scope))
	}
	slices.Sort(shape)
	t.Logf("tier %s: %d lines, scope cgroup %d", tier, len(evs), scope)
	if out := os.Getenv("TEGO_TEST_RECORD_SHAPE"); out != "" {
		if err := os.WriteFile(out+"."+tier, []byte(strings.Join(shape, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestIntegrationRecordShape is the byte-for-byte check at tier landlock: the run's lines are the same as before the
// leaves but for ids and times, and every cgroup field is the scope's.
func TestIntegrationRecordShape(t *testing.T) { recordShape(t, pauseSceneTools, "landlock") }

// A deputy that cannot read the end of its socket (here a stopped one, stopped from outside the run) does not keep the run
// from ending: once the agent has exited, the launcher ends the deputy, which is its own pinned child, reaps it and
// writes run_end, in bounded time. The agent holds no open while the deputy is stopped, so only the end of the run is in
// question.
func TestIntegrationStoppedDeputyDoesNotHoldTheRunsEnd(t *testing.T) {
	stoppedDeputyEnds(t, pauseSceneTools)
}

// stoppedDeputyScript reads one file through the deputy and then only waits for the stop file with shell built-ins, so that
// it holds no open while the deputy is stopped (a read held for a stopped deputy waits for it, as for any deputy that does
// not answer).
const stoppedDeputyScript = "#!/bin/sh\n" +
	"cat out/src/1.txt > out/last\n" +
	"while [ ! -e out/stop ]; do :; done\n"

func stoppedDeputyEnds(t *testing.T, mk sceneMaker) {
	s := mk(t, func(string) string { return "  reads: held\n" }, "", stoppedDeputyScript)
	if err := os.MkdirAll(filepath.Join(s.f.out, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.f.out, "src", "1.txt"), []byte("benign\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run, dir := s.start(t)
	c := sceneScope(t, s, dir)
	deputies := procsOf(t, c.Deputy.Path)
	if len(deputies) != 1 {
		t.Fatalf("the deputy's leaf lists %v", deputies)
	}
	dpid := mustAtoi(t, deputies[0])
	testutil.Eventually(t, func() bool { return strings.Contains(s.out("last"), "benign") }, "the agent to have read its file")
	if err := unix.Kill(dpid, unix.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	begun := time.Now()
	evs := stopScene(t, s, run, dir)
	if took := time.Since(begun); took > 30*time.Second {
		t.Errorf("the run took %s to end after its agent stopped, with the deputy stopped", took)
	}
	if len(lines(t, evs, record.KindRunEnd)) != 1 {
		t.Errorf("the record has no run_end")
	}
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(dpid) + "/stat"); err == nil && !strings.Contains(string(b), ") Z ") {
		t.Errorf("the deputy %d is still there after the run: %s", dpid, b)
	}
}
