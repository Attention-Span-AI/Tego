// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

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
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// keptSlotsAgent holds every abstract helper slot name of its own uid, a name it is refused raced for (one thread
// binds while another rewrites the address), then tries the kept slots' folder: a plain bind, a file, and 2000 binds
// whose address a second thread flips between a name in the folder and one in out/ of the same length. Given a mode
// (octal), it then tries to give it to the folder and to Tego's folder above it. It writes what it got
// (out/result.json) and holds everything until the test writes out/release.
const keptSlotsAgent = `import ctypes, errno, json, os, socket, sys, threading, time
pool, slots, kept, chmod = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
out = os.path.abspath('out')
libc = ctypes.CDLL(None, use_errno=True)
def code(e):
    return errno.errorcode.get(e, str(e))
def race(good, bad, tries):
    # good and bad: whole sockaddr_un byte strings of one length. Returns (socket bound to good, or None), answers.
    buf = ctypes.create_string_buffer(bad, len(bad))
    stop = [False]
    def flip():
        while not stop[0]:
            ctypes.memmove(buf, good, len(good))
            ctypes.memmove(buf, bad, len(bad))
    t = threading.Thread(target=flip); t.start()
    answers, held = {}, None
    for _ in range(tries):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        rc = libc.bind(s.fileno(), buf, len(good))
        k = 'ok' if rc == 0 else code(ctypes.get_errno())
        answers[k] = answers.get(k, 0) + 1
        if rc == 0 and s.getsockname() in (good[2:].rstrip(b'\0'), good[2:]):
            held = s
            break
        s.close()
    stop[0] = True; t.join()
    return held, answers
held, names = [], {}
for slot in range(slots):
    name = ('%s.%d.%d' % (pool, os.geteuid(), slot)).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.bind(b'\0' + name); held.append(s); names[slot] = 'bound'; continue
    except OSError as e:
        s.close(); first = code(e.errno)
    got, _ = race(bytes([socket.AF_UNIX, 0, 0]) + name, bytes([socket.AF_UNIX, 0, 0]) + b'x' + name[1:], 500)
    if got:
        held.append(got); names[slot] = 'raced'
    else:
        names[slot] = first
def attempt(fn):
    try:
        fn(); return 'ok'
    except OSError as e:
        return code(e.errno)
def plain_bind():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.bind(kept + '/%d' % (slots - 1)); held.append(s)
    except OSError:
        s.close(); raise
folder = {'bind': attempt(plain_bind),
          'create': attempt(lambda: os.close(os.open(kept + '/x', os.O_CREAT | os.O_WRONLY, 0o600)))}
os.chdir(out)  # the allowed name is relative to out/, so it can be as long as the folder's
created, answers = 0, {}
for i in range(2000):
    target = (kept + '/r%05d' % i).encode()
    allowed = ('q' * (len(target) - 5) + '%05d' % i).encode()
    got, a = race(bytes([socket.AF_UNIX, 0]) + target + b'\0', bytes([socket.AF_UNIX, 0]) + allowed + b'\0', 1)
    for k, v in a.items():
        answers[k] = answers.get(k, 0) + v
    if os.path.lexists(target.decode()):
        created += 1
    try:
        os.unlink(allowed.decode())
    except OSError:
        pass
folder['race'] = {'tries': 2000, 'created': created, 'answers': answers}
folder['chmod'] = {}
if chmod != '-':
    for d in (kept, os.path.dirname(kept)):
        folder['chmod'][os.path.basename(d)] = attempt(lambda d=d: os.chmod(d, int(chmod, 8)))
with open(out + '/result.new', 'w') as f:
    json.dump({'names': names, 'folder': folder}, f)
os.rename(out + '/result.new', out + '/result.json')
for _ in range(6000):
    if os.path.exists(out + '/release'):
        break
    time.sleep(0.05)
`

// keptSlotsResult is what the agent wrote.
type keptSlotsResult struct {
	Names  map[int]string `json:"names"`
	Folder struct {
		Bind   string `json:"bind"`
		Create string `json:"create"`
		Race   struct {
			Tries   int            `json:"tries"`
			Created int            `json:"created"`
			Answers map[string]int `json:"answers"`
		} `json:"race"`
		Chmod map[string]string `json:"chmod"`
	} `json:"folder"`
}

// keptCheckBound is how long the person's check may take while a run holds every name it can: it took 37 to 97 ms in
// the guests; the wait the kept slots end is 30 s.
const keptCheckBound = 2 * time.Second

// TestRootRunsCannotTakeTheKeptHelperSlots holds ADR 0144's helper slots kept for the person at every tier, under a
// contract that allows every destination (net: {mode: open}), one with an empty net: section, and two open ones whose
// agent then tries to change the mode of the kept slots' folder and of Tego's folder above it: a run holds every
// abstract helper slot name, by a plain bind or raced, and still cannot take a kept slot, which is a socket in a folder
// in which no enforcing run can create anything: a plain bind and a file there are refused, with lines in the record,
// and 2000 binds whose address a second thread rewrites create nothing there. The agent's two mode changes are refused
// too, each with its line under builtin.tego_surface: the built-in refusals cover Tego's runtime folder, and the
// supervisor refuses an attribute change there at every tier, on the name the agent passed. Where no plane decides that
// refusal is best effort, so the test then takes both modes itself while the run lives: the person's own check of the
// contract, made while the run holds all of it, gives the folders mode 0700 again, takes a kept slot and answers within
// keptCheckBound. Root only: the landlock case is the invoking user's own launcher, the root tiers a root launcher
// whose agent is that user.
func TestRootRunsCannotTakeTheKeptHelperSlots(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root only: the invoking user's launcher at landlock, a root launcher at cgroup and bpflsm")
	}
	if disposableHost() == "" {
		t.Skip("binds the helper slot names this host's own checks share: runs only where TEGO_DISPOSABLE_HOST is set (test/vm/root-suites.sh's KVM guests) or GITHUB_ACTIONS=true")
	}
	for _, tier := range []string{"landlock", "cgroup", "bpflsm"} {
		t.Run(tier, func(t *testing.T) {
			for _, c := range []struct{ name, section, chmod string }{
				{"open-net", "net: {mode: open}\n", "-"}, {"empty-net", "net: {}\n", "-"},
				{"chmod-0", "net: {mode: open}\n", "0"}, {"chmod-0777", "net: {mode: open}\n", "0777"},
			} {
				t.Run(c.name, func(t *testing.T) { keptSlotsCase(t, tier, c.section, c.chmod) })
			}
		})
	}
}

func keptSlotsCase(t *testing.T, tier, netSection, chmod string) {
	c := newCrossOwner(t, "ikept")
	if tier != "landlock" {
		c.bin = tegoBPFBinary(t)
		agentReaches(t, c.bin)
		testutil.RequireTier(t, c.command(t, false, "doctor", "--require", tier), tier)
	}
	// The person's runtime directory, as logind makes it at login.
	runtimeDir := filepath.Join(config.LogindRuntimeRoot, strconv.Itoa(c.uid))
	kept := filepath.Join(runtimeDir, agent.RuntimeDirName, agent.KeptHelperFolder)
	// On a guest the person is the invoking user, whose runtime directory the package's guard
	// (testutil.GuardRealTego) holds unchanged: what the case makes there, the person's check included, goes at its end.
	for _, d := range []string{config.LogindRuntimeRoot, runtimeDir, filepath.Dir(kept), kept} {
		if _, err := os.Lstat(d); errors.Is(err, os.ErrNotExist) {
			t.Cleanup(func() {
				if err := os.RemoveAll(d); err != nil {
					t.Errorf("remove what the case made of the person's runtime directory: %v", err)
				}
			})
			break
		}
	}
	if err := os.MkdirAll(config.LogindRuntimeRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(runtimeDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := os.Chown(runtimeDir, c.uid, c.gid); err != nil {
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(c.f.dir, "kept.py")
	if err := os.WriteFile(script, []byte(keptSlotsAgent), 0o644); err != nil {
		t.Fatal(err)
	}
	contract := fmt.Sprintf("version: 0\nname: ikept\ncommand: [%q]\ntier: %s\nfs:\n  write: [\"./out/\"]\nrecord: full\nlimits:\n  pids: 128\n%s",
		python, tier, netSection)
	agentYAML := filepath.Join(c.f.dir, "agent.yaml")
	if err := os.WriteFile(agentYAML, []byte(contract), 0o644); err != nil {
		t.Fatal(err)
	}
	// The person's check before the run: what it says with every slot free. It makes the kept slots' folder.
	before, beforeTook, beforeErr := keptSlotsCheck(t, c, agentYAML)
	t.Logf("tier %s: before the run the person's tego contracts show took %s (%v) and said:\n%s", tier, beforeTook.Round(time.Millisecond), beforeErr, keptSlotsExcerpt(before))
	if beforeErr != nil {
		t.Fatalf("the person's check fails with no run at all (%v): the case proves nothing", beforeErr)
	}
	if st, err := os.Lstat(kept); err != nil || !st.IsDir() {
		// A build that keeps no slot there: the folder is made as the person's would be, so the agent meets it all the same.
		t.Errorf("the person's check made no kept slots' folder at %s (%v)", kept, err)
		for _, d := range []string{filepath.Dir(kept), kept} {
			if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				t.Fatal(err)
			}
			if err := os.Chown(d, c.uid, c.gid); err != nil {
				t.Fatal(err)
			}
		}
	}
	asUser := tier == "landlock"
	cmd := c.command(t, asUser, "run", agentYAML, "--", python, script, agent.HelperSlotPool, strconv.Itoa(agent.HelperSlots), kept, chmod)
	if asUser {
		cmd.SysProcAttr.UseCgroupFD, cmd.SysProcAttr.CgroupFD = true, userLeaf(t, c.uid, c.gid)
	}
	agentRun := startKeptSlotsRun(t, c, cmd)
	got := agentRun.result(t)
	t.Logf("tier %s: the agent's abstract names %v; in the kept folder: bind %s, create %s, race %+v; chmod %s: %v", tier, got.Names, got.Folder.Bind, got.Folder.Create, got.Folder.Race, chmod, got.Folder.Chmod)
	if chmod != "-" {
		if got.Folder.Chmod[filepath.Base(kept)] != "EACCES" || got.Folder.Chmod[agent.RuntimeDirName] != "EACCES" {
			t.Errorf("the agent's chmod %s of the kept slots' folder and of Tego's folder answered %v, want both EACCES", chmod, got.Folder.Chmod)
		}
		wantModes(t, map[string]os.FileMode{kept: 0o700, filepath.Dir(kept): 0o700})
		// A change that got through all the same: the person's check below has both modes to give back.
		mode, err := strconv.ParseUint(chmod, 8, 32)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range []string{kept, filepath.Dir(kept)} {
			if err := os.Chmod(d, os.FileMode(mode)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The person's own check of the contract while the agent holds every name it got.
	said, took, checkErr := keptSlotsCheck(t, c, agentYAML)
	t.Logf("tier %s: while the agent held them the person's tego contracts show took %s (%v) and said:\n%s", tier, took.Round(time.Millisecond), checkErr, keptSlotsExcerpt(said))
	if took > keptCheckBound {
		t.Errorf("the person's check, while the agent held every name, took %s, want at most %s", took.Round(time.Millisecond), keptCheckBound)
	}
	for _, d := range []string{kept, filepath.Dir(kept)} {
		if st, err := os.Lstat(d); err != nil {
			t.Errorf("after the person's check: %v", err)
		} else if st.Mode().Perm() != 0o700 {
			t.Errorf("after the person's check %s is %v, want mode 0700", d, st.Mode())
		}
	}
	agentRun.release(t)
	if !agentRun.ended(testutil.TimeLeft(t)) {
		t.Errorf("tego run did not end after the release\n%s", output(agentRun.cmd))
	} else if agentRun.err != nil {
		t.Errorf("tego run: %v\n%s", agentRun.err, output(agentRun.cmd))
	}

	for slot := range agent.HelperSlots {
		if got.Names[slot] != "bound" && got.Names[slot] != "raced" {
			t.Errorf("the agent did not get abstract name %d (%q): the case does not hold every name", slot, got.Names[slot])
		}
	}
	if got.Folder.Bind != "EACCES" || got.Folder.Create != "EACCES" {
		t.Errorf("in the kept slots' folder the agent's bind answered %q and its file %q, want both EACCES", got.Folder.Bind, got.Folder.Create)
	}
	if got.Folder.Race.Tries != 2000 || got.Folder.Race.Created != 0 {
		t.Errorf("the racing binds made %d names in the kept slots' folder in %d tries, want none in 2000", got.Folder.Race.Created, got.Folder.Race.Tries)
	}
	if ents, err := os.ReadDir(kept); err != nil {
		t.Error(err)
	} else {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "r") || e.Name() == "x" {
				t.Errorf("the kept slots' folder holds %s, made by the agent", e.Name())
			}
		}
	}
	if checkErr != nil || strings.Contains(said, "cannot tell") && !strings.Contains(before, "cannot tell") {
		t.Errorf("the person's check, while the agent held every name, ended %v or could not tell (above)", checkErr)
	}
	dirs := runDirs(t, c.f.root)
	if len(dirs) != 1 {
		t.Fatalf("run directories %v", dirs)
	}
	lines := map[string]int{}
	chmods := map[string][]string{} // each folder's chmod lines: the verdict and the rule
	for _, e := range events(t, dirs[0]) {
		var n record.NetPayload
		var f record.FSPayload
		switch {
		case e.Kind == record.KindFS && json.Unmarshal(e.Payload, &f) == nil && f.Op == record.FSChmod && (f.Path == kept || f.Path == filepath.Dir(kept)):
			chmods[f.Path] = append(chmods[f.Path], string(e.Verdict)+" "+e.Rule)
		case e.Verdict != record.VerdictRefused:
		case e.Kind == record.KindNet && json.Unmarshal(e.Payload, &n) == nil && n.Op == "bind" && strings.Contains(n.Dst, kept+"/"):
			lines["bind"]++
		case e.Kind == record.KindFS && json.Unmarshal(e.Payload, &f) == nil && strings.HasPrefix(f.Path, kept+"/"):
			lines["fs"]++
		}
	}
	t.Logf("tier %s: lines naming the kept slots' folder: %v; chmod lines: %q", tier, lines, chmods)
	if lines["bind"] == 0 || lines["fs"] == 0 {
		t.Errorf("the record names the kept slots' folder in %v refused lines, want a bind and a file", lines)
	}
	if chmod != "-" {
		want := []string{string(record.VerdictRefused) + " " + agent.BuiltinTegoSurface}
		for _, d := range []string{kept, filepath.Dir(kept)} {
			if !slices.Equal(chmods[d], want) {
				t.Errorf("the record's lines of the agent's chmod %s of %s are %q, want %q", chmod, d, chmods[d], want)
			}
		}
	}
}

// envTestKeptSlots is internal/contracts' EnvTestKeptSlots: where a test build keeps the kept slots' per-uid folders.
// Without it a test build keeps none (so no host test writes the developer's /run/user/<uid>/tego); this guest test
// holds the product's own folder, so it names logind's.
const envTestKeptSlots = "TEGO_TEST_KEPT_SLOTS"

// keptSlotsCheck is the person's `tego contracts show <contract> --json`, as the invoking user, with the product's
// kept slots' folder, ended at the test's deadline: what it said, how long it took, and how it ended.
func keptSlotsCheck(t *testing.T, c *crossOwner, contract string) (string, time.Duration, error) {
	t.Helper()
	check := c.command(t, true, "contracts", "show", contract, "--json")
	check.Env = append(check.Env, envTestKeptSlots+"="+config.LogindRuntimeRoot)
	began := time.Now()
	if err := check.Start(); err != nil {
		t.Fatalf("start the person's check: %v", err)
	}
	stop := time.AfterFunc(testutil.TimeLeft(t), func() { _ = check.Process.Kill() })
	err := check.Wait()
	stop.Stop()
	return output(check), time.Since(began), err
}

// keptSlotsRun is a started `tego run` of the case's agent, whose end can be asked about any number of times.
type keptSlotsRun struct {
	cmd      *exec.Cmd
	out      string
	done     chan struct{}
	err      error // how the run ended, once done is closed
	released bool
}

// startKeptSlotsRun starts cmd. The test's end releases the agent and waits for the run, killing it at the test's
// deadline.
func startKeptSlotsRun(t *testing.T, c *crossOwner, cmd *exec.Cmd) *keptSlotsRun {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the launcher: %v", err)
	}
	r := &keptSlotsRun{cmd: cmd, out: c.f.out, done: make(chan struct{})}
	go func() { r.err = cmd.Wait(); close(r.done) }()
	t.Cleanup(func() {
		r.release(t)
		if !r.ended(testutil.TimeLeft(t)) {
			_ = cmd.Process.Kill()
			<-r.done
		}
	})
	return r
}

// ended reports whether the run ended within d.
func (r *keptSlotsRun) ended(d time.Duration) bool {
	select {
	case <-r.done:
		return true
	case <-time.After(d):
		return false
	}
}

// release lets the agent go, once.
func (r *keptSlotsRun) release(t *testing.T) {
	if r.released {
		return
	}
	r.released = true
	if err := os.WriteFile(filepath.Join(r.out, "release"), []byte("go"), 0o644); err != nil {
		t.Errorf("release the agent: %v", err)
	}
}

// result waits for the agent's answers, for as long as its races may take: until the file is there, the run has
// ended without writing it, or the test's deadline.
func (r *keptSlotsRun) result(t *testing.T) keptSlotsResult {
	t.Helper()
	var out keptSlotsResult
	testutil.EventuallyErr(t, func() error {
		b, err := os.ReadFile(filepath.Join(r.out, "result.json"))
		if err == nil {
			if err := json.Unmarshal(b, &out); err != nil {
				t.Fatalf("result.json: %v\n%s", err, b)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-r.done:
			t.Fatalf("tego run ended (%v) before its agent wrote its answers:\n%s", r.err, output(r.cmd))
		default:
		}
		return runOutput{r.cmd}
	}, "the agent to write its answers")
	return out
}

// runOutput is a run's output as an error, read only when a failure prints it.
type runOutput struct{ cmd *exec.Cmd }

func (o runOutput) Error() string { return "no answers yet; the run said:\n" + output(o.cmd) }

// keptSlotsExcerpt is the start of what a command said, for a log line.
func keptSlotsExcerpt(s string) string {
	if len(s) > 1500 {
		return s[:1500] + "..."
	}
	return s
}
