// SPDX-License-Identifier: Apache-2.0

//go:build integration

package runtime

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// launcherMemoryContract runs sleep: the agent only has to outlive the launcher's steady-state sample.
const launcherMemoryContract = `version: 0
name: launcher-memory
command: ["sleep", "7"]
exec:
  allow: ["sleep"]
env:
  pass: ["PATH", "HOME"]
record: full
`

// launcherMemoryBoundKB bounds a tier-1 launcher's anonymous memory once its agent has run for a few seconds. The
// figure measured when this was written is about 16 MB; the bound leaves room for a slower machine's garbage and
// fails a change that makes the launcher hold several times what it did (a tier-2 launcher's start peaks near twice
// its steady memory; the guest row of public issue 67 reads that per phase from the same samples).
const launcherMemoryBoundKB = 48 << 10

// memSamples reads the lines of a launcher's memory file (internal/platform/startphase/memhooks.go).
func memSamples(t *testing.T, path string) map[string]map[string]uint64 {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]uint64{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := map[string]uint64{}
		var at string
		for _, kv := range strings.Fields(line) {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			if k == "at" {
				at = v
				continue
			}
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				t.Fatalf("memory line %q: %v", line, err)
			}
			fields[k] = n
		}
		out[at] = fields
	}
	return out
}

// TestIntegrationLauncherMemoryIsSampledAndBounded runs a real tier-1 launcher built with the test hooks and reads
// what it wrote about its own memory (TEGO_TEST_PHASE_MEM): a sample at every start phase, at the agent's release
// and a few seconds later, and a heap profile at each of the last two. It is the in-tree way to look at where a
// launcher's memory is (go tool pprof on the profile) and it holds the tier-1 launcher's resident anonymous memory
// to a bound.
func TestIntegrationLauncherMemoryIsSampledAndBounded(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // tego refuses a machine config in a group-writable directory
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "tego")
	build := exec.Command("go", "build", "-tags", "tegotesthooks", "-o", bin, "github.com/attention-span-ai/tego/cmd/tego")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v: %s", err, out)
	}
	project, memdir, ledger := filepath.Join(dir, "project"), filepath.Join(dir, "mem"), filepath.Join(dir, "ledger")
	for _, d := range []string{project, memdir, ledger} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(project, "agent.yaml"), []byte(launcherMemoryContract), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("version: 0\nledger_root: "+ledger+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := testutil.TegoEnv(t, dir, "TEGO_CONFIG="+cfg, "HOME="+dir)
	doctor := exec.Command(bin, "doctor", "--require", "landlock")
	doctor.Env = env
	testutil.RequireTier(t, doctor, "landlock")
	run := exec.Command(bin, "run", "--tier", "landlock", filepath.Join(project, "agent.yaml"))
	run.Dir = project
	run.Env = append(env, "TEGO_TEST_PHASE_MEM="+memdir)
	// TEGO_TEST_LAUNCHER_ENV adds KEY=VALUE words (GOGC=50, GOMAXPROCS=4) to the launcher's environment: the
	// way to read what a Go runtime setting does to the start's peak before anyone sets it (public issue 67).
	run.Env = append(run.Env, strings.Fields(os.Getenv("TEGO_TEST_LAUNCHER_ENV"))...)
	done := make(chan struct{})
	var out []byte
	var runErr error
	go func() { out, runErr = run.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Minute):
		_ = run.Process.Kill()
		<-done
		t.Fatal("the launcher did not end within two minutes")
	}
	if runErr != nil {
		t.Fatalf("tego run: %v\n%s", runErr, out)
	}
	files, _ := filepath.Glob(filepath.Join(memdir, "*-run.mem"))
	if len(files) != 1 {
		t.Fatalf("want one memory file of the launcher, found %v", files)
	}
	s := memSamples(t, files[0])
	for _, at := range []string{"init", "end:compile", "mark:agent-released", "steady"} {
		if s[at] == nil {
			t.Fatalf("no memory sample %q in %s", at, files[0])
		}
	}
	steady := s["steady"]
	var peak uint64
	for _, fields := range s {
		peak = max(peak, fields["hwm"])
	}
	t.Logf("launcher peak resident memory %d kB; compose ended at %d ms, agent released at %d ms, %d collections by then",
		peak, s["end:compose"]["ms"], s["mark:agent-released"]["ms"], s["mark:agent-released"]["numgc"])
	t.Logf("launcher memory at tier landlock, kB: init anon %d; compiled anon %d heap %d; agent released anon %d heap %d; "+
		"steady anon %d file %d shmem %d, heap %d of %d held, %d goroutines",
		s["init"]["anon"], s["end:compile"]["anon"], s["end:compile"]["heap_alloc"], s["mark:agent-released"]["anon"],
		s["mark:agent-released"]["heap_alloc"], steady["anon"], steady["file"], steady["shmem"], steady["heap_alloc"],
		steady["heap_inuse"], steady["goroutines"])
	if steady["anon"] == 0 || steady["anon"] > launcherMemoryBoundKB {
		t.Errorf("the launcher's anonymous memory a few seconds into the run is %d kB, want 1 to %d kB", steady["anon"], launcherMemoryBoundKB)
	}
	for _, mark := range []string{"agent-released", "steady"} {
		prof := filepath.Join(memdir, fmt.Sprintf("%s.%s.heap", strings.TrimSuffix(filepath.Base(files[0]), ".mem"), mark))
		if fi, err := os.Stat(prof); err != nil || fi.Size() == 0 {
			t.Errorf("no heap profile at %s: %v", mark, err)
		}
	}
}
