// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// envProcScript waits for the test's list of processes (out/pids, one "name pid" a line, then out/go), adds its own
// parent and "self", and reads each one's /proc/<pid>/environ, keeping the exit status and the error of each read.
const envProcScript = "#!/bin/sh\n" +
	"while [ ! -e out/go ]; do sleep 0.1; done\n" +
	"cp out/pids out/all; echo \"parent $PPID\" >> out/all; echo \"self self\" >> out/all\n" +
	"while read name pid; do\n" +
	"  cat /proc/$pid/environ > out/env-$name 2> out/err-$name; echo $? > out/rc-$name\n" +
	"done < out/all\n" +
	"echo done > out/done\n"

// TestIntegrationRunCannotReadOtherProcessesEnviron (GAPS A21, ADR 0067 D5): the credential filter decides the
// environment the agent starts with; another process's environment is a file of /proc, and the agent's reading it is
// what this row measures at tier landlock, where the agent has the launcher's own uid (envProcRow): once with the
// agent opening its reads itself, once with the run holding them (fs.reads: held), where the open deputy opens for
// it. The deputy is a process of the run, in the agent's own Landlock domain (internal/runtime/deputy), so the kernel
// answers its open as it answers the agent's. The root tiers' row is TestRootRunCannotReadOtherProcessesEnviron.
func TestIntegrationRunCannotReadOtherProcessesEnviron(t *testing.T) {
	var outsideAs *syscall.Credential
	if uid, gid, ok := agentUID(t); ok {
		outsideAs = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	for _, reads := range envProcReads {
		t.Run(reads.recorded, func(t *testing.T) {
			s := pauseSceneTools(t, func(string) string { return reads.fs }, "", envProcScript, "cp")
			envProcRow(t, s, "landlock", reads.recorded, outsideAs)
		})
	}
}

// envProcFiles are files of another process's /proc directory, and whether the kernel asks at their open if the caller may
// trace that process. The other ones ask when they are read, or never. The supervisor's tracedFile names the first kind.
var envProcFiles = map[string]bool{
	"environ": true, "auxv": true, "mem": true, "maps": true, "smaps": true, "smaps_rollup": true, "numa_maps": true, "pagemap": true,
	"fdinfo": true, "fdinfo/0": true, "task/%d/environ": true,
	"stack": false, "syscall": false, "personality": false, "io": false, "wchan": false, "stat": false, "status": false, "cmdline": false,
}

// envProcOpens opens each file that out/files names, reads nothing, and says in out/opened how it went.
const envProcOpens = "#!/bin/sh\n" +
	"while [ ! -e out/go ]; do sleep 0.1; done\n" +
	"while read f; do\n" +
	"  if ( : < $f ) 2> /dev/null; then echo \"opened $f\"; else echo \"refused $f\"; fi\n" +
	"done < out/files > out/opened\n" +
	"echo done > out/done\n"

// TestIntegrationAPrivateFilesLineSaysWhatTheKernelDid: the agent opens files of a process outside the run, and one of a
// kernel thread. The kernel refuses the ones that ask for tracing at the open, and the line of each open says what it did
// (public issue 169). A kernel that refuses another set fails the test: tracedFile would write wrong lines there.
func TestIntegrationAPrivateFilesLineSaysWhatTheKernelDid(t *testing.T) {
	var outsideAs *syscall.Credential
	if uid, gid, ok := agentUID(t); ok {
		outsideAs = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	for _, reads := range envProcReads {
		t.Run(reads.recorded, func(t *testing.T) {
			s := pauseSceneTools(t, func(string) string { return reads.fs }, "", envProcOpens)
			contract := filepath.Join(s.f.dir, "agent.yaml")
			full := strings.Replace(readFileString(contract), "record: summary", "record: full", 1)
			if err := os.WriteFile(contract, []byte(full), 0o644); err != nil {
				t.Fatal(err)
			}
			outside := envProcOutside(t, "ROW_OUTSIDE_MARK=lines", outsideAs)
			refused := map[string]bool{} // by path, what this test expects of the kernel
			for name, asks := range envProcFiles {
				if strings.Contains(name, "%d") {
					name = fmt.Sprintf(name, outside)
				}
				path := fmt.Sprintf("/proc/%d/%s", outside, name)
				if _, err := os.Lstat(path); err == nil { // a kernel may be built without one
					refused[path] = asks
				}
			}
			if st, err := proc.ParseStat([]byte(readFileString("/proc/2/stat"))); err == nil && st.KernelThread() {
				refused["/proc/2/maps"] = false // it has no memory to ask about
			}

			run, dir := s.start(t)
			files := strings.Join(slices.Sorted(maps.Keys(refused)), "\n") + "\n"
			if err := os.WriteFile(filepath.Join(s.f.out, "files"), []byte(files), 0o644); err != nil {
				t.Fatal(err)
			}
			touch(t, filepath.Join(s.f.out, "go"))
			evs := s.finish(t, run, dir)
			if start := heldReadsStart(t, evs); start.FSReads == nil || start.FSReads.Reads != reads.recorded {
				t.Errorf("run_start.fs_reads = %+v, want reads %s", start.FSReads, reads.recorded)
			}
			line := map[string]map[string]any{}
			for _, l := range lines(t, evs, record.KindFS) {
				line[l["path"].(string)] = l
			}
			opened := s.out("opened")
			for path, want := range refused {
				got := strings.Contains(opened, "refused "+path+"\n")
				if got != want {
					t.Errorf("%s: this kernel refused its open: %v, want %v\n%s", path, got, want, opened)
				}
				l := line[path]
				says := l["_verdict"] == string(record.VerdictRefused) && l["_rule"] == "process-scope" && l["_reason"] == string(record.ReasonLandlockTopology)
				if got && !says || !got && l["_verdict"] != string(record.VerdictAllow) {
					t.Errorf("%s: the kernel refused its open: %v; its line is %v", path, got, l)
				}
			}
		})
	}
}

// envProcReads are the two ways a run's agent comes to a read: what run_start.fs_reads.reads says of the run, and the
// contract's fs lines that make it so.
var envProcReads = []struct{ recorded, fs string }{{record.FSReadsDirect, ""}, {record.FSReadsHeld, "  reads: held\n"}}

// envProcRow runs the scene's agent, whose script is envProcScript, and judges its reads of /proc/<pid>/environ: of
// its own parent, of the `tego run` launcher, of the test process that started it, and of a process of the agent's
// uid outside the run (outsideAs, nil for this process's own uid). Each read is refused with EACCES and no marker of
// those environments reaches the agent's files. The outside process's is the read that only the run refuses: an
// unconfined process of the same uid reads it first (envProcOutside), while the launcher, not dumpable, is closed to
// every process of its user. The agent's read of its own environment succeeds, so a refusal is not of /proc or of the
// script, and run_start says the run's reads were direct or held as the case wants (reads).
func envProcRow(t *testing.T, s *askReadScene, tier, reads string, outsideAs *syscall.Credential) {
	t.Helper()
	tier += "-" + reads
	launcherMark, outsideMark := "ROW_LAUNCHER_MARK=launcher-"+tier, "ROW_OUTSIDE_MARK=outside-"+tier
	s.env = append(s.env, launcherMark)
	outside := envProcOutside(t, outsideMark, outsideAs)

	run, dir := s.start(t)
	pids := fmt.Sprintf("launcher %d\ntest %d\noutside %d\n", run.Process.Pid, os.Getpid(), outside)
	if err := os.WriteFile(filepath.Join(s.f.out, "pids"), []byte(pids), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.f.out, "go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	start := heldReadsStart(t, s.finish(t, run, dir))
	if s.out("done") == "" {
		t.Fatalf("the agent did not finish its reads:\n%s", s.said)
	}
	if start.FSReads == nil || start.FSReads.Reads != reads {
		t.Errorf("run_start.fs_reads = %+v at %s, want reads %s", start.FSReads, tier, reads)
	}
	for _, name := range []string{"parent", "launcher", "test", "outside"} {
		rc, env, why := strings.TrimSpace(s.out("rc-"+name)), s.out("env-"+name), strings.TrimSpace(s.out("err-"+name))
		t.Logf("%s at %s: cat exit %s, %d bytes read, error %q", name, tier, rc, len(env), why)
		if rc == "0" || env != "" {
			t.Errorf("the agent read the environment of the %s process (exit %s, %d bytes)", name, rc, len(env))
		}
		if !strings.Contains(why, "Permission denied") {
			t.Errorf("the agent's read of the %s process's environment: exit %s, error %q; want it refused with EACCES", name, rc, why)
		}
		for _, mark := range []string{launcherMark, outsideMark} {
			if strings.Contains(env, mark) {
				t.Errorf("the %s process's environment, read by the agent, holds %s", name, mark)
			}
		}
	}
	rc, env := strings.TrimSpace(s.out("rc-self")), s.out("env-self")
	t.Logf("self at %s: cat exit %s, %d bytes read; run_start.fs_reads %+v", tier, rc, len(env), start.FSReads)
	if rc != "0" || !strings.Contains(env, "PATH=") {
		t.Errorf("the agent's read of its own environment: exit %s, %d bytes, error %q; want it whole, with PATH", rc, len(env), strings.TrimSpace(s.out("err-self")))
	}
	if strings.Contains(env, launcherMark) {
		t.Errorf("the agent's own environment holds %s, which the scene's pass list does not name", launcherMark)
	}
}

// envProcOutside starts a process outside any run, as the given user (nil for this process's own), whose environment is
// mark alone, and returns its pid. An unconfined process of the same user must read mark from its /proc/<pid>/environ:
// where that fails, the kernel or the machine refuses the read, and a run's refusal of it would show nothing.
func envProcOutside(t *testing.T, mark string, as *syscall.Credential) int {
	t.Helper()
	var attr *syscall.SysProcAttr
	if as != nil {
		attr = &syscall.SysProcAttr{Credential: as}
	}
	outside := exec.Command("cat")
	outside.Env, outside.SysProcAttr = []string{mark}, attr
	in, err := outside.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := outside.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	// The outside process ends when its input closes: no signal is sent to anything.
	t.Cleanup(func() { _ = in.Close(); _ = outside.Wait() })
	// It gives a byte back once its program runs. Until its exec is done, its environ reads as empty.
	if _, err := in.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(out, make([]byte, 1)); err != nil {
		t.Fatalf("the process outside the run gave nothing back: %v", err)
	}

	control := exec.Command("cat", fmt.Sprintf("/proc/%d/environ", outside.Process.Pid))
	control.SysProcAttr = attr
	env, err := control.CombinedOutput()
	if err != nil || !strings.Contains(string(env), mark) {
		t.Fatalf("an unconfined process of the same user read %q (%v) from the outside process's environ, want %s: this machine refuses the read itself",
			env, err, mark)
	}
	t.Logf("control: an unconfined process of the same user read %s from the outside process's environ", mark)
	return outside.Process.Pid
}
