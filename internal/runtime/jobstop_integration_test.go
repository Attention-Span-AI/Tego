// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/internal/runtime/enforce/landlock"
	"github.com/attention-span-ai/tego/internal/runtime/launch"
	"github.com/attention-span-ai/tego/internal/runtime/supervisor"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// jobShell starts bash as the session leader of p, the way a terminal starts a login shell, with job control on
// (set -m), running script with args. Its jobs, `tego run` among them, are process groups of that session, so a
// stopped tego is reported to it exactly as to an interactive shell. The session ends at cleanup.
func jobShell(t *testing.T, p *pty, env []string, script string, args ...string) *exec.Cmd {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("no bash: %v", err)
	}
	cmd := exec.Command(bash, append([]string{"--norc", "--noprofile", "-c", "set -m\n" + script, "bash"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = p.slave, p.slave, p.slave
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := startWithDefaultStops(cmd); err != nil {
		t.Fatalf("start bash: %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	return cmd
}

// jobStops are the stops a shell's job control is about: a terminal's Ctrl-Z, and a background job's read or write.
var jobStops = []syscall.Signal{syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU}

// sigaction is the kernel's struct sigaction on amd64 and arm64: handler, flags, restorer, mask (launch's
// resetSignals uses the same layout).
type sigaction [4]uint64

// startWithDefaultStops starts cmd with the job stops at their defaults, as a terminal starts a login shell, whatever
// this test process holds. An ignored disposition survives fork and execve, and an in-process tier-2 run (the
// stand-in listeners of tierevents_integration_test.go, runend_integration_test.go and tierhandoff_test.go) ignores
// the three for this whole process, once (launch.HoldJobControl). A shell started after one would hand that on to
// every job it runs, tego included, which is then a launcher started with SIGTSTP ignored and rightly never follows
// its agent's stop (followStops): the terminal showed nothing and the test timed out, whenever -shuffle ran such a
// test first. Each of the three that is ignored here is set to SIG_DFL with a raw rt_sigaction for the length of the
// start only, then put back as it was: the Go runtime tracks no handler for an ignored signal, so nothing it holds
// changes, and a fork in between gets the defaults the shell should have anyway.
func startWithDefaultStops(cmd *exec.Cmd) error {
	var ignored []syscall.Signal
	var saved []sigaction
	defer func() {
		for i, sig := range ignored {
			// Put back what HoldJobControl set. Failing, the stop stays at its default, which no test here relies
			// on being otherwise.
			_ = rtSigaction(sig, &saved[i], nil)
		}
	}()
	for _, sig := range jobStops {
		var old sigaction
		if err := rtSigaction(sig, nil, &old); err != nil {
			return err
		}
		if old[0] != 1 { // SIG_IGN; SIG_DFL and a Go handler both reach the child as SIG_DFL
			continue
		}
		var dfl sigaction // zeroed: SIG_DFL, no flags, an empty mask
		if err := rtSigaction(sig, &dfl, nil); err != nil {
			return err
		}
		ignored, saved = append(ignored, sig), append(saved, old)
	}
	return cmd.Start()
}

// rtSigaction is rt_sigaction(2) with an 8-byte signal set: act, when not nil, replaces sig's action, and old, when
// not nil, receives the action it had.
func rtSigaction(sig syscall.Signal, act, old *sigaction) error {
	if _, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(act)),
		uintptr(unsafe.Pointer(old)), 8, 0, 0); errno != 0 {
		return fmt.Errorf("rt_sigaction(%d): %w", sig, errno)
	}
	return nil
}

// waitOutput waits up to d for re to match what the terminal was sent and returns the first submatch.
func (p *pty) waitOutput(t *testing.T, re *regexp.Regexp, d time.Duration) string {
	t.Helper()
	for end := time.Now().Add(d); ; time.Sleep(10 * time.Millisecond) {
		if m := re.FindSubmatch(p.written()); m != nil {
			return string(m[1])
		}
		if time.Now().After(end) {
			t.Fatalf("the terminal never showed %v; it got %q", re, p.written())
		}
	}
}

// waitRunning waits up to 10 s for pid's /proc state to leave T (stopped).
func waitRunning(t *testing.T, pid int) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); procState(t, pid) == "T"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("pid %d is still stopped", pid)
		}
	}
}

// waitLflag waits up to 5 s for the terminal to be canonical (ICANON set) or not, and returns the lflag it ended on.
func (p *pty) waitLflag(t *testing.T, canonical bool) uint32 {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		tio := p.termios(t)
		if (tio.Lflag&unix.ICANON != 0) == canonical || time.Now().After(end) {
			return tio.Lflag
		}
	}
}

// An interactive agent that stops itself (Claude Code's Ctrl-Z: kill(own pid, SIGTSTP)) stops only itself; tego, the
// shell's job, kept running, so the shell never got the terminal back (G2). Now tego follows its agent: it puts back
// the terminal modes it saved before the agent ran and stops with the same signal, and the shell reports the job
// stopped (148 = 128+SIGTSTP). Continued, tego resumes the agent: in the foreground (fg) with the agent's own modes
// back on the terminal; continued in the background (kill -CONT to tego alone, so nothing else resumes the agent),
// without touching the terminal. Either way the agent finishes and tego exits with its status. Codex and vim stop their
// whole process group instead (kill(0, SIGTSTP)), which tego is in: it comes to the same.
//
// A launcher sharing a terminal with its agent follows the agent's own stop.
func TestIntegrationAStoppedAgentStopsTegoAndResumes(t *testing.T) {
	sleep, err := filepath.EvalSymlinks("/bin/sleep")
	if err != nil {
		t.Skipf("no sleep: %v", err)
	}
	for _, tc := range []struct{ name, mode, stops string }{{"fg", "fg", "$$"}, {"bg", "bg", "$$"}, {"group", "fg", "0"}} {
		t.Run(tc.name, func(t *testing.T) {
			mode := tc.mode
			bin := tegoBinary(t)
			f := newFixture(t, contractFor("ijobstop", []string{"/bin/sh"},
				[]string{"/bin/sh", "/usr/bin/sh", "/bin/sleep", "/usr/bin/sleep", sleep}))
			env := isolatedEnv(t, f)
			p := openPTY(t)
			cooked := p.termios(t)
			agent := `while read -r k v; do [ "$k" = SigIgn: ] && echo "$v" > out/sigign; done < /proc/self/status
echo $$ > out/pid
while [ ! -e out/go ]; do sleep 0.05; done
kill -TSTP ` + tc.stops + `
echo resumed > out/resumed
while [ ! -e out/done ]; do sleep 0.05; done
exit 7`
			resume := `fg; echo "exit=$?"`
			if mode == "bg" {
				// bash's wait answers 148 for a job it has not yet seen continued (its CLD_CONTINUED is asynchronous):
				// asked again until it has.
				resume = `kill -CONT "$pid"; wait "$pid"; rc=$?
while [ "$rc" = 148 ]; do sleep 0.05; wait "$pid"; rc=$?; done
echo "exit=$rc"`
			}
			script := `cd "$2" || exit 99
"$1" run agent.yaml -- /bin/sh -c "$3"
echo "stopped=$? pid=$(jobs -p)"
pid=$(jobs -p)
while [ ! -e out/cont ]; do sleep 0.05; done
` + resume
			jobShell(t, p, env, script, bin, f.dir, agent)

			pidFile := filepath.Join(f.out, "pid")
			waitForFile(t, pidFile, 20*time.Second)
			agentPID := atoiFile(t, pidFile)
			// Under a login shell the agent can stop itself; one that inherited SIGTSTP ignored stops at nothing, and
			// tego, which ignores it too, never follows (startWithDefaultStops).
			mask, err := strconv.ParseUint(strings.TrimSpace(readFileString(filepath.Join(f.out, "sigign"))), 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			if mask&(1<<(uint(syscall.SIGTSTP)-1)) != 0 {
				t.Fatalf("the agent started with SIGTSTP ignored (SigIgn %#x): the job shell handed its jobs an ignored disposition", mask)
			}
			// The agent turns the terminal raw, as a TUI does, and then stops itself.
			raw := cooked
			raw.Lflag &^= unix.ICANON | unix.ECHO
			setTermios(t, p, &raw)
			touch(t, filepath.Join(f.out, "go"))

			got := p.waitOutput(t, regexp.MustCompile(`stopped=(\d+ pid=\d+)`), 20*time.Second)
			status, pidText, _ := strings.Cut(got, " pid=")
			if status != "148" {
				t.Fatalf("the shell saw the job end %s, want 148 (stopped by SIGTSTP)", status)
			}
			tego, _ := strconv.Atoi(pidText)
			t.Cleanup(func() { _ = unix.Kill(-tego, syscall.SIGKILL) }) // the job's group, which the session's end may not reach
			if s := procState(t, tego); s != "T" {
				t.Fatalf("tego is in state %s, want T (stopped)", s)
			}
			if s := procState(t, agentPID); s != "T" {
				t.Fatalf("the agent is in state %s, want T (stopped)", s)
			}
			if tio := p.termios(t); tio.Lflag&unix.ICANON == 0 || tio.Lflag&unix.ECHO == 0 {
				t.Fatalf("the stopped job left the terminal raw (lflag %#x); the shell must get its modes back", tio.Lflag)
			}

			touch(t, filepath.Join(f.out, "cont"))
			waitForFile(t, filepath.Join(f.out, "resumed"), 20*time.Second)
			waitRunning(t, tego)
			// In the foreground the shell's SIGCONT reaches the agent too, which may run before tego puts its modes
			// back, so the raw modes are waited for. In the background only tego resumes the agent, and it does so
			// without touching the terminal, so the modes are already final.
			if lflag := p.waitLflag(t, mode == "bg"); (lflag&unix.ICANON == 0) != (mode == "fg") {
				t.Fatalf("after %s the terminal's lflag is %#x; want the agent's raw modes back only in the foreground", mode, lflag)
			}
			touch(t, filepath.Join(f.out, "done"))
			if code := p.waitOutput(t, regexp.MustCompile(`exit=(\d+)`), 20*time.Second); code != "7" {
				t.Fatalf("tego exited %s, want the agent's 7", code)
			}
		})
	}
}

// launcherDirEnv holds the project folder of a launcher that is a copy of this test binary (runAsLauncher).
const launcherDirEnv = "TEGO_TEST_LAUNCHER_DIR"

// runAsLauncher is a run in dir with this process as its launcher, a shell's job on a pseudo-terminal, for a level or a
// kernel the command would not choose here. The agent, script, exits 7.
func runAsLauncher(t *testing.T, dir, contract string, enforceWith func(*fixture) enforce.Backend, script string) {
	f := newFixtureIn(t, dir, contract, nil)
	deps := f.deps(t, nil)
	deps.Enforce = enforceWith(f)
	deps.Stdio = Stdio{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, f.rt, []string{"/bin/sh", "-c", script}, deps)
	if err != nil || res.ExitCode != 7 {
		t.Fatalf("the run ended with %+v, %v; want the agent's own exit 7", res, err)
	}
}

// startLauncher starts a copy of this test as that launcher, a job of a shell on p. shell is the shell's script, which has
// the launcher's command as "$@"; the run's folder is returned.
func startLauncher(t *testing.T, p *pty, shell string) (dir string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the terminal shows:\n%s", p.written())
		}
	})
	jobShell(t, p, append(os.Environ(), launcherDirEnv+"="+dir), shell, self, "-test.run", "^"+t.Name()+"$")
	waitForFile(t, filepath.Join(dir, "out", "pid"), time.Minute)
	return dir
}

// TestIntegrationALauncherThatCannotStopLetsItsAgentGoOn: Ctrl-Z typed at a run of the cgroup level stopped the agent and not
// tego, whose listener answers for the whole machine. No shell prompt came back and no key did anything. The agent goes
// on now, and a line on the terminal says so, once for a Ctrl-Z that is held down. A stand-in for the level needs no root.
//
// The agent's main process only waits, and a child of it starts the programs: a shell that has just started one with vfork
// waits in the kernel until the program runs, and when Ctrl-Z stops the child in that moment the shell itself never stops.
func TestIntegrationALauncherThatCannotStopLetsItsAgentGoOn(t *testing.T) {
	if dir := os.Getenv(launcherDirEnv); dir != "" {
		contract := strings.Replace(contractFor("iheld", []string{"/bin/sh"},
			[]string{"/bin/sh", "/usr/bin/sh", "/bin/sleep", "/usr/bin/sleep"}), "tier: landlock\n", "", 1)
		runAsLauncher(t, dir, contract, func(f *fixture) enforce.Backend { return tier2Standin{inner: f.backend} }, `trap 'n=$((n+1)); : > out/on$n' CONT
/bin/sh -c 'until [ -e out/done ]; do /bin/sleep 0.05; done' &
echo $$ > out/pid
until [ -e out/done ]; do wait; done
exit 7`)
		return
	}
	p := openPTY(t)
	dir := startLauncher(t, p, `"$@"; echo "exit=$?"`)
	line := []byte("cannot pause a run at this level")
	start := time.Now()
	for i := 1; i <= 2; i++ {
		if _, err := p.master.Write([]byte{0x1a}); err != nil { // Ctrl-Z: the terminal stops its whole foreground job
			t.Fatal(err)
		}
		waitForFile(t, filepath.Join(dir, "out", "on"+strconv.Itoa(i)), 20*time.Second)
	}
	if n := bytes.Count(p.written(), line); n < 1 || n > 1 && time.Since(start) < goOnQuiet {
		t.Errorf("the line came %d times for two Ctrl-Z, want once\n%s", n, p.written())
	}
	touch(t, filepath.Join(dir, "out", "done"))
	if code := p.waitOutput(t, regexp.MustCompile(`exit=(\d+)`), 30*time.Second); code != "0" {
		t.Fatalf("the launcher ended with %s\n%s", code, p.written())
	}
}

// TestIntegrationAGroupStopBelowABI6: an agent that stops its whole process group (kill(0, SIGTSTP), as Codex and vim do)
// where the supervisor sends that signal. The shell sees its job stopped once for each call, with every process of the run
// stopped, and fg brings all of them back, also an agent that stops again as soon as it runs.
func TestIntegrationAGroupStopBelowABI6(t *testing.T) {
	const stops, again = 3, 20
	if dir := os.Getenv(launcherDirEnv); dir != "" {
		contract := contractFor("igroupstop", []string{"/bin/sh"}, []string{"/bin/sh", "/usr/bin/sh", "/bin/sleep", "/usr/bin/sleep"})
		runAsLauncher(t, dir, contract, func(*fixture) enforce.Backend {
			return abiBackend{b: landlock.New(landlock.Options{ABI: 5})}
		}, `/bin/sh -c 'echo $$ > out/child; until [ -e out/done ]; do /bin/sleep 0.05; done' &
until [ -s out/child ]; do /bin/sleep 0.05; done
echo $$ > out/pid
for i in 1 2 3; do
	until [ -e out/go$i ]; do /bin/sleep 0.05; done
	kill -TSTP 0 && : > out/back$i
done
until [ -e out/done ]; do /bin/sleep 0.05; done
wait # the child's end is a signal too: one that comes while the agent's own kill waits for tego ends that call with EINTR
i=0
while [ $i -lt `+strconv.Itoa(again)+` ]; do kill -TSTP 0 && i=$((i+1)) || exit 9; done
exit 7`)
		return
	}
	p := openPTY(t)
	shell := `"$@"; echo "job1=$?."` // no loop around fg: bash leaves one when a job in it stops
	for i := 1; i <= stops; i++ {
		shell += fmt.Sprintf(`
until [ -e "$%s/fg%d" ]; do sleep 0.05; done
fg; echo "job%d=$?."`, launcherDirEnv, i, i+1)
	}
	for i := stops + 1; i <= stops+again; i++ {
		shell += fmt.Sprintf("\nfg; echo \"job%d=$?.\"", i+1)
	}
	dir := startLauncher(t, p, shell)
	agent, child := atoiFile(t, filepath.Join(dir, "out", "pid")), atoiFile(t, filepath.Join(dir, "out", "child"))
	job := func(i int) string {
		return p.waitOutput(t, regexp.MustCompile(fmt.Sprintf(`job%d=(\d+)\.`, i)), 30*time.Second)
	}
	for i := 1; i <= stops; i++ {
		touch(t, filepath.Join(dir, "out", "go"+strconv.Itoa(i)))
		if status := job(i); status != "148" {
			t.Fatalf("stop %d: the shell saw the job end %s, want 148 (stopped by SIGTSTP)\n%s", i, status, p.written())
		}
		// The child may be starting its sleep (vfork): that start waits, in state D, for tego, which is stopped too.
		if a, c := procState(t, agent), procState(t, child); a != "T" || c != "T" && c != "D" {
			t.Errorf("stop %d: the agent is in state %s and its child in %s, want T (stopped)", i, a, c)
		}
		touch(t, filepath.Join(dir, "fg"+strconv.Itoa(i)))
		waitForFile(t, filepath.Join(dir, "out", "back"+strconv.Itoa(i)), 30*time.Second)
		waitRunning(t, agent)
		waitRunning(t, child)
	}
	touch(t, filepath.Join(dir, "out", "done"))
	for i := stops + 1; i <= stops+again; i++ {
		if status := job(i); status != "148" {
			t.Fatalf("stop %d, asked for as soon as the agent ran again: the shell saw %s, want 148\n%s", i, status, p.written())
		}
	}
	if status := job(stops + again + 1); status != "0" {
		t.Fatalf("the launcher ended with %s\n%s", status, p.written())
	}
}

// TestIntegrationResumeLeavesAnotherJobStopped: an agent can move into the process group of another job of its shell
// (setpgid). Continued after a stop, only the run goes on, and the person's other job stays as they left it.
func TestIntegrationResumeLeavesAnotherJobStopped(t *testing.T) {
	other := stoppedChild(t, 0)
	agent := stoppedChild(t, other.PID)
	(&runner{child: agent}).resume(other.PID, time.Now(), nil)
	waitRunning(t, agent.PID)
	if s := procState(t, other.PID); s != "T" {
		t.Errorf("the other job is in state %s, want T (stopped)", s)
	}
}

// stoppedChild is a stopped process of group, or of one it leads when that is 0.
func stoppedChild(t *testing.T, group int) *launch.Child {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: group}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	fd, err := sys.PidfdOpenProcessFD(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	stopChild(t, cmd.Process.Pid)
	return &launch.Child{PID: cmd.Process.Pid, PidFD: fd}
}

func stopChild(t *testing.T, pid int) {
	t.Helper()
	if err := unix.Kill(pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	testutil.Eventually(t, func() bool { return procState(t, pid) == "T" }, "the process stops")
}

// TestIntegrationAStoppedRunHoldsTheSignalsToGroups: from the agent's stop until it goes on the supervisor begins no signal to
// a process group. A stop that was over by the time the launcher held them is not followed.
func TestIntegrationAStoppedRunHoldsTheSignalsToGroups(t *testing.T) {
	raised := make(chan os.Signal, 1) // the launcher's own stop, caught here
	signal.Notify(raised, syscall.SIGTSTP)
	defer signal.Stop(raised)
	r := &runner{child: stoppedChild(t, unix.Getpgrp()), sup: new(supervisor.Loop)}
	cont := make(chan os.Signal, 1)
	follow := func() <-chan struct{} {
		done := make(chan struct{})
		go func() { defer close(done); r.answerStop(t.Context(), nil, syscall.SIGTSTP, cont) }()
		return done
	}

	done := follow()
	<-raised
	var held atomic.Bool
	held.Store(true)
	go func() { r.sup.HoldGroupSignals().Release(); held.Store(false) }()
	testutil.Never(t, func() bool { return !held.Load() }, 50*time.Millisecond, "a signal to a group while the run is stopped")
	cont <- syscall.SIGCONT
	<-done
	testutil.Eventually(t, func() bool { return !held.Load() }, "signals to groups go on with the run")
	waitRunning(t, r.child.PID)

	stopChild(t, r.child.PID)
	hold := r.sup.HoldGroupSignals()
	done = follow()
	if err := unix.Kill(r.child.PID, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	waitRunning(t, r.child.PID)
	hold.Release()
	<-done
	if len(raised) != 0 {
		t.Error("the launcher stopped for an agent that goes on")
	}
}

// nohup's promise: a run started with SIGHUP ignored keeps it ignored, so the hangup a terminal sends its
// foreground group reaches neither tego nor the agent, which inherits the ignored disposition as it would without
// tego. tego used to subscribe to SIGHUP regardless, so the hangup started stop_grace and ended the run (129).
//
// Also pins: a SIGHUP the launcher inherited as ignored stays ignored.
func TestIntegrationAnIgnoredSIGHUPKeepsTheRun(t *testing.T) {
	sleep, err := filepath.EvalSymlinks("/bin/sleep")
	if err != nil {
		t.Skipf("no sleep: %v", err)
	}
	bin := tegoBinary(t)
	f := newFixture(t, contractFor("inohup", []string{"/bin/sh"},
		[]string{"/bin/sh", "/usr/bin/sh", "/bin/sleep", "/usr/bin/sleep", sleep}))
	env := isolatedEnv(t, f)
	agent := `while read -r k v; do [ "$k" = SigIgn: ] && echo "$v" > out/sigign; done < /proc/self/status
while [ ! -e out/done ]; do sleep 0.05; done
echo finished > out/finished`
	// trap '' HUP is what nohup does before it execs its command.
	cmd := exec.Command("/bin/sh", "-c", `trap '' HUP; exec "$0" run agent.yaml -- /bin/sh -c "$1"`, bin, agent)
	cmd.Dir, cmd.Env = f.dir, env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // a job of its own, as the hangup's target
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	waitForFile(t, filepath.Join(f.out, "sigign"), 20*time.Second)
	if err := unix.Kill(-cmd.Process.Pid, syscall.SIGHUP); err != nil { // the hangup, to tego and the agent at once
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the hangup's effect, if any, is immediate: give it the time to show
	touch(t, filepath.Join(f.out, "done"))
	err = cmd.Wait()
	if code := exitCodeOf(t, err); code != 0 {
		t.Fatalf("tego exited %d after SIGHUP, want 0 (the agent finished)\n%s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(f.out, "finished")); err != nil {
		t.Fatal("the agent did not finish")
	}
	mask, err := strconv.ParseUint(strings.TrimSpace(readFileString(filepath.Join(f.out, "sigign"))), 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	if mask&(1<<(uint(syscall.SIGHUP)-1)) == 0 {
		t.Fatalf("the agent's SigIgn %#x lacks SIGHUP: nohup's ignored disposition did not reach it", mask)
	}
}

// atoiFile is the number a shell wrote to path with echo. The shell creates the file and then writes the line, so a
// reader that comes as soon as the name exists can find it empty: the number is read once its line is complete.
func atoiFile(t *testing.T, path string) int {
	t.Helper()
	var s string
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s = readFileString(path)
		if strings.HasSuffix(s, "\n") || time.Now().After(deadline) {
			break
		}
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		t.Fatalf("%s holds %q: %v", path, s, err)
	}
	return n
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func setTermios(t *testing.T, p *pty, tio *unix.Termios) {
	t.Helper()
	if err := sys.FileDo(p.slave, func(fd int) error { return unix.IoctlSetTermios(fd, unix.TCSETS, tio) }); err != nil {
		t.Fatalf("TCSETS: %v", err)
	}
}
