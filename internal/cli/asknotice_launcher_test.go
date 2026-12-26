// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// noticeLauncherArg makes this test binary the launcher of one desktop notice, a process of its own that a test can
// end, or make a child subreaper as `tego run` is: <arg> <mode> <notifier>.
const noticeLauncherArg = "tego-test-notice-launcher"

func init() {
	if len(os.Args) != 4 || os.Args[1] != noticeLauncherArg {
		return
	}
	contracts.SetHelperEnvForTest([]string{"GORACE=atexit_sleep_ms=0"})
	contracts.OwnHelperPool()
	ask := tegoruntime.AskPending{Run: testRun, AskID: "q-0123456789abcdef0123456789abcdef", Op: "open"}
	mode, arg, _ := strings.Cut(os.Args[2], ":")
	switch mode {
	case "hangs":
		notifierTimeout = time.Hour // only the launcher's own end may end the notifier
		newDesktopNotice(os.Args[3], nil, "a", nil).tell(ask)
		_, _ = io.Copy(io.Discard, os.Stdin) // until the test ends this process, or has gone itself
	case "signal":
		notifierTimeout = time.Hour // only the launcher's own end may end the notifier
		signalTheHelper(os.Args[3], arg, ask)
	case "subreaper":
		if err := sys.SetChildSubreaper(true); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		n := &desktopNotice{bin: os.Args[3], agent: "a"}
		n.send(context.Background(), ask)
		var left []string
		tasks, _ := filepath.Glob("/proc/self/task/*/children")
		for _, task := range tasks {
			b, _ := os.ReadFile(task)
			left = append(left, strings.Fields(string(b))...)
		}
		fmt.Printf("children=%v\n", left)
	case "no-helper":
		contracts.SetHelperEnvForTest([]string{"GOMEMLIMIT=no-number"}) // the Go runtime ends a helper at its start
		n := &desktopNotice{bin: os.Args[3], agent: "a", lost: func(err error) { fmt.Println("lost:", err) }}
		n.send(context.Background(), ask)
	}
	os.Exit(0)
}

// signalTheHelper starts a notice whose notifier hangs, sends signal number num to the helper that runs it, as the
// terminal sends it to the run's process group, and returns. The launcher is a child subreaper, so that helper is its
// own child, and nothing else is signalled.
func signalTheHelper(bin, num string, ask tegoruntime.AskPending) {
	fail := func(why ...any) {
		fmt.Println(why...)
		os.Exit(1)
	}
	if err := sys.SetChildSubreaper(true); err != nil {
		fail(err)
	}
	sig, err := strconv.Atoi(num)
	if err != nil {
		fail(err)
	}
	said := filepath.Join(filepath.Dir(bin), "said")
	if err := unix.Mkfifo(said, 0o600); err != nil {
		fail(err)
	}
	newDesktopNotice(bin, nil, "a", nil).tell(ask)
	started := make(chan error, 1)
	go func() { _, err := os.ReadFile(said); started <- err }() // the notifier writes to it once it runs
	select {
	case err := <-started:
		if err != nil {
			fail(err)
		}
	case <-time.After(time.Minute):
		fail("the notifier did not start")
	}
	pid, ok := notifierPid(filepath.Join(filepath.Dir(bin), "pid"))
	if !ok {
		fail("the notifier did not say its pid")
	}
	helper, _ := parentOf(pid)
	if parent, ok := parentOf(helper); helper <= 1 || !ok || parent != os.Getpid() {
		fail("the notifier's parent", helper, "is no child of this launcher")
	}
	if group, err := unix.Getpgid(helper); err != nil || group != unix.Getpgrp() {
		fail("the helper is not in the launcher's process group:", group, err)
	}
	if err := syscall.Kill(helper, syscall.Signal(sig)); err != nil {
		fail(err)
	}
	ended := make(chan syscall.WaitStatus, 1)
	go func() {
		var status syscall.WaitStatus
		if _, err := syscall.Wait4(helper, &status, 0, nil); err == nil {
			ended <- status
		}
	}()
	select {
	case status := <-ended:
		fail("the signal ended the helper that holds the notifier's bound; wait status", status)
	case <-time.After(200 * time.Millisecond): // the window in which it must not end
	}
}

// hangingNotifier writes a notify-send stand-in that says its pid in <dir>/pid, says so on the pipe <dir>/said when
// there is one, and then blocks until the test ends, by reading a pipe the test holds open: it ends earlier only if
// something ends it.
func hangingNotifier(t *testing.T) (bin, pidFile string) {
	t.Helper()
	dir := t.TempDir()
	fifo := filepath.Join(dir, "hold")
	pidFile = filepath.Join(dir, "pid")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	hold, err := os.OpenFile(fifo, os.O_RDWR, 0) // held open: the notifier's read never ends by itself
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hold.Close() })
	bin = filepath.Join(dir, "notify-send")
	// The pipe is opened before the pid is said: a stand-in still on its way to the pipe when the test ends would wait
	// for a writer for ever.
	said := filepath.Join(dir, "said")
	script := "#!/bin/sh\nexec < " + fifo + "\necho $$ > " + pidFile + ".new && mv " + pidFile + ".new " + pidFile +
		"\n[ -p " + said + " ] && echo > " + said + "\nexec cat\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, pidFile
}

func notifierPid(pidFile string) (int, bool) {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid, err == nil
}

// processEnded says that pid has ended: gone, or a zombie nothing has waited for yet.
func processEnded(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	return err != nil || bytes.Contains(b, []byte(") Z "))
}

// noticeLauncher starts this test binary as the launcher in mode, with notifier bin.
func noticeLauncher(t *testing.T, mode, bin string) *os.Process {
	t.Helper()
	stdin, hold, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hold.Close() })
	p, err := os.StartProcess("/proc/self/exe", []string{os.Args[0], noticeLauncherArg, mode, bin},
		&os.ProcAttr{Env: os.Environ(), Files: []*os.File{stdin, os.Stdout, os.Stderr}})
	_ = stdin.Close()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// noticeLauncherSaid runs the launcher in mode to its end and returns what it wrote on its standard output.
func noticeLauncherSaid(t *testing.T, mode, bin string) string {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	p, err := os.StartProcess("/proc/self/exe", []string{os.Args[0], noticeLauncherArg, mode, bin},
		&os.ProcAttr{Env: os.Environ(), Files: []*os.File{nil, out, os.Stderr}})
	if err != nil {
		t.Fatal(err)
	}
	st, waitErr := p.Wait()
	said, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	if waitErr != nil || !st.Success() {
		t.Fatalf("the launcher: %v %v\n%s", st, waitErr, said)
	}
	return string(said)
}

// TestDesktopNoticeEndsWithItsLauncher: a notifier that hangs does not outlive a launcher that was killed.
func TestDesktopNoticeEndsWithItsLauncher(t *testing.T) {
	bin, pidFile := hangingNotifier(t)
	launcher := noticeLauncher(t, "hangs", bin)
	ended := false
	t.Cleanup(func() {
		if !ended {
			_ = launcher.Kill()
			_, _ = launcher.Wait()
		}
	})
	pid := 0
	testutil.Eventually(t, func() bool {
		var ok bool
		pid, ok = notifierPid(pidFile)
		return ok
	}, "the notifier has started")
	if err := launcher.Kill(); err != nil {
		t.Fatal(err)
	}
	if _, err := launcher.Wait(); err != nil {
		t.Fatal(err)
	}
	ended = true
	testutil.Eventually(t, func() bool { return processEnded(pid) }, "the notifier of a killed launcher has ended")
}

// TestATerminalSignalLeavesTheNotifiersBound: Ctrl-C, Ctrl-\ and a terminal that closes signal the run's process
// group. The helper that holds the notifier's only timer and kill is in it, and the notifier, in a session of its own,
// is not: the helper goes on, and ends a notifier that hangs once its launcher has gone.
func TestATerminalSignalLeavesTheNotifiersBound(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGQUIT, syscall.SIGHUP, syscall.SIGTERM} {
		t.Run(unix.SignalName(sig), func(t *testing.T) {
			bin, pidFile := hangingNotifier(t)
			noticeLauncherSaid(t, "signal:"+strconv.Itoa(int(sig)), bin)
			pid, ok := notifierPid(pidFile)
			if !ok {
				t.Fatal("the notifier did not say its pid")
			}
			testutil.Eventually(t, func() bool { return processEnded(pid) }, "the notifier has ended after its launcher")
		})
	}
}

// TestDesktopNoticeLeavesNoZombie: `tego run` is a child subreaper, so the helper that runs a notifier becomes its
// child. The notice waits for it, whether the notifier could start or not: a long run with many asks would otherwise
// gather one zombie for each.
func TestDesktopNoticeLeavesNoZombie(t *testing.T) {
	t.Run("the notifier runs", func(t *testing.T) {
		bin, argv := stubNotifier(t, "")
		said := noticeLauncherSaid(t, "subreaper", bin)
		if _, err := os.Stat(argv); err != nil {
			t.Fatalf("the notifier did not run: %v\n%s", err, said)
		}
		if !strings.Contains(said, "children=[]") {
			t.Errorf("after the notice the launcher still has children: %s", said)
		}
	})
	t.Run("the notifier cannot start", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "notify-send")
		if err := os.WriteFile(bin, []byte("#!/nonexistent/interpreter\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if said := noticeLauncherSaid(t, "subreaper", bin); !strings.Contains(said, "children=[]") {
			t.Errorf("after the notice the launcher still has children: %s", said)
		}
	})
}

// TestANoticeNoHelperCouldGiveIsSaid: a notice that is lost because no helper ran it is told to the run's own log, not
// dropped with no word.
func TestANoticeNoHelperCouldGiveIsSaid(t *testing.T) {
	bin, argv := stubNotifier(t, "")
	said := noticeLauncherSaid(t, "no-helper", bin)
	if _, err := os.Stat(argv); err == nil {
		t.Fatalf("the notifier ran, so no helper was missing:\n%s", said)
	}
	if !strings.Contains(said, "lost: ") {
		t.Errorf("nothing was said of the lost notice: %q", said)
	}
}
