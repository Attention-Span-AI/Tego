// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func stageSocket(t *testing.T) (*os.File, uint64) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	a, b := os.NewFile(uintptr(pair[0]), "release"), os.NewFile(uintptr(pair[1]), "stage")
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	var st unix.Stat_t
	if err := unix.Fstat(int(b.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	return b, st.Ino
}

func stageProcess(t *testing.T, socket *os.File, argv []string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("/proc/self/exe")
	cmd.Args = argv
	cmd.Env = append(os.Environ(), envFakeShim+"=stage-child")
	cmd.ExtraFiles = []*os.File{socket}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

// TestStageGrantIsExactChild: a preexisting sibling cannot take the allowance, even with the exact stage vector.
// The fresh socket must be at fd 3, the resolved image must be ours, and the child must retain its one pinned
// identity through registration. The stage allowance by itself never authorizes a server exec (ADR 0126/SEC06).
func TestStageGrantIsExactChild(t *testing.T) {
	s, _, _ := start(t, nil, filesServer())
	sh, hello := dial(t, s, "files", filesCmd)
	if !hello.OK {
		t.Fatal(hello.Error)
	}
	sibling := exec.Command("sleep", "30")
	if err := sibling.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sibling.Process.Kill(); _ = sibling.Wait() })
	socket, ino := stageSocket(t)
	argv := append([]string{"/proc/self/exe", ServerCommand, hello.Program.Path, hello.Program.Name}, filesCmd[1:]...)
	stage := StageRequest{Socket: ino, Argv: argv}
	bad := stage
	bad.Socket = ^uint64(0)
	if s.prepareStage(pendingOf(t, s, os.Getpid()).shim, bad) {
		t.Fatal("prepared a socket the shim does not hold")
	}
	bad = stage
	bad.Argv = slices.Clone(argv)
	bad.Argv[2] = "/usr/bin/python3"
	if s.prepareStage(pendingOf(t, s, os.Getpid()).shim, bad) {
		t.Fatal("prepared a stage of another program than the pinned one")
	}
	bad = stage
	bad.Argv = slices.Clone(argv)
	bad.Argv[3] = filesCmd[0]
	if s.prepareStage(pendingOf(t, s, os.Getpid()).shim, bad) {
		t.Fatal("prepared a server under its bare name, which it could look up on PATH again")
	}
	bad = stage
	bad.Argv = slices.Clone(argv)
	bad.Argv[1] = "run"
	if s.prepareStage(pendingOf(t, s, os.Getpid()).shim, bad) {
		t.Fatal("prepared another tego command")
	}
	if err := sh.fw.Write(Frame{Stage: &stage}); err != nil {
		t.Fatal(err)
	}
	if ans := sh.read(); !ans.OK {
		t.Fatal(ans.Error)
	}
	child := stageProcess(t, socket, argv)
	var own unix.Stat_t
	if err := unix.Stat("/proc/self/exe", &own); err != nil {
		t.Fatal(err)
	}
	if s.Stage(sibling.Process.Pid, own.Dev, own.Ino, argv) != "" {
		t.Fatal("a preexisting sibling consumed the stage allowance")
	}
	if s.Stage(child.Process.Pid, own.Dev, own.Ino+1, argv) != "" {
		t.Fatal("another executable consumed the stage allowance")
	}
	other := slices.Clone(argv)
	other[len(other)-1] = "/other-server.py"
	if s.Stage(child.Process.Pid, own.Dev, own.Ino, other) != "" {
		t.Fatal("another server vector consumed the stage allowance")
	}
	if got := s.Stage(child.Process.Pid, own.Dev, own.Ino, argv); got != s.StageRule() {
		t.Fatalf("stage grant %q, want %q", got, s.StageRule())
	}
	p := pendingOf(t, s, os.Getpid())
	if p.pid != child.Process.Pid || p.child == nil || p.bound {
		t.Fatalf("stage identity not pinned awaiting registration: %+v", p)
	}
	if s.Relayed("files", child.Process.Pid) || s.bindChild(p.shim, sibling.Process.Pid) {
		t.Fatal("an unconfirmed child or sibling consumed the server start")
	}
	if s.Stage(child.Process.Pid, own.Dev, own.Ino, argv) != "" {
		t.Fatal("one child used the stage allowance twice")
	}
	if err := sh.fw.Write(Frame{Child: child.Process.Pid}); err != nil {
		t.Fatal(err)
	}
	if ans := sh.read(); !ans.OK {
		t.Fatal(ans.Error)
	}
	if s.Relayed("files", sibling.Process.Pid) || !s.Relayed("files", child.Process.Pid) || s.Relayed("files", child.Process.Pid) {
		t.Fatal("the confirmed child's one server start was not exclusive")
	}
	if _, err := sys.PollPidfdFD(p.child, 0); !errors.Is(err, sys.ErrClosed) {
		t.Fatalf("consumed stage identity not closed: %v", err)
	}
}

func TestStageIdentityClosedOnDisconnect(t *testing.T) {
	s, _, _ := start(t, nil, filesServer())
	sh, ans := dial(t, s, "files", filesCmd)
	if !ans.OK {
		t.Fatal(ans.Error)
	}
	socket, ino := stageSocket(t)
	argv := append([]string{"/proc/self/exe", ServerCommand, ans.Program.Path, ans.Program.Name}, filesCmd[1:]...)
	p := pendingOf(t, s, os.Getpid())
	if !s.prepareStage(p.shim, StageRequest{Socket: ino, Argv: argv}) {
		t.Fatal("stage not prepared")
	}
	child := stageProcess(t, socket, argv)
	var own unix.Stat_t
	if err := unix.Stat("/proc/self/exe", &own); err != nil {
		t.Fatal(err)
	}
	if s.Stage(child.Process.Pid, own.Dev, own.Ino, argv) == "" {
		t.Fatal("stage not admitted")
	}
	p = pendingOf(t, s, os.Getpid())
	_ = sh.c.Close()
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := sys.PollPidfdFD(p.child, 0); !errors.Is(err, sys.ErrClosed) {
		t.Fatalf("disconnected stage's pidfd not closed: %v", err)
	}
	if s.bindChild(p.shim, child.Process.Pid) || s.Relayed("files", child.Process.Pid) {
		t.Fatal("disconnected stage retained start authority")
	}
}

// TestLinesWaitForTheGate: the service decides a shim's lines only once the supervisor's gate took the exec of the
// shim's registered child as the declared server's start (Relayed). A started frame for a child the gate was never
// asked about, as when its exec was of another program, one naming another pid, and a line before any start each end
// the connection with nothing decided and nothing recorded (ADR 0126, amendment 2026-12-22 (8)).
func TestLinesWaitForTheGate(t *testing.T) {
	registered := func(t *testing.T) (*Service, *sink, *shim, int) {
		t.Helper()
		s, sk, _ := start(t, nil, filesServer())
		child := exec.Command("sleep", "30")
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
		sh, f := dial(t, s, "files", filesCmd)
		if !f.OK {
			t.Fatal(f.Error)
		}
		if err := sh.fw.Write(Frame{Child: child.Process.Pid}); err != nil {
			t.Fatal(err)
		}
		if f := sh.read(); !f.OK {
			t.Fatal(f.Error)
		}
		return s, sk, sh, child.Process.Pid
	}
	ended := func(t *testing.T, sh *shim, sk *sink, why string) {
		t.Helper()
		if f := sh.read(); f.OK || f.ToServer != nil || f.ToClient != nil || !strings.Contains(f.Error, why) {
			t.Fatalf("the service answered %+v, want an error saying %q", f, why)
		}
		_ = sh.c.SetReadDeadline(time.Now().Add(30 * time.Second))
		if f, err := sh.fr.Read(); err == nil {
			t.Fatalf("the connection stayed open: %+v", f)
		}
		if l := sk.of(record.KindMCP); len(l) != 0 {
			t.Fatalf("%d mcp lines for a server that did not start as declared: %+v", len(l), l[0])
		}
	}
	denied := Frame{C: []byte(toolCall(1, "delete_file"))} // decided, it is a refusal's line and an answer
	t.Run("the gate was not asked", func(t *testing.T) {
		_, sk, sh, pid := registered(t)
		if err := sh.fw.Write(Frame{Started: pid}); err != nil {
			t.Fatal(err)
		}
		ended(t, sh, sk, "is not the file its declared command led to")
	})
	t.Run("another pid", func(t *testing.T) {
		s, sk, sh, pid := registered(t)
		if !s.Relayed("files", pid) {
			t.Fatal("the gate did not take the registered child's start")
		}
		if err := sh.fw.Write(Frame{Started: pid + 1}); err != nil {
			t.Fatal(err)
		}
		ended(t, sh, sk, "is not the file its declared command led to")
	})
	t.Run("a line before the start", func(t *testing.T) {
		s, sk, sh, pid := registered(t)
		if !s.Relayed("files", pid) {
			t.Fatal("the gate did not take the registered child's start")
		}
		if err := sh.fw.Write(denied); err != nil {
			t.Fatal(err)
		}
		ended(t, sh, sk, "no server was started")
	})
	t.Run("a line with no child at all", func(t *testing.T) {
		s, sk, _ := start(t, nil, filesServer())
		sh, f := dial(t, s, "files", filesCmd)
		if !f.OK {
			t.Fatal(f.Error)
		}
		if err := sh.fw.Write(denied); err != nil {
			t.Fatal(err)
		}
		ended(t, sh, sk, "no server was started")
	})
	t.Run("the gate took the start", func(t *testing.T) {
		s, sk, sh, pid := registered(t)
		if !s.Relayed("files", pid) {
			t.Fatal("the gate did not take the registered child's start")
		}
		if err := sh.fw.Write(Frame{Started: pid}); err != nil {
			t.Fatal(err)
		}
		if f := sh.read(); !f.OK {
			t.Fatalf("the service did not take a start the gate took: %+v", f)
		}
		if err := sh.fw.Write(denied); err != nil {
			t.Fatal(err)
		}
		if f := sh.read(); !strings.Contains(string(f.ToClient), "-32001") {
			t.Fatalf("the denied call after the start: %+v", f)
		}
		relayRefusalOf(t, sk, "delete_file")
		// One start a connection: a second started frame ends it.
		if err := sh.fw.Write(Frame{Started: pid}); err != nil {
			t.Fatal(err)
		}
		if f := sh.read(); f.OK || f.Error == "" {
			t.Fatalf("a second start was taken: %+v", f)
		}
	})
}

// relayRefusalOf fails unless the sink's one mcp line is the refusal of tool.
func relayRefusalOf(t *testing.T, sk *sink, tool string) {
	t.Helper()
	l := sk.of(record.KindMCP)
	if len(l) != 1 {
		t.Fatalf("mcp lines %+v, want one", l)
	}
	var p record.MCPPayload
	if err := l[0].DecodePayload(&p); err != nil {
		t.Fatal(err)
	}
	if l[0].Verdict != record.VerdictRefused || p.Tool != tool {
		t.Fatalf("mcp line %+v, payload %+v, want %s refused", l[0], p, tool)
	}
}
