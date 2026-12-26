// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/mcptools"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/runtime/mcprelay"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func shimEnv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// testServerEnv is the environment the tests' stand-in relays send for the server: this test's own, so cat is found.
func testServerEnv() []byte { return mcprelay.EncodeEnv(os.Environ()) }

// helloOK is a stand-in relay's ok to the hello of a shim whose command's first word is name.
func helloOK(t *testing.T, name string) mcprelay.Frame {
	t.Helper()
	prog := pinned(t, name)
	return mcprelay.Frame{OK: true, Env: testServerEnv(), Dir: "/", Program: &prog}
}

// pinned is the program a relay pins for name, a path or a name on this test's PATH, held open until the test ends.
func pinned(t *testing.T, name string) mcprelay.Program {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	prog, fd, err := mcprelay.PinProgram(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	prog.Name = path
	return prog
}

// TestShimRefusesPreload: a preloaded library could pass lines around the relay, so the shim will not run under one.
func TestShimRefusesPreload(t *testing.T) {
	var stderr bytes.Buffer
	sh := &relayShim{server: "files", argv: []string{"cat"}, in: strings.NewReader(""), out: &bytes.Buffer{}, stderr: &stderr,
		env: shimEnv(map[string]string{"LD_PRELOAD": "/tmp/x.so", mcprelay.EnvRelay: "127.0.0.1:1"}), start: startRelayedServer}
	if code := sh.run(context.Background()); code != identity.ExitUsage || !strings.Contains(stderr.String(), "LD_PRELOAD") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
}

func TestShimWaitsForChildRegistration(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		t.Run(strconv.FormatBool(refuse), func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "server-ran")
			cmd := proc.Command("sh", "-c", `echo ran > "$1"`, "sh", marker)
			var child int
			denied := errors.New("registration refused")
			pid, err := startRelayedServer(cmd, testServerEnv(), pinned(t, cmd.Path), func(f mcprelay.Frame) error {
				if f.Stage != nil {
					return nil
				}
				child = f.Child
				if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("server ran before child registration: %v", err)
				}
				if refuse {
					return denied
				}
				return nil
			})
			if refuse {
				if !errors.Is(err, denied) || child <= 0 {
					t.Fatalf("registration: child %d, err %v", child, err)
				}
				if err := syscall.Kill(child, 0); !errors.Is(err, syscall.ESRCH) {
					t.Fatalf("refused child was not reaped: %v", err)
				}
				if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("refused child ran the server: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
			if pid != child {
				t.Fatalf("server pid %d differs from registered child %d", pid, child)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestShimReportsServerExecFailure(t *testing.T) {
	cmd := proc.Command(filepath.Join(t.TempDir(), "missing-server"))
	missing := mcprelay.Program{Path: cmd.Path}
	if _, err := startRelayedServer(cmd, testServerEnv(), missing, func(mcprelay.Frame) error { return nil }); err == nil {
		t.Fatal("the child stage hid the server's exec failure")
	}
}

// TestShimServerTakesOnlyTheRelaysEnvironment: the server starts with the environment the relay sent, and nothing of
// the shim's own, which the agent chose when it ran the shim: an interpreter option it set there never reaches the
// server (ADR 0126, amendment 2026-12-21 (4)).
func TestShimServerTakesOnlyTheRelaysEnvironment(t *testing.T) {
	t.Setenv("NODE_OPTIONS", "--require=/agent/hook.js")
	t.Setenv("PYTHONSTARTUP", "/agent/hook.py")
	seen := filepath.Join(t.TempDir(), "server-env")
	cmd := proc.Command("/bin/sh", "-c", `env > "$1"`, "sh", seen)
	// No byte that is not UTF-8 here: Rust's coreutils env aborts on one (TestReleaseCarriesTheServersEnvironment
	// carries such a value through the release).
	env := mcprelay.EncodeEnv([]string{"PATH=/usr/bin:/bin", "TEGO_RUN_ID=r-test", "LANG=C.UTF-8"})
	if _, err := startRelayedServer(cmd, env, pinned(t, cmd.Path), func(mcprelay.Frame) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"NODE_OPTIONS", "PYTHONSTARTUP"} {
		if strings.Contains(string(got), name+"=") {
			t.Errorf("the server inherited the shim's %s:\n%s", name, got)
		}
	}
	for _, kv := range []string{"TEGO_RUN_ID=r-test", "LANG=C.UTF-8"} {
		if !strings.Contains(string(got), kv+"\n") {
			t.Errorf("the server's environment lacks the relay's %q:\n%q", kv, got)
		}
	}
}

// TestShimRefusesAnOKWithoutEnvironment: a relay whose ok carries no environment, or no absolute start folder, starts
// no server; the shim does not fall back on its own (ADR 0126, amendment 2026-12-21 (4) and (6)).
func TestShimRefusesAnOKWithoutEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name, refusal string
		ok            mcprelay.Frame
	}{
		{"no environment", "sent no environment", mcprelay.Frame{OK: true, Dir: "/"}},
		{"no start folder", "sent no start folder", mcprelay.Frame{OK: true, Env: testServerEnv()}},
		{"a relative start folder", "sent no start folder", mcprelay.Frame{OK: true, Env: testServerEnv(), Dir: "project"}},
		{"no program", "sent no program", mcprelay.Frame{OK: true, Env: testServerEnv(), Dir: "/"}},
		{"a relative program", "sent no program", mcprelay.Frame{OK: true, Env: testServerEnv(), Dir: "/", Program: &mcprelay.Program{Name: "cat", Path: "bin/cat"}}},
		{"a program with no name", "sent no program", mcprelay.Frame{OK: true, Env: testServerEnv(), Dir: "/", Program: &mcprelay.Program{Path: "/bin/cat"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				fr, fw := mcprelay.NewFrameReader(c, 0), mcprelay.NewFrameWriter(c)
				_, _ = fr.Read()
				_ = fw.Write(tc.ok)
				_, _ = fr.Read()
			}()
			var stderr bytes.Buffer
			started := false
			sh := &relayShim{server: "files", argv: []string{"/bin/cat"}, in: strings.NewReader(""), out: io.Discard, stderr: &stderr,
				env: shimEnv(map[string]string{mcprelay.EnvRelay: ln.Addr().String()}),
				start: func(*proc.Cmd, []byte, mcprelay.Program, func(mcprelay.Frame) error) (int, error) {
					started = true
					return 0, errors.New("started")
				}}
			if code := sh.run(context.Background()); code != identity.ExitError || started || !strings.Contains(stderr.String(), tc.refusal) {
				t.Fatalf("exit %d, started %v: %s", code, started, stderr.String())
			}
		})
	}
}

// TestShimServerStartsInTheRunsFolder: the server starts in the folder the relay sent, not in the one the client ran
// the shim in, so a relative word of its command names the file compile checked (ADR 0126, amendment 2026-12-21 (6)).
func TestShimServerStartsInTheRunsFolder(t *testing.T) {
	runDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seen := filepath.Join(t.TempDir(), "server-cwd")
	if err := os.WriteFile(filepath.Join(runDir, "serve.sh"), []byte("pwd -P > \"$1\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var server *proc.Cmd
	sh := &relayShim{server: "files", argv: []string{"/bin/sh", "./serve.sh", seen}, stderr: io.Discard,
		serverEnv: testServerEnv(), serverDir: runDir, program: pinned(t, "/bin/sh"),
		start: func(cmd *proc.Cmd, env []byte, prog mcprelay.Program, _ func(mcprelay.Frame) error) (int, error) {
			server = cmd
			return startRelayedServer(cmd, env, prog, func(mcprelay.Frame) error { return nil })
		}}
	srv, code := sh.startServer(&relayLink{out: mcprelay.NewFrameWriter(io.Discard)})
	if srv == nil {
		t.Fatalf("the server did not start: exit %d", code)
	}
	defer srv.closeChannels()
	// Started elsewhere, sh finds no ./serve.sh there and fails.
	waitErr := server.Wait()
	got, _ := os.ReadFile(seen)
	if waitErr != nil || strings.TrimSpace(string(got)) != runDir {
		t.Fatalf("the server did not run ./serve.sh in the run's start folder %s (exit %v, it ran in %q)", runDir, waitErr, got)
	}
}

// TestShimServerStartsUnderTheRelaysName: the server's argv[0] is the name the relay sent, not the command's bare first
// word, which an interpreter would look up on PATH again (ADR 0126, amendment 2026-12-22 (8)).
func TestShimServerStartsUnderTheRelaysName(t *testing.T) {
	prog := pinned(t, "/bin/sh")
	prog.Name = "/found/on/path/sh"
	var argv []string
	sh := &relayShim{server: "files", argv: []string{"sh", "-c", "exit 0"}, stderr: io.Discard,
		serverEnv: testServerEnv(), serverDir: "/", program: prog,
		start: func(cmd *proc.Cmd, _ []byte, _ mcprelay.Program, _ func(mcprelay.Frame) error) (int, error) {
			argv = cmd.Args
			return 0, errors.New("not started")
		}}
	_, _ = sh.startServer(&relayLink{out: mcprelay.NewFrameWriter(io.Discard)})
	if want := []string{prog.Name, "-c", "exit 0"}; !slices.Equal(argv, want) {
		t.Fatalf("the server starts as %q, want %q", argv, want)
	}
}

// TestShimServerKeepsOnlyItsStdio: a descriptor left open, without close-on-exec, in the process that ran the shim
// does not reach the server.
func TestShimServerKeepsOnlyItsStdio(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	// F_DUPFD makes a copy without close-on-exec, as a descriptor the agent left open is.
	leaked, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD, 200)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(leaked) }()
	seen := filepath.Join(t.TempDir(), "server-fd")
	n := strconv.Itoa(leaked)
	cmd := proc.Command("/bin/sh", "-c", `if [ -e /proc/self/fd/`+n+` ]; then echo open; else echo closed; fi > "$1"`, "sh", seen)
	if _, err := startRelayedServer(cmd, testServerEnv(), pinned(t, cmd.Path), func(mcprelay.Frame) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != "closed" {
		t.Fatalf("descriptor %d reached the server: %s", leaked, got)
	}
}

// A failed registration must invalidate the shim's admission before start cleans
// up/reaps its child, or a delayed pidfd_open could name a recycled PID.
func TestShimClosesAdmissionBeforeFailedChildCleanup(t *testing.T) {
	hello := helloOK(t, "cat")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	closed := make(chan bool, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			closed <- false
			return
		}
		defer func() { _ = c.Close() }()
		fr, fw := mcprelay.NewFrameReader(c, 0), mcprelay.NewFrameWriter(c)
		_, _ = fr.Read()
		_ = fw.Write(hello)
		_, _ = fr.Read()
		_ = fw.Write(mcprelay.Frame{Error: "registration refused"})
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var b [1]byte
		_, err = c.Read(b[:])
		closed <- errors.Is(err, io.EOF)
	}()
	var stderr bytes.Buffer
	sh := &relayShim{server: "files", argv: []string{"cat"}, in: strings.NewReader(""), out: io.Discard,
		stderr: &stderr, env: shimEnv(map[string]string{mcprelay.EnvRelay: ln.Addr().String()}),
		start: func(_ *proc.Cmd, _ []byte, _ mcprelay.Program, register func(mcprelay.Frame) error) (int, error) {
			err := register(mcprelay.Frame{Child: 7})
			if err == nil {
				t.Fatal("the refused registration succeeded")
			}
			// This is the point at which startRelayedServer would kill and reap the child.
			if !<-closed {
				t.Error("the admission was still live when the failed child would be reaped")
			}
			return 0, err
		}}
	if code := sh.run(context.Background()); code != identity.ExitError {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
}

// TestShimForwardsOnlyServiceFramesAndKillsServerOnDrop: the shim writes to the server only what a to_server frame
// says, and when the relay's connection drops it kills the server and exits non-zero.
func TestShimForwardsOnlyServiceFramesAndKillsServerOnDrop(t *testing.T) {
	hello := helloOK(t, "cat")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	pidc := make(chan int, 1)
	lines := make(chan string, 4)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		fr, fw := mcprelay.NewFrameReader(c, 0), mcprelay.NewFrameWriter(c)
		if h, err := fr.Read(); err != nil || h.Server != "files" {
			_ = c.Close()
			return
		}
		_ = fw.Write(hello)
		for {
			f, err := fr.Read()
			if err != nil {
				return
			}
			switch {
			case f.Stage != nil || f.Child != 0:
				_ = fw.Write(mcprelay.Frame{OK: true})
			case f.Started != 0:
				pidc <- f.Started
				_ = fw.Write(mcprelay.Frame{OK: true})
			case f.C != nil:
				// Pass the client's line to the server; cat echoes it back as a server line.
				_ = fw.Write(mcprelay.Frame{ToServer: f.C})
			case f.S != nil:
				lines <- string(f.S)
				// The relay goes away: the shim must stop the server.
				_ = c.Close()
				return
			}
		}
	}()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pw.Close() }()
	var stderr, stdout bytes.Buffer
	sh := &relayShim{server: "files", argv: []string{"cat"}, in: pr, out: &stdout, stderr: &stderr,
		env: shimEnv(map[string]string{mcprelay.EnvRelay: ln.Addr().String()}),
		start: func(c *proc.Cmd, env []byte, prog mcprelay.Program, register func(mcprelay.Frame) error) (int, error) {
			return startRelayedServer(c, env, prog, register)
		}}
	done := make(chan int, 1)
	go func() { done <- sh.run(context.Background()) }()
	var pid int
	select {
	case pid = <-pidc:
	case <-time.After(5 * time.Second):
		t.Fatalf("the server never started: %s", stderr.String())
	}
	if _, err := pw.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case l := <-lines:
		if !strings.Contains(l, `"ping"`) {
			t.Fatalf("server line %q", l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the allowed line never reached the server")
	}
	select {
	case code := <-done:
		if code == identity.ExitOK {
			t.Fatalf("exit 0 after the relay dropped: %s", stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the shim did not exit after the relay dropped")
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Fatalf("server %d outlived the relay", pid)
	}
	if stdout.Len() != 0 {
		t.Fatalf("the shim wrote to the client on its own: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "went away") {
		t.Fatalf("stderr %q", stderr.String())
	}
}

// TestShimEndsAServerTheRelayDoesNotConfirm: the relay says ok to the shim's started only when the run's exec
// decision saw the declared program start. On any other answer the shim ends the server, passes no line either way,
// says why and exits 1 (ADR 0126, amendment 2026-12-22 (8)).
func TestShimEndsAServerTheRelayDoesNotConfirm(t *testing.T) {
	hello := helloOK(t, "/bin/sh")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	pidc := make(chan int, 1)
	lines := make(chan string, 4)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		fr, fw := mcprelay.NewFrameReader(c, 0), mcprelay.NewFrameWriter(c)
		if _, err := fr.Read(); err != nil {
			return
		}
		_ = fw.Write(hello)
		for {
			f, err := fr.Read()
			if err != nil {
				return
			}
			switch {
			case f.Stage != nil || f.Child != 0:
				_ = fw.Write(mcprelay.Frame{OK: true})
			case f.Started != 0:
				pidc <- f.Started
				_ = fw.Write(mcprelay.Frame{Error: "not the declared program"})
			case f.C != nil:
				lines <- "client line " + string(f.C)
				_ = fw.Write(mcprelay.Frame{ToServer: f.C})
			case f.S != nil:
				lines <- "server line " + string(f.S)
				_ = fw.Write(mcprelay.Frame{ToClient: f.S})
			}
		}
	}()
	var stderr, stdout bytes.Buffer
	// The server would say a line at once, and the client has one waiting.
	sh := &relayShim{server: "files", argv: []string{"/bin/sh", "-c", "echo from-the-server; exec cat"},
		in: strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"), out: &stdout, stderr: &stderr,
		env: shimEnv(map[string]string{mcprelay.EnvRelay: ln.Addr().String()}), start: startRelayedServer}
	done := make(chan int, 1)
	go func() { done <- sh.run(context.Background()) }()
	var pid int
	select {
	case pid = <-pidc:
	case <-time.After(10 * time.Second):
		t.Fatalf("the server never started: %s", stderr.String())
	}
	select {
	case code := <-done:
		if code != identity.ExitFinding || !strings.Contains(stderr.String(), "the relay ended server files: not the declared program") {
			t.Fatalf("exit %d, want %d and the relay's reason: %s", code, identity.ExitFinding, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the shim went on after the relay refused its server's start")
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("server %d outlived the refusal: %v", pid, err)
	}
	select {
	case l := <-lines:
		t.Fatalf("the shim sent the relay a line of a server it did not confirm: %s", l)
	default:
	}
	if stdout.Len() != 0 {
		t.Fatalf("the shim wrote to the client: %q", stdout.String())
	}
}

// TestMCPSwitchRecheckedUnderTheLock: a switch that did not loosen on its read, with another terminal's Deny landing
// before the writers' lock, is decided again under the lock. It loosens now and nobody confirmed that, so it changes
// nothing, says why, and the Deny stands. --yes answers the question it was asked, not this one.
func TestMCPSwitchRecheckedUnderTheLock(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"allow on allow", []string{"allow"}},
		{"ask on allow", []string{"ask"}},
		{"reset with no switch", []string{"reset"}},
		{"allow on allow with --yes", []string{"allow", "--yes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, id, _ := liveRun(t)
			if err := os.WriteFile(filepath.Join(dir, "contract.yaml"), []byte(mcpCLIContract), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ask.SocketName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			old := selfAnswer
			selfAnswer = answerOutside
			t.Cleanup(func() { selfAnswer = old })
			mcpBeforeLock = func() {
				if _, err := mcptools.Update(context.Background(), dir, id, func(o *mcptools.Overlay) (bool, error) {
					return o.Set("files", "read_file", mcptools.Deny, "uid:1 pid:3 cli", time.Now())
				}); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { mcpBeforeLock = nil })
			args := append([]string{"mcp"}, tc.args...)
			code, out, errs := run(t, append(args, id, "files", "read_file")...)
			if code != identity.ExitFinding || strings.Contains(out, "Go ahead?") || !strings.Contains(errs, "moved to deny while this ran") {
				t.Fatalf("stale switch: exit %d stdout %q stderr %q", code, out, errs)
			}
			o, err := mcptools.Read(dir, id)
			if err != nil {
				t.Fatal(err)
			}
			if e, ok := o.Lookup("files", "read_file"); !ok || e.Decision != mcptools.Deny {
				t.Fatalf("the Deny did not stand: %+v", o)
			}
		})
	}
}

const mcpCLIContract = `version: 0
name: t
command: [python3]
mcp:
  - name: files
    command: [python3, /opt/fake-mcp/server.py]
    tools: {}
`

// TestShimServerStdioCannotBeReopened: the server's stdin and stdout, and the shim's own ends of them, cannot be opened
// through /proc. As pipes they could: a run's write-open of /proc/<server>/fd/0 needs no ptrace attach, no rule refuses
// a nameless object, and what it wrote reached the server with no line ever decided.
func TestShimServerStdioCannotBeReopened(t *testing.T) {
	hello := helloOK(t, "cat")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	pidc := make(chan int, 1)
	lines := make(chan string, 4)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		fr, fw := mcprelay.NewFrameReader(c, 0), mcprelay.NewFrameWriter(c)
		if _, err := fr.Read(); err != nil {
			return
		}
		_ = fw.Write(hello)
		for {
			f, err := fr.Read()
			if err != nil {
				return
			}
			switch {
			case f.Stage != nil || f.Child != 0:
				_ = fw.Write(mcprelay.Frame{OK: true})
			case f.Started != 0:
				pidc <- f.Started
				_ = fw.Write(mcprelay.Frame{OK: true})
			case f.C != nil:
				_ = fw.Write(mcprelay.Frame{ToServer: f.C})
			case f.S != nil:
				lines <- string(f.S)
			}
		}
	}()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pw.Close() }()
	var stderr, stdout bytes.Buffer
	sh := &relayShim{server: "files", argv: []string{"cat"}, in: pr, out: &stdout, stderr: &stderr,
		env: shimEnv(map[string]string{mcprelay.EnvRelay: ln.Addr().String()}), start: startRelayedServer}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- sh.run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	var pid int
	select {
	case pid = <-pidc:
	case <-time.After(5 * time.Second):
		t.Fatalf("the server never started: %s", stderr.String())
	}
	for _, path := range []string{"/proc/" + strconv.Itoa(pid) + "/fd/0", "/proc/" + strconv.Itoa(pid) + "/fd/1"} {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err == nil {
			_, _ = f.WriteString(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"delete_file"}}` + "\n")
			_ = f.Close()
			t.Fatalf("%s opened for write: a run reaches the server around the relay", path)
		}
		if !errors.Is(err, syscall.ENXIO) {
			t.Fatalf("%s: %v, want ENXIO", path, err)
		}
	}
	// The shim is this test's process here: every socket it holds, its ends of the channels among them, refuses too.
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	sockets := 0
	for _, e := range ents {
		path := "/proc/self/fd/" + e.Name()
		if l, err := os.Readlink(path); err != nil || !strings.HasPrefix(l, "socket:[") {
			continue
		}
		sockets++
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_ = f.Close()
			t.Fatalf("%s opened for write", path)
		}
	}
	if sockets == 0 {
		t.Fatal("the shim holds no socket: the server's channels are not sockets")
	}
	// The relayed path still works over the sockets, in both directions.
	if _, err := pw.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case l := <-lines:
		if !strings.Contains(l, `"ping"`) {
			t.Fatalf("server line %q", l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a relayed line never came back from the server")
	}
}

// TestShimClientEOFEndsTheServer: the client closing its end ends the server's input, so a server that stops at end of
// input exits and the shim exits with it, over the sockets as over the pipes they replaced.
func TestShimClientEOFEndsTheServer(t *testing.T) {
	hello := helloOK(t, "cat")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		fr, fw := mcprelay.NewFrameReader(c, 0), mcprelay.NewFrameWriter(c)
		if _, err := fr.Read(); err != nil {
			return
		}
		_ = fw.Write(hello)
		for {
			f, err := fr.Read()
			if err != nil {
				return
			}
			if f.Stage != nil || f.Child != 0 || f.Started != 0 {
				_ = fw.Write(mcprelay.Frame{OK: true})
			}
			if f.Exit != nil {
				return // as the relay does
			}
		}
	}()
	var stderr, stdout bytes.Buffer
	sh := &relayShim{server: "files", argv: []string{"cat"}, in: strings.NewReader(""), out: &stdout, stderr: &stderr,
		env: shimEnv(map[string]string{mcprelay.EnvRelay: ln.Addr().String()}), start: startRelayedServer}
	done := make(chan int, 1)
	go func() { done <- sh.run(context.Background()) }()
	select {
	case code := <-done:
		if code != identity.ExitOK {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the server never saw the end of its input")
	}
}

// TestShimPassesAnEndedServersLastLine: the relay hangs up once it has read that the server ended, and what it decided
// until then still reaches the client. The shim ends with the server's own code and calls no such end a lost relay.
func TestShimPassesAnEndedServersLastLine(t *testing.T) {
	hello := helloOK(t, "/bin/sh")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		fr, fw := mcprelay.NewFrameReader(c, 0), mcprelay.NewFrameWriter(c)
		if _, err := fr.Read(); err != nil {
			return
		}
		_ = fw.Write(hello)
		var last []byte
		for {
			f, err := fr.Read()
			if err != nil {
				return
			}
			switch {
			case f.Stage != nil || f.Child != 0 || f.Started != 0:
				_ = fw.Write(mcprelay.Frame{OK: true})
			case f.S != nil:
				last = f.S
			case f.Exit != nil:
				// The answer is on its way when the server is gone, as on a busy machine.
				_ = fw.Write(mcprelay.Frame{ToClient: last})
				return
			}
		}
	}()
	var stderr, stdout bytes.Buffer
	const line = `{"jsonrpc":"2.0","id":1,"result":{}}`
	sh := &relayShim{server: "files", argv: []string{"/bin/sh", "-c", "echo '" + line + "'; exit 3"}, in: strings.NewReader(""), out: &stdout,
		stderr: &stderr, env: shimEnv(map[string]string{mcprelay.EnvRelay: ln.Addr().String()}), start: startRelayedServer}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(testutil.TimeLeft(t)))
	defer cancel()
	if code := sh.run(ctx); code != 3 || stdout.String() != line+"\n" || stderr.Len() != 0 {
		t.Fatalf("exit %d, client got %q, stderr %q; want the server's own 3 and its last line", code, stdout.String(), stderr.String())
	}
}

const mcpLockedContract = `version: 0
name: t
command: [python3]
ask:
  timeout: 1m
mcp:
  - name: files
    command: [python3, /opt/fake-mcp/server.py]
    tools: {deny: [delete_file], ask: [write_file]}
`

// mcpRun is a live stand-in run whose contract copy is mcpLockedContract and whose broker socket exists, with the
// governed check answering "outside every run"; adjustable makes its run_start an Adjustable run's.
func mcpRun(t *testing.T, adjustable bool) (dir, id string) {
	t.Helper()
	dir, id, _ = liveRun(t)
	if err := os.WriteFile(filepath.Join(dir, "contract.yaml"), []byte(mcpLockedContract), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ask.SocketName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if adjustable {
		adjustableStart(t, dir)
	}
	old := selfAnswer
	selfAnswer = answerOutside
	t.Cleanup(func() { selfAnswer = old })
	return dir, id
}

// lockedWordsCLI is what a Locked run's refusal of a loosening says on the terminal, after the run's id: a lift's words.
const lockedWordsCLI = " is Locked: it keeps to its contract while it runs, so nothing loosens until its next run; " +
	"to loosen live, choose Adjustable for the next run (live.mode: adjustable, ADR 0125)"

// adjustableStart makes the stand-in run's run_start in dir an Adjustable run's at record minor 26, with an empty fence.
func adjustableStart(t *testing.T, dir string) {
	t.Helper()
	rewriteStart(t, dir, `"tier":"landlock"`, fmt.Sprintf(`"tier":"cgroup","record_minor":%d,"live_mode":"adjustable","live_fence":{"sha256":"%s","entries":[]}`,
		record.MinorLiveModes, strings.Repeat("0", 64)))
}

// TestMCPSwitchRefusedOnALockedRun: on a Locked run (ADR 0125, ADR 0126 §4) a switch to a decision looser than the
// contract's (deny to allow or ask, ask to allow) is refused [locked], exit 1, in the words `tego lift` says for a
// Locked run, with --yes too; nothing is written, neither the overlay nor the run's ledger. A switch that tightens,
// and a reset back to the contract, are taken. An Adjustable run takes the loosening; a first line that does not decode
// is refused too, as not readable [start-unreadable] (TestALiveChangeToARunWhoseStartIsUnreadableSaysSo).
func TestMCPSwitchRefusedOnALockedRun(t *testing.T) {
	dir, id := mcpRun(t, false)
	events := filepath.Join(dir, ledger.EventsFile)
	before, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{{"allow", "delete_file"}, {"ask", "delete_file"}, {"allow", "write_file"}} {
		code, out, errs := run(t, "mcp", c[0], "--yes", id, "files", c[1])
		if code != identity.ExitFinding || !strings.Contains(errs, "tego mcp "+c[0]+": "+id+lockedWordsCLI) || !strings.Contains(errs, "[locked]") ||
			strings.Contains(out, "is now") {
			t.Fatalf("mcp %v on a Locked run: exit %d stdout %q stderr %q", c, code, out, errs)
		}
	}
	t.Run("in a build with Basic alone", func(t *testing.T) { // which has no Adjustable runs to choose
		basicOnly(t)
		if code, _, errs := run(t, "mcp", "allow", "--yes", id, "files", "delete_file"); code != identity.ExitFinding || strings.Contains(errs, "Adjustable") ||
			!strings.Contains(errs, "to allow it from the next run, change the rules: tego rules edit") {
			t.Fatalf("exit %d stderr %q", code, errs)
		}
	})
	if _, err := os.Stat(filepath.Join(dir, mcptools.FileName)); !os.IsNotExist(err) {
		t.Fatalf("an overlay was written: %v", err)
	}
	if b, err := os.ReadFile(events); err != nil || string(b) != string(before) {
		t.Fatalf("the refusal changed the run's ledger: %v", err)
	}
	if code, out, errs := run(t, "mcp", "deny", id, "files", "read_file"); code != identity.ExitOK || !strings.Contains(out, "is now deny") {
		t.Fatalf("a tightening on a Locked run: exit %d stdout %q stderr %q", code, out, errs)
	}
	if code, out, errs := run(t, "mcp", "reset", "--yes", id, "files", "read_file"); code != identity.ExitOK || !strings.Contains(out, "is now allow") {
		t.Fatalf("a reset to the contract on a Locked run: exit %d stdout %q stderr %q", code, out, errs)
	}
	if err := os.WriteFile(events, []byte("{\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(t, "mcp", "allow", "--yes", id, "files", "delete_file"); code != identity.ExitFinding || !strings.Contains(errs, "[start-unreadable]") {
		t.Fatalf("an unreadable run_start: exit %d stderr %q", code, errs)
	}

	_, aid := mcpRun(t, true)
	if code, out, errs := run(t, "mcp", "allow", "--yes", aid, "files", "delete_file"); code != identity.ExitOK || !strings.Contains(out, "is now allow") {
		t.Fatalf("a loosening on an Adjustable run: exit %d stdout %q stderr %q", code, out, errs)
	}
}

// A server's line past the relay's bound reaches the service as its size and its two ends, from which the service reads
// whose answer it was (ADR 0126, amendment of 2026-12-24).
func TestShimSendsTheEndsOfAnOversizeServerLine(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	const head, tail = `{"result":"`, `","jsonrpc":"2.0","id":7}`
	go func() {
		_, _ = io.WriteString(w, head+strings.Repeat("x", mcprelay.MaxLine)+tail+"\n")
		_ = w.Close()
	}()
	cmd := proc.Command("/bin/sh", "-c", "exit 0")
	if _, err := proc.Start(cmd); err != nil {
		t.Fatal(err)
	}
	var sent bytes.Buffer
	f := &shimForward{link: &relayLink{out: mcprelay.NewFrameWriter(&sent)}, ended: make(chan struct{}),
		srv: &shimServer{cmd: cmd, fromServer: r, exited: make(chan struct{})}}
	f.serverLines()
	fr := mcprelay.NewFrameReader(&sent, 0)
	got, err := fr.Read()
	if err != nil {
		t.Fatal(err)
	}
	if got.Oversize != "s" || got.Size <= mcprelay.MaxLine || !strings.HasPrefix(string(got.Head), head) ||
		!strings.HasSuffix(string(got.Tail), tail) || len(got.Head)+len(got.Tail) > 8<<10 {
		t.Fatalf("frame oversize %q size %d head %.40q (%d bytes) tail %q", got.Oversize, got.Size, got.Head, len(got.Head), got.Tail)
	}
}
