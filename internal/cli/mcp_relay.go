// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/mcprelay"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// shimKillWait is how long the shim waits after SIGTERM before it kills the server.
const shimKillWait = 2 * time.Second

// shimHelloWait bounds the service's answer to the hello.
const shimHelloWait = 10 * time.Second

// relayShim is `tego mcp relay --server <name> [--run <id>] -- <command...>` (ADR 0126 §4 "Stdio shim"): run by
// the agent's MCP client inside a run in place of the declared server. It connects to the run's MCP relay service
// ($TEGO_MCP_RELAY), is admitted by it, starts the declared server with sockets only it holds, and forwards nothing on
// its own: every client line goes to the service, which answers what to pass to the server or to the client. If the
// service goes away, the shim kills the server and exits non-zero, so no line ever reaches the server undecided.
type relayShim struct {
	server string
	argv   []string
	in     io.Reader
	out    io.Writer
	stderr io.Writer
	env    func(string) string
	// start registers its waiting child before releasing it to exec the pinned program with cmd's arguments and env
	// (mcprelay.EncodeEnv's form).
	start func(cmd *proc.Cmd, env []byte, prog mcprelay.Program, register func(mcprelay.Frame) error) (int, error)
	// serverEnv is the environment the service sent in its ok to the hello: the run's start environment, the only one
	// the server gets.
	serverEnv []byte
	// serverDir is the folder the service sent in the same ok: the run's start folder, which compile read the
	// command's relative words from, and where the server starts whatever folder the client ran the shim in.
	serverDir string
	// program is the file the service sent in the same ok: the one the launcher pinned when the run started, which the
	// stage runs whatever the command's first word or the start PATH leads to now.
	program mcprelay.Program
}

// shimEnvRefused are variables the shim refuses to run under: a library preloaded into the shim could forward
// lines the service never saw.
var shimEnvRefused = []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"}

// run is the shim's whole life; it returns the exit code.
func (s *relayShim) run(ctx context.Context) int {
	if code, refused := s.refuseStart(); refused {
		return code
	}
	link, code := s.dial(ctx)
	if link == nil {
		return code
	}
	defer func() { _ = link.conn.Close() }()
	if code := s.hello(link); code != identity.ExitOK {
		return code
	}
	srv, code := s.startServer(link)
	if srv == nil {
		return code
	}
	defer srv.closeChannels()
	if code := s.confirmStart(link, srv); code != identity.ExitOK {
		return code
	}
	fwd := &shimForward{shim: s, link: link, srv: srv, ended: make(chan struct{}), done: make(chan int, 1)}
	go fwd.clientLines()
	go fwd.serverLines()
	go fwd.serviceFrames()
	select {
	case code := <-fwd.done:
		return code
	case <-ctx.Done():
		killServer(srv.cmd, srv.exited)
		return identity.ExitError
	}
}

// refuseStart is the exit code for a start the shim refuses (a preloading variable, a missing server name or
// command), and whether it refused.
func (s *relayShim) refuseStart() (code int, refused bool) {
	for _, name := range shimEnvRefused {
		if s.env(name) != "" {
			fmt.Fprintf(s.stderr, "tego mcp relay: refusing to run with %s set: a preloaded library could pass MCP messages around Tego's relay\n", name)
			return identity.ExitUsage, true
		}
	}
	if s.server == "" || len(s.argv) == 0 {
		fmt.Fprintln(s.stderr, "tego mcp relay: usage: tego mcp relay --server <name> [--run <id>] -- <command...>")
		return identity.ExitUsage, true
	}
	return identity.ExitOK, false
}

// relayLink is the shim's connection to the run's relay service: frames out, and answers read back under a deadline.
type relayLink struct {
	conn net.Conn
	out  *mcprelay.FrameWriter
	in   *mcprelay.FrameReader
}

// answer reads the service's next frame, which must arrive within shimHelloWait.
func (l *relayLink) answer() (mcprelay.Frame, error) {
	_ = l.conn.SetReadDeadline(time.Now().Add(shimHelloWait))
	f, err := l.in.Read()
	_ = l.conn.SetReadDeadline(time.Time{})
	return f, err
}

// admit sends frame, which names the server's stage or its child, and returns nil only when the service says yes.
// Any other end closes the connection first: a delayed registration must not pin a reused PID.
func (l *relayLink) admit(frame mcprelay.Frame) error {
	acknowledged := false
	defer func() {
		if !acknowledged {
			_ = l.conn.Close()
		}
	}()
	if err := l.out.Write(frame); err != nil {
		return err
	}
	ans, err := l.answer()
	if err != nil {
		return err
	}
	if !ans.OK {
		return fmt.Errorf("relay refused server child: %s", ans.Error)
	}
	acknowledged = true
	return nil
}

// started tells the service the stage's exec happened and waits for its answer. The service says ok only when the
// run's exec decision saw that exec start the declared program; refusal is its no, which ends the server before a
// line passes, and err a relay that went away.
func (l *relayLink) started(pid int) (refusal string, err error) {
	if err := l.out.Write(mcprelay.Frame{Started: pid}); err != nil {
		return "", err
	}
	ans, err := l.answer()
	switch {
	case err != nil:
		return "", err
	case ans.OK:
		return "", nil
	case ans.Error != "":
		return ans.Error, nil
	}
	return "", errors.New("the relay did not confirm the server's start")
}

// dial connects to the run's relay service, whose loopback address the run put in the environment. A nil link is
// the exit code to return.
func (s *relayShim) dial(ctx context.Context) (*relayLink, int) {
	addr, err := netip.ParseAddrPort(s.env(mcprelay.EnvRelay))
	if err != nil || !addr.Addr().IsLoopback() {
		fmt.Fprintf(s.stderr, "tego mcp relay: %s is not a loopback address (%q): this command runs inside a tego run whose contract puts server %s behind the relay\n",
			mcprelay.EnvRelay, s.env(mcprelay.EnvRelay), s.server)
		return nil, identity.ExitError
	}
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, shimHelloWait)
	conn, err := d.DialContext(dctx, "tcp", addr.String())
	cancel()
	if err != nil {
		fmt.Fprintf(s.stderr, "tego mcp relay: cannot reach the run's MCP relay at %s: %v\n", addr, err)
		return nil, identity.ExitError
	}
	return &relayLink{conn: conn, out: mcprelay.NewFrameWriter(conn), in: mcprelay.NewFrameReader(conn, 0)}, identity.ExitOK
}

// hello names the server to the service and waits for it to admit the shim.
func (s *relayShim) hello(l *relayLink) int {
	if err := l.out.Write(mcprelay.Frame{V: mcprelay.ProtocolVersion, Server: s.server, Argv: s.argv, PID: os.Getpid()}); err != nil {
		fmt.Fprintf(s.stderr, "tego mcp relay: hello: %v\n", err)
		return identity.ExitError
	}
	ans, err := l.answer()
	switch {
	case err != nil:
		fmt.Fprintf(s.stderr, "tego mcp relay: the relay did not answer: %v\n", err)
		return identity.ExitError
	case !ans.OK:
		fmt.Fprintf(s.stderr, "tego mcp relay: the relay refused server %s: %s\n", s.server, ans.Error)
		return identity.ExitFinding
	case len(ans.Env) == 0:
		fmt.Fprintf(s.stderr, "tego mcp relay: the relay sent no environment for server %s\n", s.server)
		return identity.ExitError
	case !filepath.IsAbs(ans.Dir):
		fmt.Fprintf(s.stderr, "tego mcp relay: the relay sent no start folder for server %s\n", s.server)
		return identity.ExitError
	case ans.Program == nil || !filepath.IsAbs(ans.Program.Path) || ans.Program.Name == "":
		fmt.Fprintf(s.stderr, "tego mcp relay: the relay sent no program for server %s\n", s.server)
		return identity.ExitError
	}
	s.serverEnv, s.serverDir, s.program = ans.Env, ans.Dir, *ans.Program
	return identity.ExitOK
}

// shimServer is the declared server's process and the shim's ends of its two stdio channels.
type shimServer struct {
	cmd        *proc.Cmd
	pid        int
	toServer   *os.File
	fromServer *os.File
	exited     chan struct{} // closed once the server has been reaped
}

func (v *shimServer) closeChannels() {
	_ = v.fromServer.Close()
	_ = v.toServer.Close()
}

// startServer starts the declared server through the service's admission. A nil server is the exit code to return.
func (s *relayShim) startServer(l *relayLink) (*shimServer, int) {
	// No PATH search here: the shim's PATH and folder are the agent's to set, and the start PATH's folders may be ones
	// the run writes. The program is the file pinned when the run started, and the relay names its argv[0]: the declared
	// word, or the path it was found at for a bare one, which the server could look up on PATH again.
	cmd := proc.Command(s.program.Path, s.argv[1:]...)
	cmd.Args[0] = s.program.Name
	cmd.Dir = s.serverDir
	toServer, serverIn, err := serverChannel()
	if err != nil {
		fmt.Fprintf(s.stderr, "tego mcp relay: %v\n", err)
		return nil, identity.ExitError
	}
	fromServer, serverOut, err := serverChannel()
	if err != nil {
		_ = serverIn.Close()
		_ = toServer.Close()
		fmt.Fprintf(s.stderr, "tego mcp relay: %v\n", err)
		return nil, identity.ExitError
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = serverIn, serverOut, os.Stderr
	pid, err := s.start(cmd, s.serverEnv, s.program, l.admit)
	// The server's ends are the server's now: a copy kept here would keep its input and output from ever ending.
	_, _ = serverIn.Close(), serverOut.Close()
	srv := &shimServer{cmd: cmd, pid: pid, toServer: toServer, fromServer: fromServer, exited: make(chan struct{})}
	if err != nil {
		srv.closeChannels()
		fmt.Fprintf(s.stderr, "tego mcp relay: start server %s: %v\n", s.server, err)
		return nil, identity.ExitError
	}
	return srv, identity.ExitOK
}

// confirmStart tells the service the server started and returns ExitOK when the service takes it. Any other answer
// ends the server before a line passes: the program that ran is not the one the contract declares, or the relay is
// gone.
func (s *relayShim) confirmStart(l *relayLink, srv *shimServer) int {
	refusal, err := l.started(srv.pid)
	if refusal == "" && err == nil {
		return identity.ExitOK
	}
	_ = srv.cmd.Process.Kill()
	_ = srv.cmd.Wait()
	if refusal != "" {
		fmt.Fprintf(s.stderr, "tego mcp relay: the relay ended server %s: %s\n", s.server, refusal)
		return identity.ExitFinding
	}
	fmt.Fprintf(s.stderr, "tego mcp relay: the relay went away: %v\n", err)
	return identity.ExitError
}

// shimForward carries lines between the client, the server and the service. The service decides every line: client
// and server lines go to the service only, and its frames are the only thing written to either side.
type shimForward struct {
	shim  *relayShim
	link  *relayLink
	srv   *shimServer
	outMu sync.Mutex    // the client's output
	srvMu sync.Mutex    // the server's input
	code  int           // the server's exit code, once ended is closed
	ended chan struct{} // closed when the server has ended, before the service hears it
	done  chan int      // the shim's exit code, once the service hung up
}

// clientLines sends each line the client writes to the service. The client closing its end closes the server's input.
func (f *shimForward) clientLines() {
	br := bufio.NewReaderSize(f.shim.in, 64<<10)
	for {
		line, size, err := mcprelay.ReadLineSize(br, mcprelay.MaxLine)
		if err != nil {
			f.srvMu.Lock()
			_ = f.srv.toServer.Close()
			f.srvMu.Unlock()
			return
		}
		frame := mcprelay.Frame{C: line}
		if size > 0 {
			frame = mcprelay.Frame{Oversize: "c", Size: size}
		}
		if err := f.link.out.Write(frame); err != nil {
			return // the service reader sees the loss
		}
	}
}

// serverLines sends each line the server writes to the service, and reports the server's exit when its output ends.
func (f *shimForward) serverLines() {
	br := bufio.NewReaderSize(f.srv.fromServer, 64<<10)
	for {
		line, size, ends, err := mcprelay.ReadLineEnds(br, mcprelay.MaxLine)
		if err != nil {
			break
		}
		frame := mcprelay.Frame{S: line}
		if size > 0 {
			frame = mcprelay.Frame{Oversize: "s", Size: size, Head: ends.Head, Tail: ends.Tail}
		}
		if err := f.link.out.Write(frame); err != nil {
			break
		}
	}
	err := f.srv.cmd.Wait()
	close(f.srv.exited)
	if err != nil {
		var ee interface{ ExitCode() int }
		if errors.As(err, &ee) {
			f.code = ee.ExitCode()
		} else {
			f.code = identity.ExitError
		}
	}
	close(f.ended)
	_ = f.link.out.Write(mcprelay.Frame{Exit: &f.code}) // serviceFrames sees a loss
}

// serviceFrames writes what the service decided to the server or the client, until the service hangs up, and ends the
// shim. The service hangs up once it has read that the server ended, so the server's last lines are through by then.
// When it goes away before that, the shim stops the server.
func (f *shimForward) serviceFrames() {
	for {
		frame, err := f.link.in.Read()
		if err != nil {
			select {
			case <-f.ended:
				f.done <- f.code
			default:
				fmt.Fprintf(f.shim.stderr, "tego mcp relay: the run's MCP relay went away (%v); stopping server %s\n", err, f.shim.server)
				killServer(f.srv.cmd, f.srv.exited)
				f.done <- identity.ExitError
			}
			return
		}
		switch {
		case frame.ToServer != nil:
			f.srvMu.Lock()
			_, _ = f.srv.toServer.Write(append(frame.ToServer, '\n'))
			f.srvMu.Unlock()
		case frame.ToClient != nil:
			f.outMu.Lock()
			_, _ = f.shim.out.Write(append(frame.ToClient, '\n'))
			f.outMu.Unlock()
		}
	}
}

// serverChannel is one of the server's two stdio channels: an AF_UNIX socket pair, mine the shim's end and theirs the
// server's. Not a pipe, because a pipe can be opened again through /proc/<pid>/fd/N by anything allowed to read that
// link, which needs no ptrace attach and no rule of the run's refuses, and a run's write there is a line the relay never
// decided. A socket cannot be: sock_no_open answers ENXIO, so only pidfd_getfd or ptrace reach it, and the run's filter
// refuses both to every process of a run that relays a stdio server (ADR 0126, amendment 2026-12-21). Only mine is
// non-blocking, for the runtime's poller; the flag is per end, and the server gets the blocking descriptor a program
// expects. A server that opens /dev/stdin by name fails with the same ENXIO.
func serverChannel() (mine, theirs *os.File, err error) {
	a, b, err := sys.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("server channel: %w", err)
	}
	defer func() { _, _ = a.Close(), b.Close() }() // a no-op on an end released below
	if err := a.Borrow(func(n int) error { return unix.SetNonblock(n, true) }); err != nil {
		return nil, nil, fmt.Errorf("server channel: %w", err)
	}
	if mine, err = a.Release("mcp-server"); err != nil {
		return nil, nil, fmt.Errorf("server channel: %w", err)
	}
	if theirs, err = b.Release("mcp-server-stdio"); err != nil {
		_ = mine.Close()
		return nil, nil, fmt.Errorf("server channel: %w", err)
	}
	return mine, theirs, nil
}

// killServer stops the server: SIGTERM, then SIGKILL after shimKillWait, and waits a little for exited (closed once
// the server was reaped), so the server never outlives the relay.
func killServer(cmd *proc.Cmd, exited <-chan struct{}) {
	if cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
		return
	case <-time.After(shimKillWait):
	}
	_ = cmd.Process.Kill()
	select {
	case <-exited:
	case <-time.After(500 * time.Millisecond):
	}
}

// startRelayedServer starts a waiting copy of tego, registers that exact child, then releases it to exec prog in place
// with cmd's arguments and env as its whole environment (mcprelay.Release). The close-on-exec control socket keeps
// Started after the exec gate, and reports exec failures. Failure to register, release or exec kills and reaps the
// stage, so an uncertain child never reaches the server.
func startRelayedServer(cmd *proc.Cmd, env []byte, prog mcprelay.Program, register func(mcprelay.Frame) error) (int, error) {
	control, childControl, err := serverChannel()
	if err != nil {
		return 0, err
	}
	defer func() { _, _ = control.Close(), childControl.Close() }()
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	if cmd.Err != nil {
		return 0, cmd.Err
	}
	cmd.Args = append([]string{exe, mcprelay.ServerCommand, prog.Path}, cmd.Args...)
	cmd.Path = exe
	cmd.ExtraFiles = []*os.File{childControl}
	var st unix.Stat_t
	if err := sys.FstatFile(childControl, &st); err != nil {
		return 0, err
	}
	// The child is not known until Start returns, which waits for exec. Register its fresh socket first: the
	// supervisor sees it at fd 3 while that exec is held, and pins the exact child before granting the stage.
	if err := register(mcprelay.Frame{Stage: &mcprelay.StageRequest{Socket: st.Ino, Argv: cmd.Args}}); err != nil {
		return 0, err
	}
	id, err := proc.Start(cmd)
	if err != nil {
		return 0, err
	}
	_ = childControl.Close()
	started := false
	defer func() {
		if !started {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if err := register(mcprelay.Frame{Child: id.PID}); err != nil {
		return 0, err
	}
	if err := control.SetDeadline(time.Now().Add(shimHelloWait)); err != nil {
		return 0, err
	}
	if err := mcprelay.Release(control, env, prog); err != nil {
		return 0, err
	}
	msg, err := io.ReadAll(io.LimitReader(control, 4096))
	if err != nil {
		return 0, err
	}
	if len(msg) != 0 {
		return 0, fmt.Errorf("server exec: %s", msg)
	}
	started = true
	return id.PID, nil
}

// startOwnServer is startRelayedServer in the shim's own process, which it makes the subreaper of what the server
// starts: a server's process whose parent ended comes to the shim, not to the run's launcher, so the relay still knows
// it for the server's (mcprelay.Owns). The shim waits for those as they end, for as long as it lives; the server itself
// is waited for where its output ends (shimForward.serverLines).
func startOwnServer(cmd *proc.Cmd, env []byte, prog mcprelay.Program, register func(mcprelay.Frame) error) (int, error) {
	if err := sys.SetChildSubreaper(true); err != nil {
		return 0, err
	}
	pid, err := startRelayedServer(cmd, env, prog, register)
	if err != nil {
		return pid, err
	}
	go func() {
		ended := make(chan os.Signal, 1)
		signal.Notify(ended, unix.SIGCHLD)
		for {
			mcprelay.ReapAdopted(pid)
			<-ended
		}
	}()
	return pid, nil
}
